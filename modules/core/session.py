# -*- coding: utf-8 -*-
"""
session.py — GhostRecon
SessionManager: multi-target, scope mode, persist JSON, resume da crash.
"""

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Optional

from modules.output.utils import (
    validate_ip, validate_cidr, ttl_to_os, infer_os_from_ports,
    check_root, setup_output, now_ts
)
from modules.output.ui import (
    print_banner, section, info, ok, warn, err, found, tip,
    print_menu, ask_choice, ask_string, ask_yes_no, pause,
    scope_badge, os_badge, C, Y, G, R, M, W, B, BOLD, RST, DIM
)
from modules.output.findings_db import FindingsDB


# ──────────────────────────────────────────────────────────────────────────────
# SCOPE ENGINE
# ──────────────────────────────────────────────────────────────────────────────
SCOPE_DESCRIPTIONS = {
    "black": "Nessuna info — discovery cieca, massimo aggressività",
    "gray":  "Info parziali — credenziali o subnet note, approach mirato",
    "white": "Accesso completo — code review, config audit, full disclosure",
}

SCOPE_MODULES_PRIORITY = {
    "black": ["nmap", "dns", "web", "osint", "vuln"],
    "gray":  ["nmap", "smb", "ldap", "kerberos", "web", "vuln", "privesc"],
    "white": ["nmap", "ldap", "bloodhound", "privesc", "cloud", "creds", "code_review"],
}


class ScopeEngine:
    def __init__(self, scope: str = "black"):
        self.scope = scope

    @property
    def is_black(self) -> bool:
        return self.scope == "black"

    @property
    def is_gray(self) -> bool:
        return self.scope == "gray"

    @property
    def is_white(self) -> bool:
        return self.scope == "white"

    def suggested_modules(self) -> list:
        return SCOPE_MODULES_PRIORITY.get(self.scope, [])

    def tip_for_scope(self) -> str:
        tips = {
            "black": "Inizia con nmap fast scan, poi DNS/OSINT per hostname",
            "gray":  "Hai credenziali? Prova SMB/LDAP prima, poi Kerberoasting",
            "white": "Accesso root/admin disponibile — priorità a BloodHound e privesc paths",
        }
        return tips.get(self.scope, "")


# ──────────────────────────────────────────────────────────────────────────────
# SESSION MANAGER
# ──────────────────────────────────────────────────────────────────────────────
class SessionManager:
    """
    Gestisce lo stato completo della sessione.
    Supporta persist/resume via session.json.
    """

    def __init__(self):
        self.targets:    list   = []        # lista di IP/CIDR
        self.active_ip:  str    = ""
        self.os_type:    str    = "unknown"
        self.scope:      str    = "black"
        self.scope_eng:  ScopeEngine = ScopeEngine("black")
        self.ports:      list   = []        # [(port, service), ...]
        self.hostnames:  set    = set()
        self.domain:     str    = ""
        self.usernames:  list   = []
        self.passwords:  list   = []
        self.hashes:     list   = []        # [(user, hash, type), ...]
        self.out_dir:    Path   = Path(".")
        self.started:    str    = now_ts()
        self.notes:      str    = ""
        self.cloud_provider: str = ""       # aws/azure/gcp
        self.db: Optional[FindingsDB] = None
        self._jobs_ref   = None             # riferimento al JobManager

    # ── Setup ─────────────────────────────────────────────────────────────────
    def interactive_setup(self, args) -> "SessionManager":
        """Setup interattivo completo."""
        print_banner()
        section("SETUP SESSIONE — GhostRecon")

        if not check_root():
            warn("Alcune funzionalità richiedono root (nmap SYN, /etc/hosts).")
            warn(f"Consigliato: {Y}sudo python3 main.py{RST}\n")

        # ── Check resume ──────────────────────────────────────────────────────
        if args and getattr(args, "resume", None):
            loaded = self._try_resume(Path(args.resume))
            if loaded:
                ok(f"Sessione ripristinata da: {args.resume}")
                pause()
                return self

        # ── Target ────────────────────────────────────────────────────────────
        if args and getattr(args, "target", None):
            raw_target = args.target
        else:
            raw_target = ask_string("IP target (es. 10.10.11.100 o CIDR 10.10.10.0/24)")

        if "," in raw_target:
            # multi-target
            self.targets = [t.strip() for t in raw_target.split(",")]
            self.active_ip = self.targets[0]
            ok(f"Multi-target: {len(self.targets)} host")
        else:
            if not validate_ip(raw_target) and not validate_cidr(raw_target):
                err(f"IP/CIDR non valido: {raw_target}")
                import sys; sys.exit(1)
            self.targets   = [raw_target]
            self.active_ip = raw_target

        # ── TTL / OS auto-detect ──────────────────────────────────────────────
        info(f"Verifico raggiungibilità di {self.active_ip}...")
        ttl_os = ttl_to_os(self.active_ip)
        if ttl_os != "unknown":
            found(f"TTL suggerisce OS: {os_badge(ttl_os)}")
        else:
            warn("Ping fallito o ICMP filtrato.")

        # ── OS type ───────────────────────────────────────────────────────────
        if args and getattr(args, "os", None) and args.os != "auto":
            self.os_type = args.os
            ok(f"OS forzato: {os_badge(self.os_type)}")
        else:
            os_opts = [
                ("Auto-detect", f"{'(suggerito: '+ttl_os+')' if ttl_os!='unknown' else 'da TTL/porte'}"),
                ("Linux",       "Forza enum Linux/Unix"),
                ("Windows",     "Forza enum Windows/AD"),
                ("Cloud",       "Target cloud (AWS/Azure/GCP)"),
            ]
            print_menu("OS Target", os_opts, back=False)
            oc = ask_choice("OS", 4, allow_zero=False)
            mapping = {1: ttl_os, 2: "linux", 3: "windows", 4: "cloud"}
            self.os_type = mapping.get(oc, "unknown")

        # ── Scope ──────────────────────────────────────────────────────────────
        scope_opts = [
            ("Black Box", SCOPE_DESCRIPTIONS["black"]),
            ("Gray Box",  SCOPE_DESCRIPTIONS["gray"]),
            ("White Box", SCOPE_DESCRIPTIONS["white"]),
        ]
        print_menu("Scope / Tipo engagement", scope_opts, back=False)
        sc = ask_choice("Scope", 3, allow_zero=False)
        scope_map = {1: "black", 2: "gray", 3: "white"}
        self.scope = scope_map.get(sc, "black")
        self.scope_eng = ScopeEngine(self.scope)
        tip(self.scope_eng.tip_for_scope())

        # ── Hostname manuali ──────────────────────────────────────────────────
        if args and getattr(args, "add_host", None):
            for h in args.add_host:
                self.hostnames.add(h)
                ok(f"Hostname: {h}")
        else:
            if ask_yes_no("Aggiungere hostname/domini noti?", default=False):
                while True:
                    h = ask_string("Hostname (INVIO = fine)", allow_empty=True)
                    if not h:
                        break
                    self.hostnames.add(h)

        # ── Credenziali iniziali (gray/white) ─────────────────────────────────
        if self.scope in ("gray", "white"):
            if ask_yes_no("Inserire credenziali note?", default=True):
                while True:
                    u = ask_string("Username (INVIO = fine)", allow_empty=True)
                    if not u:
                        break
                    p = ask_string(f"Password per {u} (INVIO = skip)", allow_empty=True)
                    self.usernames.append(u)
                    if p:
                        self.passwords.append(p)
                    ok(f"Credenziale aggiunta: {u}" + (f":{p}" if p else " (no password)"))

        # ── Cloud provider ────────────────────────────────────────────────────
        if self.os_type == "cloud":
            cloud_opts = [("AWS", "Amazon Web Services"),
                          ("Azure", "Microsoft Azure"),
                          ("GCP", "Google Cloud Platform"),
                          ("Auto-detect", "Tenta rilevamento automatico")]
            print_menu("Cloud Provider", cloud_opts, back=False)
            cc = ask_choice("Provider", 4, allow_zero=False)
            self.cloud_provider = {1: "aws", 2: "azure", 3: "gcp", 4: "auto"}.get(cc, "auto")

        # ── Output directory ──────────────────────────────────────────────────
        self.out_dir = setup_output(self.active_ip)
        ok(f"Output dir: {C}{self.out_dir}/{RST}")

        # ── Init DB ───────────────────────────────────────────────────────────
        self.db = FindingsDB(self.out_dir)
        self.db.add_host(
            ip=self.active_ip,
            os_type=self.os_type,
            scope=self.scope
        )
        self.db.log_action("session", "setup", f"scope={self.scope} os={self.os_type}")

        # ── Riepilogo ─────────────────────────────────────────────────────────
        print(f"\n  {G}{BOLD}Setup completato!{RST}")
        self._print_summary()
        pause()
        return self

    # ── Summary ───────────────────────────────────────────────────────────────
    def _print_summary(self):
        info(f"Target    : {C}{self.active_ip}{RST}")
        info(f"OS        : {os_badge(self.os_type)}")
        info(f"Scope     : {scope_badge(self.scope)}")
        info(f"Output    : {C}{self.out_dir}/{RST}")
        if self.hostnames:
            info(f"Hostnames : {', '.join(sorted(self.hostnames))}")
        if self.usernames:
            info(f"Users     : {', '.join(self.usernames)}")
        sugg = self.scope_eng.suggested_modules()
        tip(f"Moduli suggeriti per questo scope: {', '.join(sugg)}")

    def print_status_bar(self):
        port_str = (
            ", ".join(f"{p}" for p, _ in self.ports[:8]) + ("..." if len(self.ports) > 8 else "")
            if self.ports else "nessuna"
        )
        host_str = ", ".join(sorted(self.hostnames)[:4]) if self.hostnames else "nessuno"
        print(f"\n  {DIM}{'─'*64}{RST}")
        print(f"  {DIM}Target:{RST} {C}{self.active_ip}{RST}  "
              f"{DIM}OS:{RST} {os_badge(self.os_type)}  "
              f"{scope_badge(self.scope)}  "
              f"{DIM}Porte:{RST} {Y}{len(self.ports)}{RST}  "
              f"{DIM}DB:{RST} {G}{'attivo' if self.db else 'off'}{RST}")
        if port_str != "nessuna":
            print(f"  {DIM}Porte:{RST} {port_str}")
        if host_str != "nessuno":
            print(f"  {DIM}Hosts:{RST} {host_str}")
        if self.domain:
            print(f"  {DIM}Domain:{RST} {C}{self.domain}{RST}")
        if self._jobs_ref:
            active = self._jobs_ref.active_jobs_summary()
            if active:
                from modules.output.ui import print_jobs_bar
                print_jobs_bar(active)
        print(f"  {DIM}{'─'*64}{RST}\n")

    # ── Port management ───────────────────────────────────────────────────────
    def merge_ports(self, new_ports: list):
        existing = {p for p, _ in self.ports}
        added = []
        for p, s in new_ports:
            if p not in existing:
                self.ports.append((p, s))
                existing.add(p)
                added.append((p, s))
                if self.db:
                    self.db.add_port(self.active_ip, p, service=s)
        if self.os_type == "unknown" and self.ports:
            guessed = infer_os_from_ports(self.ports)
            if guessed != "unknown":
                self.os_type = guessed
                found(f"OS inferito dalle porte: {os_badge(guessed)}")
                if self.db:
                    self.db.update_host(self.active_ip, os_type=guessed)
        return added

    def add_hostname(self, hostname: str):
        self.hostnames.add(hostname)
        if self.db:
            self.db.update_host(self.active_ip, hostname=hostname)

    def add_credential(self, username: str, password: str = None,
                       hash_val: str = None, hash_type: str = None,
                       service: str = None, domain: str = None):
        if username and username not in self.usernames:
            self.usernames.append(username)
        if password and password not in self.passwords:
            self.passwords.append(password)
        if hash_val:
            self.hashes.append((username, hash_val, hash_type or "unknown"))
        if self.db:
            self.db.add_cred(
                service=service or "unknown",
                username=username,
                password=password,
                hash_val=hash_val,
                hash_type=hash_type,
                host_ip=self.active_ip,
                domain=domain or self.domain
            )

    # ── Persist / Resume ──────────────────────────────────────────────────────
    def save(self) -> Path:
        """Serializza sessione in session.json."""
        data = {
            "version":      "3.0.0",
            "saved_at":     now_ts(),
            "active_ip":    self.active_ip,
            "targets":      self.targets,
            "os_type":      self.os_type,
            "scope":        self.scope,
            "ports":        self.ports,
            "hostnames":    list(self.hostnames),
            "domain":       self.domain,
            "usernames":    self.usernames,
            "passwords":    self.passwords,
            "hashes":       self.hashes,
            "out_dir":      str(self.out_dir),
            "started":      self.started,
            "notes":        self.notes,
            "cloud_provider": self.cloud_provider,
        }
        path = self.out_dir / "session.json"
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        return path

    def _try_resume(self, path: Path) -> bool:
        if not path.exists():
            err(f"File sessione non trovato: {path}")
            return False
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            self.active_ip      = data["active_ip"]
            self.targets        = data.get("targets", [self.active_ip])
            self.os_type        = data.get("os_type", "unknown")
            self.scope          = data.get("scope", "black")
            self.scope_eng      = ScopeEngine(self.scope)
            self.ports          = [tuple(p) for p in data.get("ports", [])]
            self.hostnames      = set(data.get("hostnames", []))
            self.domain         = data.get("domain", "")
            self.usernames      = data.get("usernames", [])
            self.passwords      = data.get("passwords", [])
            self.hashes         = data.get("hashes", [])
            self.out_dir        = Path(data["out_dir"])
            self.started        = data.get("started", now_ts())
            self.notes          = data.get("notes", "")
            self.cloud_provider = data.get("cloud_provider", "")
            self.out_dir.mkdir(parents=True, exist_ok=True)
            self.db = FindingsDB(self.out_dir)
            return True
        except Exception as e:
            err(f"Errore resume: {e}")
            return False

    # ── Multi-target ──────────────────────────────────────────────────────────
    def switch_target(self, new_ip: str):
        if not validate_ip(new_ip) and not validate_cidr(new_ip):
            err(f"IP non valido: {new_ip}")
            return False
        if new_ip not in self.targets:
            self.targets.append(new_ip)
        self.active_ip = new_ip
        if self.db:
            self.db.add_host(new_ip, scope=self.scope)
        ok(f"Target cambiato: {C}{new_ip}{RST}")
        return True
