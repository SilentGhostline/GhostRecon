# -*- coding: utf-8 -*-
"""
dns_recon.py — GhostRecon
DNS recon: dig, subfinder, amass, theHarvester, dnsrecon, cert.sh, whois.
"""

import re
from pathlib import Path
from modules.output.ui import (
    section, info, ok, warn, err, found, tip, print_module_banner,
    print_menu, ask_choice, ask_string, ask_yes_no, confirm_action, pause,
    C, Y, G, R, M, W, BOLD, RST, DIM
)
from modules.output.utils import run, run_live, save_output, tool_ok, now_ts


DNS_TOOLS = [
    ("Reverse DNS + dig",         "Risoluzione inversa + record A/MX/NS/TXT",  _dig_reverse),
    ("subfinder",                 "Subdomain discovery passivo",                _subfinder),
    ("amass enum",                "Subdomain enum attivo/passivo",              _amass),
    ("theHarvester",              "Email, host, IP da OSINT sources",           _theharvester),
    ("dnsrecon",                  "Brute force + zone transfer",                _dnsrecon),
    ("whois",                     "Informazioni registrante dominio",           _whois),
    ("cert.sh (crt.sh)",          "Certificate transparency lookup",            _crtsh),
    ("Zone Transfer (AXFR)",      "Tenta zone transfer",                        _zone_transfer),
    ("Brute Force Subdomains",    "ffuf/gobuster DNS mode",                     _dns_brute),
]


def menu_dns(session, jobs=None) -> set:
    target_ip = session.active_ip
    out_dir   = session.out_dir
    db        = session.db
    found_hosts = set()

    print_module_banner(
        "DNS & HOSTNAME RECON",
        f"GhostRecon · target: {target_ip}",
        color=M
    )

    # Prova a ottenere hostname base dal target
    initial_host = _quick_reverse(target_ip)
    if initial_host:
        found(f"Reverse DNS: {C}{initial_host}{RST}")
        found_hosts.add(initial_host)
        session.add_hostname(initial_host)

    # Chiedi dominio base se non noto
    domain = session.domain or ""
    if not domain:
        if session.hostnames:
            guessed = _guess_domain(session.hostnames)
            if guessed:
                if ask_yes_no(f"Dominio base rilevato: {guessed} — confermare?", default=True):
                    domain = guessed
        if not domain:
            domain = ask_string("Dominio base da enumerare (es. target.htb)", allow_empty=True)
    if domain:
        session.domain = domain

    while True:
        opts = [(t[0], t[1]) for t in DNS_TOOLS]
        print_menu("DNS RECON", opts, back=True)
        choice = ask_choice("Selezione", len(DNS_TOOLS))
        if choice == 0:
            break

        fn = DNS_TOOLS[choice - 1][2]
        new_hosts = fn(target_ip, domain, out_dir, db, jobs, session)
        found_hosts.update(new_hosts)
        for h in new_hosts:
            session.add_hostname(h)
        pause()

    return found_hosts


# ── Tool functions ────────────────────────────────────────────────────────────

def _dig_reverse(target_ip, domain, out_dir, db, jobs, session) -> set:
    section("DIG — Reverse DNS + Record")
    hosts = set()

    # Reverse PTR
    out, _, _ = run(f"dig +short -x {target_ip}", timeout=15)
    if out.strip():
        for h in out.strip().split("\n"):
            h = h.strip().rstrip(".")
            if h:
                found(f"PTR: {C}{h}{RST}")
                hosts.add(h)

    if not domain:
        info("Nessun dominio — skip record lookup")
        _save_and_log("dig_reverse.txt", out, out_dir, db, target_ip, "dns")
        return hosts

    # A, AAAA, MX, NS, TXT, SOA
    records = {}
    for rtype in ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"]:
        o, _, _ = run(f"dig +short {rtype} {domain}", timeout=15)
        if o.strip():
            records[rtype] = o.strip()
            info(f"{rtype:5s}: {DIM}{o.strip()[:80]}{RST}")

    content = f"# dig recon — {domain} / {target_ip}\n# {now_ts()}\n\n"
    content += "\n".join(f"{k}: {v}" for k, v in records.items())
    _save_and_log("dns_dig.txt", content, out_dir, db, target_ip, "dns")
    return hosts


def _subfinder(target_ip, domain, out_dir, db, jobs, session) -> set:
    section("SUBFINDER — Passive Subdomain Discovery")
    if not domain:
        domain = ask_string("Dominio target (es. example.com)")
    if not tool_ok("subfinder"):
        warn("subfinder non trovato. Installa: go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest")
        return set()

    out_file = out_dir / "dns_subfinder.txt"
    cmd = f"subfinder -d {domain} -o {out_file} -silent"
    info(f"Comando: {Y}{cmd}{RST}")

    if jobs and ask_yes_no("Eseguire in background?", default=False):
        jobs.submit(f"subfinder: {domain}", cmd, out_file, timeout=300)
        return set()

    output, _ = run_live(cmd, timeout=300)
    hosts = set(h.strip() for h in output.split("\n") if h.strip())
    if hosts:
        found(f"Subdomini trovati: {len(hosts)}")
    if db:
        db.log_action("dns", "subfinder", f"{len(hosts)} subdomains", target_ip)
    return hosts


def _amass(target_ip, domain, out_dir, db, jobs, session) -> set:
    section("AMASS — Subdomain Enumeration")
    if not domain:
        domain = ask_string("Dominio target")
    if not tool_ok("amass"):
        warn("amass non trovato. Installa: https://github.com/owasp-amass/amass")
        return set()

    mode_opts = [
        ("Passive", "Solo OSINT, nessun contatto diretto"),
        ("Active",  "DNS brute + attivo (più rumoroso)"),
    ]
    print_menu("Modalità amass", mode_opts, back=False)
    m = ask_choice("Modo", 2, allow_zero=False)
    mode_flag = "" if m == 1 else "-active"

    out_file = out_dir / "dns_amass.txt"
    cmd = f"amass enum {mode_flag} -d {domain} -o {out_file}"
    info(f"Comando: {Y}{cmd}{RST}")

    if jobs and ask_yes_no("Eseguire in background?", default=True):
        jobs.submit(f"amass: {domain}", cmd, out_file, timeout=900)
        return set()

    output, _ = run_live(cmd, timeout=900)
    hosts = set(h.strip() for h in output.split("\n") if domain in h)
    if hosts:
        found(f"Subdomini trovati: {len(hosts)}")
    return hosts


def _theharvester(target_ip, domain, out_dir, db, jobs, session) -> set:
    section("theHarvester — OSINT Email/Host/IP")
    if not domain:
        domain = ask_string("Dominio target")
    if not tool_ok("theHarvester") and not tool_ok("theharvester"):
        warn("theHarvester non trovato.")
        return set()

    sources = "baidu,bing,certspotter,crtsh,dnsdumpster,hackertarget,rapiddns,sublist3r,threatcrowd,threatminer,trello"
    bin_name = "theHarvester" if tool_ok("theHarvester") else "theharvester"
    cmd = f"{bin_name} -d {domain} -l 500 -b {sources} -f {out_dir}/theharvester_{domain}"
    info(f"Comando: {Y}{cmd}{RST}")

    if jobs and ask_yes_no("Eseguire in background?", default=True):
        jobs.submit(f"theHarvester: {domain}", cmd, out_dir / f"theharvester_{domain}.txt", timeout=300)
        return set()

    output, _ = run_live(cmd, timeout=300)
    hosts = set(re.findall(r"[\w\.-]+\." + re.escape(domain), output))
    emails = set(re.findall(r"[\w\.\-+]+@[\w\.\-]+\." + re.escape(domain), output))
    if hosts:
        found(f"Host trovati: {len(hosts)}")
    if emails:
        found(f"Email trovate: {len(emails)}")
        for e in sorted(emails):
            ok(f"  {M}{e}{RST}")
        if db:
            for e in emails:
                db.add_loot("email", e, host_ip=target_ip)
    return hosts


def _dnsrecon(target_ip, domain, out_dir, db, jobs, session) -> set:
    section("dnsrecon — Zone Transfer + Brute Force")
    if not domain:
        domain = ask_string("Dominio target")
    if not tool_ok("dnsrecon"):
        warn("dnsrecon non trovato. Installa: pip install dnsrecon")
        return set()

    out_file = out_dir / "dns_dnsrecon.txt"
    cmd = f"dnsrecon -d {domain} -t std,brt,axfr -o {out_file} --xml {out_dir}/dnsrecon.xml 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")
    output, _ = run_live(cmd, timeout=300)
    hosts = set(re.findall(r"[\w\.-]+\." + re.escape(domain), output))
    if hosts:
        found(f"Record DNS trovati: {len(hosts)}")
    return hosts


def _whois(target_ip, domain, out_dir, db, jobs, session) -> set:
    section("WHOIS — Registrante dominio/IP")
    target = domain or target_ip
    out, _, _ = run(f"whois {target}", timeout=30)
    save_output(out_dir, "whois.txt", f"# whois {target}\n# {now_ts()}\n\n{out}")
    # Estrai info utili
    for line in out.split("\n"):
        ll = line.lower()
        if any(k in ll for k in ("registrant", "org:", "name:", "email:", "admin")):
            info(f"  {DIM}{line.strip()}{RST}")
    return set()


def _crtsh(target_ip, domain, out_dir, db, jobs, session) -> set:
    section("crt.sh — Certificate Transparency")
    if not domain:
        domain = ask_string("Dominio target")

    import urllib.request, json
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        info(f"Query: {url}")
        with urllib.request.urlopen(url, timeout=20) as resp:
            data = json.loads(resp.read())
        names = set()
        for entry in data:
            name = entry.get("name_value", "")
            for n in name.split("\n"):
                n = n.strip().lstrip("*.")
                if n and domain in n:
                    names.add(n)
        if names:
            found(f"Certificati trovati: {len(names)} nomi")
            for n in sorted(names):
                ok(f"  {C}{n}{RST}")
            save_output(out_dir, "crtsh.txt", "\n".join(sorted(names)))
        return names
    except Exception as e:
        err(f"crt.sh error: {e}")
        return set()


def _zone_transfer(target_ip, domain, out_dir, db, jobs, session) -> set:
    section("AXFR — Zone Transfer")
    if not domain:
        domain = ask_string("Dominio target")
    hosts = set()
    ns_out, _, _ = run(f"dig +short NS {domain}", timeout=15)
    ns_servers = [n.strip().rstrip(".") for n in ns_out.split("\n") if n.strip()]
    if not ns_servers:
        warn("Nessun NS trovato per il dominio.")
        return hosts
    for ns in ns_servers:
        info(f"Tentativo zone transfer da {ns}...")
        out, _, rc = run(f"dig AXFR @{ns} {domain}", timeout=20)
        if "Transfer failed" not in out and rc == 0:
            found(f"Zone transfer riuscito da {ns}!")
            save_output(out_dir, f"axfr_{ns}.txt", out)
            hosts.update(re.findall(r"([\w\.-]+)\s+\d+\s+IN\s+A\s+", out))
        else:
            warn(f"  {ns} — transfer rifiutato o fallito.")
    return hosts


def _dns_brute(target_ip, domain, out_dir, db, jobs, session) -> set:
    section("DNS Brute Force — ffuf/gobuster")
    if not domain:
        domain = ask_string("Dominio target")

    from modules.output.utils import get_wordlist
    wl = get_wordlist("vhost")
    if not wl:
        wl = ask_string("Path wordlist per subdomini")

    tool = None
    for t in ("ffuf", "gobuster"):
        if tool_ok(t):
            tool = t
            break

    if not tool:
        warn("ffuf o gobuster non trovati.")
        return set()

    out_file = out_dir / "dns_brute.txt"
    if tool == "ffuf":
        cmd = f"ffuf -u http://{domain} -H 'Host: FUZZ.{domain}' -w {wl} -mc 200,301,302,403 -o {out_file} -of csv -s"
    else:
        cmd = f"gobuster dns -d {domain} -w {wl} -o {out_file} -t 50 -q"

    info(f"Comando: {Y}{cmd}{RST}")

    if jobs and ask_yes_no("Eseguire in background?", default=True):
        jobs.submit(f"dns_brute: {domain}", cmd, out_file, timeout=600)
        return set()

    output, _ = run_live(cmd, timeout=600)
    hosts = set(re.findall(r"[\w\.-]+\." + re.escape(domain), output))
    if hosts:
        found(f"Subdomini trovati: {len(hosts)}")
    return hosts


# ── Helpers ───────────────────────────────────────────────────────────────────

def _quick_reverse(ip: str) -> str:
    out, _, _ = run(f"dig +short -x {ip}", timeout=10)
    h = out.strip().rstrip(".")
    return h if h and ";" not in h else ""


def _guess_domain(hostnames: set) -> str:
    for h in hostnames:
        parts = h.split(".")
        if len(parts) >= 2:
            return ".".join(parts[-2:])
    return ""


def _save_and_log(filename, content, out_dir, db, ip, module):
    save_output(out_dir, filename, content)
    if db:
        db.log_action(module, f"saved: {filename}", host_ip=ip)
