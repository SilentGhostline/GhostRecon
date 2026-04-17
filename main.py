#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
main.py — GhostRecon v3.0
Entry point principale. Menu interattivo completo.

Author  : dderosa | SilentGhostline
GitHub  : github.com/SilentGhostline/ghostrecon
HTB     : SilentGhostline
LinkedIn: linkedin.com/in/dderosa87

Usage:
    sudo python3 main.py
    sudo python3 main.py -t 10.10.11.100
    sudo python3 main.py -t 10.10.11.100 --os windows --scope gray
    sudo python3 main.py --resume ./ghostrecon_10_10_11_100_20240101/session.json
"""

import sys
import os
import argparse
import signal
import traceback

# ─── Path setup ──────────────────────────────────────────────────────────────
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from modules.output.ui import (
    print_banner, section, info, ok, warn, err, found, tip,
    print_menu, ask_choice, ask_string, ask_yes_no, pause,
    scope_badge, os_badge, print_jobs_bar,
    C, Y, G, R, M, W, BOLD, RST, DIM
)
from modules.core.session import SessionManager
from modules.core.job_manager import JobManager
from modules.output.report import generate_report


# ─── Signal handler ──────────────────────────────────────────────────────────
def _sigint_handler(sig, frame):
    print(f"\n\n  {Y}Ctrl+C rilevato — salvo sessione e uscita...{RST}")
    sys.exit(0)

signal.signal(signal.SIGINT, _sigint_handler)


# ─── Argparse ─────────────────────────────────────────────────────────────────
def parse_args():
    p = argparse.ArgumentParser(
        description="GhostRecon v3.0 — Professional Penetration Testing Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python3 main.py
  sudo python3 main.py -t 10.10.11.100
  sudo python3 main.py -t 10.10.11.100 --os windows --scope gray
  sudo python3 main.py --resume ./recon_10_10_11_100_20240101/session.json
        """
    )
    p.add_argument("-t", "--target",  help="IP target (o CIDR es. 10.10.10.0/24)")
    p.add_argument("--os",            choices=["auto","linux","windows","cloud"], default="auto")
    p.add_argument("--scope",         choices=["black","gray","white"], default="black")
    p.add_argument("--add-host",      nargs="+", dest="add_host", help="Hostname noti")
    p.add_argument("--resume",        help="Riprendi sessione da session.json")
    p.add_argument("--no-color",      action="store_true", help="Disabilita colori ANSI")
    return p.parse_args()


# ─── Main menu ────────────────────────────────────────────────────────────────
def main_menu(session: SessionManager, jobs: JobManager):
    """Menu principale — rimane in loop fino a uscita."""
    while True:
        print_banner()
        session.print_status_bar()

        # Costruisci menu dinamicamente in base a OS/scope
        os_type = session.os_type.lower()
        scope   = session.scope

        opts_recon = [
            ("Nmap Scan",               "Tutte le scansioni nmap",               ""),
            ("DNS Recon",               "DNS, subdomini, zone transfer",          ""),
            ("Web Enumeration",         "gobuster, ffuf, nikto, wpscan, nuclei",  ""),
            ("OSINT",                   "Shodan, censys, dorks, Hunter.io",       ""),
        ]

        opts_windows = [
            ("SMB Enumeration",         "enum4linux, CME, smbclient, smbmap",    ""),
            ("LDAP / AD Enum",          "ldapsearch, windapsearch, dump",         ""),
            ("Kerberos Attacks",        "kerbrute, AS-REP, Kerberoasting",        ""),
            ("BloodHound / AD Graph",   "bloodhound-python, cypher queries",      ""),
            ("Lateral Movement",        "secretsdump, psexec, evil-winrm",        ""),
        ]

        opts_linux = [
            ("Linux Enumeration",       "SSH, FTP, NFS, SNMP, SMTP",             ""),
            ("Privilege Escalation",    "linpeas, pspy, SUID, sudo, crontab",    ""),
        ]

        opts_cloud = [
            ("AWS Enumeration",         "metadata, IAM, S3, EC2, Lambda",        ""),
            ("Azure Enumeration",       "IMDS, AAD, storage, Key Vault",         ""),
            ("GCP Enumeration",         "metadata, IAM, GCS, GCR",               ""),
        ]

        opts_post = [
            ("Post-Exploitation",       "creds, hash crack, exploit suggest",     ""),
            ("AI Assistant",            "Analisi AI (stub — pronta per Ollama)",  ""),
        ]

        opts_util = [
            ("Job Manager",             "Stato job in background",               ""),
            ("Generate Report",         "TXT + MD + HTML dark-themed",           ""),
            ("Switch Target",           "Cambia IP target attivo",               ""),
            ("Save Session",            "Salva sessione su JSON",                ""),
        ]

        # Assembla menu con separatori visivi
        all_opts = opts_recon + opts_windows + opts_linux + opts_cloud + opts_post + opts_util

        print(f"  {DIM}── RECON / NETWORK ──────────────────────────────────────{RST}")
        print_menu_inline(opts_recon, start=1)
        print(f"  {DIM}── WINDOWS / ACTIVE DIRECTORY ───────────────────────────{RST}")
        print_menu_inline(opts_windows, start=len(opts_recon)+1)
        print(f"  {DIM}── LINUX / UNIX ─────────────────────────────────────────{RST}")
        print_menu_inline(opts_linux, start=len(opts_recon)+len(opts_windows)+1)
        print(f"  {DIM}── CLOUD ────────────────────────────────────────────────{RST}")
        print_menu_inline(opts_cloud, start=len(opts_recon)+len(opts_windows)+len(opts_linux)+1)
        print(f"  {DIM}── POST-EXPLOITATION ────────────────────────────────────{RST}")
        print_menu_inline(opts_post, start=len(opts_recon)+len(opts_windows)+len(opts_linux)+len(opts_cloud)+1)
        print(f"  {DIM}── UTILITY ──────────────────────────────────────────────{RST}")
        print_menu_inline(opts_util, start=len(all_opts)-len(opts_util)+1)
        print(f"\n  {Y}{BOLD} 0{RST}  {DIM}← Esci (salva sessione){RST}")
        print()

        choice = ask_choice("Selezione", len(all_opts))

        # Active jobs in background
        active = jobs.active_jobs_summary()
        if active:
            print_jobs_bar(active)

        try:
            _dispatch(choice, all_opts, session, jobs)
        except KeyboardInterrupt:
            warn("Interruzione — ritorno al menu principale.")
        except Exception as exc:
            err(f"Errore nel modulo: {exc}")
            if ask_yes_no("Mostrare traceback?", default=False):
                traceback.print_exc()
            pause()

        if choice == 0:
            _on_exit(session, jobs)
            break


def _dispatch(choice: int, all_opts: list, session: SessionManager, jobs: JobManager):
    """Dispatch scelta verso modulo corretto."""
    # Indici assoluti (1-based)
    R1, R2, R3, R4 = 1, 2, 3, 4
    W1, W2, W3, W4, W5 = 5, 6, 7, 8, 9
    L1, L2 = 10, 11
    C1, C2, C3 = 12, 13, 14
    P1, P2 = 15, 16
    U1, U2, U3, U4 = 17, 18, 19, 20

    if choice == 0:
        return

    elif choice == R1:
        from modules.recon.nmap_scan import menu_nmap
        menu_nmap(session, jobs)

    elif choice == R2:
        from modules.recon.dns_recon import menu_dns
        menu_dns(session, jobs)

    elif choice == R3:
        from modules.recon.web_enum import menu_web
        menu_web(session, jobs)

    elif choice == R4:
        from modules.recon.osint import menu_osint
        menu_osint(session, jobs)

    elif choice == W1:
        from modules.windows.smb_enum import menu_smb
        menu_smb(session, jobs)

    elif choice == W2:
        from modules.windows.ldap_enum import menu_ldap
        menu_ldap(session, jobs)

    elif choice == W3:
        from modules.windows.kerberos import menu_kerberos
        menu_kerberos(session, jobs)

    elif choice == W4:
        from modules.windows.bloodhound import menu_bloodhound
        menu_bloodhound(session, jobs)

    elif choice == W5:
        from modules.windows.pass_attacks import menu_pass_attacks
        menu_pass_attacks(session, jobs)

    elif choice == L1:
        from modules.linux.linux_enum import menu_linux_enum
        menu_linux_enum(session, jobs)

    elif choice == L2:
        from modules.linux.privesc import menu_privesc
        menu_privesc(session, jobs)

    elif choice == C1:
        from modules.cloud.aws_enum import menu_aws
        menu_aws(session, jobs)

    elif choice == C2:
        from modules.cloud.azure_enum import menu_azure
        menu_azure(session, jobs)

    elif choice == C3:
        from modules.cloud.gcp_enum import menu_gcp
        menu_gcp(session, jobs)

    elif choice == P1:
        from modules.post.post_exploit import menu_post
        menu_post(session, jobs)

    elif choice == P2:
        from ai_stub import menu_ai
        menu_ai(session, session.db)

    elif choice == U1:
        jobs.interactive_menu()

    elif choice == U2:
        if session.db:
            path = generate_report(session, session.db)
            ok(f"Report HTML: {C}{path}{RST}")
        else:
            warn("DB non disponibile — avvia una sessione completa.")

    elif choice == U3:
        new_ip = ask_string("Nuovo IP target")
        session.switch_target(new_ip)

    elif choice == U4:
        path = session.save()
        ok(f"Sessione salvata: {C}{path}{RST}")

    else:
        warn("Opzione non valida.")


def print_menu_inline(opts: list, start: int = 1):
    """Stampa opzioni menu senza box, numerate da start."""
    for i, opt in enumerate(opts, start):
        name = opt[0]
        desc = opt[1] if len(opt) > 1 else ""
        tag  = f" {M}[NEW]{RST}" if len(opt) > 2 and opt[2] == "new" else ""
        print(f"  {Y}{BOLD}{i:>2}{RST}  {W}{name:<28}{RST} {DIM}{desc}{RST}{tag}")


def _on_exit(session: SessionManager, jobs: JobManager):
    """Cleanup all'uscita: salva sessione, genera report, ferma jobs."""
    section("USCITA — GhostRecon")

    # Ferma job attivi
    active = jobs.active_jobs_summary()
    if active:
        warn(f"Ci sono {len(active)} job in background.")
        if ask_yes_no("Attendere completamento?", default=False):
            jobs.wait_all(timeout=300)
        else:
            for j in jobs.list_jobs():
                if j.status == "RUNNING":
                    j.kill()

    # Salva sessione
    path = session.save()
    ok(f"Sessione salvata: {C}{path}{RST}")

    # Offri report
    if session.db and ask_yes_no("Generare report HTML finale?", default=True):
        try:
            report_path = generate_report(session, session.db)
            ok(f"Report: {C}{report_path}{RST}")
        except Exception as e:
            err(f"Errore generazione report: {e}")

    # DB summary finale
    if session.db:
        from modules.post.post_exploit import _db_summary
        _db_summary(session.db)
        session.db.close()

    jobs.shutdown()
    print(f"\n  {R}{BOLD}☠  GhostRecon — sessione terminata.  ☠{RST}")
    print(f"  {DIM}dderosa | SilentGhostline | github.com/SilentGhostline/ghostrecon{RST}\n")


# ─── Entry point ──────────────────────────────────────────────────────────────
def main():
    args = parse_args()

    if args.no_color:
        # Disabilita ANSI (ridefinisci costanti a stringa vuota)
        import modules.output.ui as _ui
        for attr in ["R","G","Y","B","M","C","W","BOLD","DIM","BLINK","RST","UNDER"]:
            setattr(_ui, attr, "")

    # Sessione
    session = SessionManager()
    session.interactive_setup(args)

    # Job manager — collegalo alla sessione per status bar
    jobs = JobManager(max_workers=4, db=session.db)
    session._jobs_ref = jobs

    # Avvia main loop
    main_menu(session, jobs)


if __name__ == "__main__":
    main()
