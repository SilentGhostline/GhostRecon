# -*- coding: utf-8 -*-
"""
nmap_scan.py — GhostRecon
Tutti i tipi di scansione nmap — sincroni + background job.
"""

from pathlib import Path
from modules.output.ui import (
    section, info, ok, warn, err, found, tip, print_module_banner,
    print_menu, ask_choice, ask_string, ask_yes_no, confirm_action, pause,
    C, Y, G, R, M, W, BOLD, RST, DIM
)
from modules.output.utils import (
    run_live, save_output, extract_ports, extract_ports_udp, now_ts, check_known_vuln
)
from modules.output.alert_engine import analyze_and_alert, check_service_defaults

NMAP_SCANS = [
    # (nome, descrizione, flags, out_file, timeout)
    ("Fast Scan",             "Top 1000 TCP | -sV -sC --open -T4 -Pn",              "-sV -sC --open -T4 -Pn",                                  "nmap_fast.txt",       300),
    ("Full Port Scan",        "65535 porte | -p- --open -T4 -Pn",                   "-p- --open -T4 -Pn",                                      "nmap_full.txt",       900),
    ("Version + Scripts",     "Porte custom | -sV -sC -Pn",                         "-sV -sC -Pn",                                             "nmap_versions.txt",   300),
    ("OS Detection",          "OS fingerprint | -O -Pn",                            "-O -Pn",                                                  "nmap_os.txt",         120),
    ("Vuln Scripts",          "CVE/vuln su porte note | --script vuln",             "--script vuln -Pn -T4",                                   "nmap_vuln.txt",       600),
    ("SMB Scripts",           "Enum SMB completa",                                  "-p 139,445 --script smb-enum-shares,smb-enum-users,smb-os-discovery,smb-security-mode,smb2-security-mode,smb-vuln-ms17-010 -Pn", "nmap_smb.txt", 180),
    ("SMB Vuln (EternalBlue)","MS17-010, MS08-067",                                 "-p 445 --script smb-vuln-ms17-010,smb-vuln-ms08-067,smb-vuln-cve2009-3103 -Pn",   "nmap_smb_vuln.txt",   120),
    ("UDP Top 100",           "UDP scan top 100 | -sU",                             "-sU --top-ports 100 -Pn -T4",                             "nmap_udp.txt",        400),
    ("Stealth SYN Scan",      "Half-open SYN | -sS (root)",                         "-sS --open -T4 -Pn",                                      "nmap_stealth.txt",    300),
    ("Aggressive",            "OS+versioni+script+traceroute | -A",                 "-A -Pn -T4",                                              "nmap_aggressive.txt", 500),
    ("HTTP/HTTPS Scripts",    "Web enum via nmap",                                  "-p 80,443,8080,8443,8000 --script http-methods,http-title,http-headers,http-auth-finder -Pn", "nmap_http.txt", 120),
    ("FTP Scripts",           "FTP anon+bounce+vuln",                               "-p 21 --script ftp-anon,ftp-bounce,ftp-syst,ftp-vsftpd-backdoor -Pn",            "nmap_ftp.txt",        60),
    ("LDAP/Kerberos",         "Enum LDAP+Kerberos AD | -p 88,389,636",             "-p 88,389,636,3268,3269 --script ldap-rootdse,krb5-enum-users -Pn",              "nmap_ldap_kerb.txt",  120),
    ("SSH Scripts",           "SSH versione+auth+vuln",                             "-p 22 --script ssh-auth-methods,ssh-hostkey,sshv1 -Pn",                          "nmap_ssh.txt",        60),
    ("SNMP Scripts",          "SNMP community strings",                             "-sU -p 161 --script snmp-info,snmp-sysdescr,snmp-win32-services -Pn",           "nmap_snmp.txt",       120),
    ("RDP Scripts",           "RDP enum + vuln",                                    "-p 3389 --script rdp-enum-encryption,rdp-vuln-ms12-020 -Pn",                    "nmap_rdp.txt",        60),
    ("Database Ports",        "MySQL/MSSQL/Oracle/Redis/Mongo",                     "-p 1433,3306,5432,1521,6379,27017,5984 --script *-info,*-databases -Pn",        "nmap_db.txt",         180),
    ("Firewall Evasion",      "Frammentazione + decoy | -f -D RND:5",              "-sS -f -D RND:5 --open -T2 -Pn",                                                "nmap_evasion.txt",    600),
    ("Scan Personalizzato",   "Inserisci flags manualmente",                        "CUSTOM",                                                  "nmap_custom.txt",     600),
]


def menu_nmap(session, jobs=None) -> list:
    target_ip = session.active_ip
    out_dir   = session.out_dir
    db        = session.db

    print_module_banner(
        "NMAP SCAN MODULE",
        f"GhostRecon · target: {target_ip}",
        color=C
    )

    while True:
        if session.ports:
            info(f"Porte note: {', '.join(p for p, _ in session.ports[:12])}" +
                 ("..." if len(session.ports) > 12 else ""))
        else:
            warn("Nessuna porta nota — esegui almeno un fast scan.")

        opts = [(s[0], s[1]) for s in NMAP_SCANS]
        print_menu("NMAP SCANS", opts, back=True)

        print(f"\n  {DIM}Prefix 'b' + numero per eseguire in background (es: b2){RST}")
        raw = input(f"\n  {C}❯{RST} Selezione: ").strip().lower()

        if raw == "0":
            break

        background = raw.startswith("b")
        try:
            choice = int(raw.lstrip("b"))
        except ValueError:
            warn("Input non valido.")
            continue

        if not (1 <= choice <= len(NMAP_SCANS)):
            warn("Numero fuori range.")
            continue

        scan = NMAP_SCANS[choice - 1]
        new_ports = _run_nmap_scan(
            scan, target_ip, out_dir, session.ports, db,
            background=background, jobs=jobs
        )

        if not background and new_ports:
            added = session.merge_ports(new_ports)
            for p, s in added:
                found(f"Nuova porta: {Y}{p}/tcp{RST} → {s}")
                check_service_defaults(target_ip, p, s, db=db)

        if not background:
            pause()

    return session.ports


def _run_nmap_scan(scan, target_ip, out_dir, known_ports, db,
                   background=False, jobs=None):
    name, desc, flags, out_file, timeout = scan

    section(f"NMAP — {name}")
    info(f"Descrizione: {desc}")

    port_arg = ""

    if flags == "CUSTOM":
        flags = ask_string("Flag nmap (es. -sV -p 22,80 -T4)")
        out_file = "nmap_custom.txt"

    if "porte custom" in desc.lower() or name == "Version + Scripts":
        if known_ports:
            default_ports = ",".join(p for p, _ in known_ports)
            custom = ask_string(
                f"Porte [{DIM}{default_ports}{RST}]",
                default=default_ports, allow_empty=True
            )
            port_arg = f"-p {custom}"
        else:
            custom = ask_string("Porte (es. 22,80,443)")
            port_arg = f"-p {custom}"

    if "--script vuln" in flags and known_ports:
        port_arg = f"-p {','.join(p for p, _ in known_ports)}"
        info(f"Vuln scan su porte note: {port_arg}")
    elif "--script vuln" in flags:
        warn("Nessuna porta nota — vuln scan su top 1000.")

    cmd = " ".join(f"nmap {flags} {port_arg} {target_ip}".split())
    out_path = out_dir / out_file

    info(f"Comando: {Y}{cmd}{RST}")

    if background:
        if jobs is None:
            warn("JobManager non disponibile — eseguo in foreground.")
        else:
            job = jobs.submit(
                name=f"nmap: {name}",
                cmd=cmd,
                out_file=out_path,
                timeout=timeout
            )
            if db:
                db.log_action("nmap", f"bg_start: {name}", cmd, target_ip)
            ok(f"Job avviato in background [{job.id}]")
            return []

    if not confirm_action(cmd):
        warn("Scansione annullata.")
        return []

    info("Avvio scansione...\n")
    output, rc = run_live(cmd, timeout=timeout)

    header = (f"# GhostRecon — {name}\n"
              f"# Comando : {cmd}\n"
              f"# Data    : {now_ts()}\n"
              f"# Target  : {target_ip}\n"
              f"{'─'*60}\n\n")
    save_output(out_dir, out_file, header + output)

    new_ports = extract_ports(output)
    if new_ports:
        found(f"Porte trovate: {len(new_ports)}")
        for p, s in new_ports:
            ok(f"  {Y}{p}/tcp{RST} → {s}")
    else:
        warn("Nessuna porta aperta trovata.")

    # Alert vulnerabilità
    vulns = analyze_and_alert(output, target_ip, module="nmap", db=db)
    if vulns:
        found(f"{len(vulns)} vulnerabilità rilevate — controlla alert!")

    # OS hints
    if "Windows" in output and "Running:" in output:
        info(f"OS rilevato nell'output: Windows")
    elif "Linux" in output and "Running:" in output:
        info(f"OS rilevato nell'output: Linux")

    if db:
        db.log_action("nmap", f"scan_complete: {name}", f"{len(new_ports)} ports", target_ip)

    return new_ports
