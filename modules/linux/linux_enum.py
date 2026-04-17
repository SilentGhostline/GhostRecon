# -*- coding: utf-8 -*-
"""
linux_enum.py — GhostRecon
Linux/Unix enumeration: SSH, FTP, NFS, SNMP, SMTP, RPC.
"""

import re
from pathlib import Path
from modules.output.ui import (
    section, info, ok, warn, err, found, tip, print_module_banner,
    print_menu, ask_choice, ask_string, ask_yes_no, pause,
    C, Y, G, R, M, W, BOLD, RST, DIM
)
from modules.output.utils import run, run_live, save_output, tool_ok, get_wordlist, now_ts
from modules.output.alert_engine import analyze_and_alert, check_service_defaults


def menu_linux_enum(session, jobs=None):
    target_ip = session.active_ip
    out_dir   = session.out_dir
    db        = session.db

    print_module_banner(
        "LINUX / UNIX ENUMERATION",
        f"GhostRecon · target: {target_ip}",
        color=G
    )

    opts = [
        ("SSH enum",           "Versione, auth methods, banner",            ""),
        ("FTP enum",           "Anon login, versione, listing",             ""),
        ("NFS enum",           "showmount, esporta shares NFS",             ""),
        ("SNMP enum",          "Community strings, MIB walk",               ""),
        ("SMTP enum",          "VRFY/EXPN utenti, open relay",             ""),
        ("RPC enum",           "rpcinfo, NFS, portmapper",                 ""),
        ("rsync enum",         "Lista moduli rsync",                        ""),
        ("IMAP/POP3 enum",     "Banner + auth methods",                    ""),
        ("Finger enum",        "Utenti via finger protocol",                ""),
        ("Lynis (se accesso)", "Audit sistema locale con Lynis",            "new"),
    ]

    while True:
        print_menu("LINUX ENUM", opts, back=True)
        choice = ask_choice("Selezione", len(opts))
        if choice == 0:
            break
        elif choice == 1:
            _ssh_enum(target_ip, out_dir, db, jobs)
        elif choice == 2:
            _ftp_enum(target_ip, out_dir, db)
        elif choice == 3:
            _nfs_enum(target_ip, out_dir, db)
        elif choice == 4:
            _snmp_enum(target_ip, out_dir, db, jobs)
        elif choice == 5:
            _smtp_enum(target_ip, out_dir, db)
        elif choice == 6:
            _rpc_enum(target_ip, out_dir, db)
        elif choice == 7:
            _rsync_enum(target_ip, out_dir, db)
        elif choice == 8:
            _imap_pop3_enum(target_ip, out_dir, db)
        elif choice == 9:
            _finger_enum(target_ip, out_dir, db)
        elif choice == 10:
            _lynis_tips()
        pause()


def _ssh_enum(target_ip, out_dir, db, jobs):
    section("SSH Enumeration")
    cmds = [
        (f"nmap -p 22 --script ssh-auth-methods,ssh-hostkey,sshv1,ssh2-enum-algos -Pn {target_ip}", "nmap_ssh.txt", 60),
        (f"ssh -v -o 'BatchMode=yes' -o 'StrictHostKeyChecking=no' root@{target_ip} 2>&1 | head -30", "ssh_version.txt", 15),
    ]
    for cmd, fname, timeout in cmds:
        info(f"Comando: {Y}{cmd}{RST}")
        out, _ = run_live(cmd, timeout=timeout)
        save_output(out_dir, fname, out)
        analyze_and_alert(out, target_ip, port="22", module="ssh", db=db)

    # Brute force
    if ask_yes_no("Avviare SSH brute force?", default=False):
        wl_u = get_wordlist("users") or ask_string("Wordlist utenti")
        wl_p = get_wordlist("passwords") or ask_string("Wordlist password")
        cmd = f"hydra -L {wl_u} -P {wl_p} ssh://{target_ip} -t 4 -o {out_dir}/ssh_hydra.txt 2>&1"
        warn("SSH brute force — potrebbe triggerare fail2ban!")
        if jobs and ask_yes_no("In background?", default=True):
            jobs.submit("ssh_brute", cmd, out_dir / "ssh_hydra.txt", timeout=1800)
        else:
            run_live(cmd, timeout=1800)


def _ftp_enum(target_ip, out_dir, db):
    section("FTP Enumeration")
    # Test anonimo
    cmd_anon = f"echo 'ls -la' | ftp -n -v {target_ip} 2>&1"
    out, _, _ = run(f"nmap -p 21 --script ftp-anon,ftp-syst,ftp-bounce,ftp-vsftpd-backdoor -Pn {target_ip} 2>&1", timeout=60)
    print(out)
    save_output(out_dir, "ftp_nmap.txt", out)

    if "ftp-anon" in out.lower() and "anonymous ftp login allowed" in out.lower():
        from modules.output.ui import alert_high
        alert_high("Anonymous FTP Login", f"host: {target_ip} port: 21")
        if db:
            db.add_vuln(target_ip, "Anonymous FTP", cvss=6.5, port="21",
                        desc="FTP anonimo abilitato")
        # Lista files
        out2, _, _ = run(f"ftp -n -v {target_ip} <<EOF\nuser anonymous anonymous@\nls -la\nbye\nEOF\n", timeout=30)
        if out2:
            print(out2)
            save_output(out_dir, "ftp_anon_list.txt", out2)

    analyze_and_alert(out, target_ip, port="21", module="ftp", db=db)


def _nfs_enum(target_ip, out_dir, db):
    section("NFS Enumeration")
    if not tool_ok("showmount"):
        warn("showmount non trovato. Installa: apt install nfs-common")
    else:
        cmd = f"showmount -e {target_ip} 2>&1"
        info(f"Comando: {Y}{cmd}{RST}")
        out, _ = run_live(cmd, timeout=20)
        save_output(out_dir, "nfs_showmount.txt", out)

        # Cerca share world-readable
        shares = re.findall(r"(/\S+)\s+([\d\./*]+)", out)
        for share, allowed in shares:
            if "*" in allowed or "0.0.0.0" in allowed:
                from modules.output.ui import alert_high
                alert_high("NFS World-Readable Share", f"Share: {share} allowed: {allowed}")
                if db:
                    db.add_vuln(target_ip, "NFS World-Readable", cvss=7.5,
                                port="2049", desc=f"Share: {share}")
            ok(f"  Share: {Y}{share}{RST} → {allowed}")
            tip(f"Mount: mount -t nfs {target_ip}:{share} /mnt/nfs_tmp")

    # nmap NFS
    out2, _, _ = run(f"nmap -p 111,2049 --script nfs-ls,nfs-showmount,nfs-statfs -Pn {target_ip} 2>&1", timeout=60)
    save_output(out_dir, "nfs_nmap.txt", out2)
    print(out2)


def _snmp_enum(target_ip, out_dir, db, jobs):
    section("SNMP Enumeration")
    communities = ["public", "private", "manager", "community", "admin", "cisco"]
    community = ask_string(f"Community string (test: {', '.join(communities[:3])})", default="public")

    if tool_ok("snmpwalk"):
        cmd = f"snmpwalk -v2c -c {community} {target_ip} 2>&1"
        info(f"Comando: {Y}{cmd}{RST}")
        if jobs and ask_yes_no("In background?", default=True):
            jobs.submit("snmpwalk", cmd, out_dir / "snmp_walk.txt", timeout=300)
        else:
            out, _ = run_live(cmd, timeout=300)
            save_output(out_dir, "snmp_walk.txt", out)
    else:
        warn("snmpwalk non trovato. Installa: apt install snmp")

    # nmap SNMP scripts
    cmd2 = f"nmap -sU -p 161 --script snmp-info,snmp-sysdescr,snmp-win32-services,snmp-interfaces -Pn {target_ip} 2>&1"
    out2, _ = run_live(cmd2, timeout=120)
    save_output(out_dir, "snmp_nmap.txt", out2)

    # onesixtyone community brute
    if tool_ok("onesixtyone") and ask_yes_no("Brute force community strings?", default=False):
        wl_path = "/usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt"
        if Path(wl_path).exists():
            cmd3 = f"onesixtyone -c {wl_path} {target_ip} 2>&1"
            out3, _ = run_live(cmd3, timeout=60)
            save_output(out_dir, "snmp_communities.txt", out3)

    check_service_defaults(target_ip, "161", "snmp", db=db)


def _smtp_enum(target_ip, out_dir, db):
    section("SMTP Enumeration")
    cmd = f"nmap -p 25,465,587 --script smtp-enum-users,smtp-commands,smtp-open-relay -Pn {target_ip} 2>&1"
    out, _ = run_live(cmd, timeout=60)
    save_output(out_dir, "smtp_nmap.txt", out)
    analyze_and_alert(out, target_ip, port="25", module="smtp", db=db)

    if ask_yes_no("Tentare VRFY/EXPN enum utenti?", default=True):
        wl = get_wordlist("users") or ask_string("Wordlist utenti")
        if tool_ok("smtp-user-enum"):
            cmd2 = f"smtp-user-enum -M VRFY -U {wl} -t {target_ip} 2>&1"
            out2, _ = run_live(cmd2, timeout=120)
            save_output(out_dir, "smtp_user_enum.txt", out2)
            users = re.findall(r"(\w+)\s+exists", out2)
            if users:
                found(f"Utenti SMTP trovati: {users}")
        else:
            warn("smtp-user-enum non trovato. Installa: apt install smtp-user-enum")


def _rpc_enum(target_ip, out_dir, db):
    section("RPC / portmapper Enumeration")
    cmds = [
        f"rpcinfo -p {target_ip} 2>&1",
        f"nmap -p 111 --script rpcinfo -Pn {target_ip} 2>&1",
    ]
    output_all = ""
    for cmd in cmds:
        info(f"Comando: {Y}{cmd}{RST}")
        out, _ = run_live(cmd, timeout=30)
        output_all += out + "\n"
    save_output(out_dir, "rpc_enum.txt", output_all)


def _rsync_enum(target_ip, out_dir, db):
    section("rsync Enumeration")
    cmd = f"rsync --list-only rsync://{target_ip}/ 2>&1"
    out, _ = run_live(cmd, timeout=20)
    save_output(out_dir, "rsync_modules.txt", out)
    modules = re.findall(r"(\w[\w/]+)\s+", out)
    if modules:
        found(f"Moduli rsync trovati: {modules}")
        for m in modules:
            tip(f"rsync -av rsync://{target_ip}/{m}/ /tmp/rsync_{m}/")
            if db:
                db.add_loot("rsync_module", m, host_ip=target_ip)


def _imap_pop3_enum(target_ip, out_dir, db):
    section("IMAP / POP3 Enumeration")
    cmd = f"nmap -p 110,143,993,995 --script imap-capabilities,pop3-capabilities,imap-ntlm-info,pop3-ntlm-info -Pn {target_ip} 2>&1"
    out, _ = run_live(cmd, timeout=60)
    save_output(out_dir, "imap_pop3_nmap.txt", out)
    analyze_and_alert(out, target_ip, module="mail", db=db)


def _finger_enum(target_ip, out_dir, db):
    section("Finger Protocol Enumeration")
    if not tool_ok("finger"):
        warn("finger non trovato.")
        return
    users_to_try = ["root", "admin", "daemon", "bin", "sys", "nobody"]
    output = ""
    for u in users_to_try:
        out, _, rc = run(f"finger {u}@{target_ip} 2>&1", timeout=10)
        if rc == 0 and out.strip():
            ok(f"  {Y}{u}{RST}: {out.strip()[:60]}")
            output += f"\n# {u}\n{out}"
    save_output(out_dir, "finger_enum.txt", output)


def _lynis_tips():
    section("Lynis — Linux Security Audit")
    print(f"\n  {B}Lynis su host compromesso:{RST}\n")
    cmds = [
        "lynis audit system --quick 2>&1 | tee /tmp/lynis_report.txt",
        "lynis audit system --pentest 2>&1",
        "# Copia report: scp user@target:/tmp/lynis_report.txt ./",
    ]
    for cmd in cmds:
        print(f"  {Y}>{RST} {DIM}{cmd}{RST}")
    tip("Download: https://cisofy.com/lynis/ — non richiede installazione")
