# -*- coding: utf-8 -*-
"""
smb_enum.py — GhostRecon
SMB/Samba: enum4linux-ng, CrackMapExec, smbclient, smbmap, impacket.
"""

import re
from pathlib import Path
from modules.output.ui import (
    section, info, ok, warn, err, found, tip, print_module_banner,
    print_menu, ask_choice, ask_string, ask_yes_no, confirm_action, pause,
    C, Y, G, R, M, W, BOLD, RST, DIM
)
from modules.output.utils import run, run_live, save_output, tool_ok, now_ts
from modules.output.alert_engine import analyze_and_alert


def menu_smb(session, jobs=None) -> str:
    target_ip = session.active_ip
    out_dir   = session.out_dir
    db        = session.db
    domain    = session.domain or ""

    print_module_banner(
        "SMB / SAMBA ENUMERATION",
        f"GhostRecon · target: {target_ip}",
        color=Y
    )

    # Credenziali
    creds = _ask_creds(session)

    opts = [
        ("enum4linux-ng",         "Enum completa: utenti, share, OS, policies",  ""),
        ("CrackMapExec (CME)",    "Swiss army knife SMB",                         ""),
        ("smbclient -L",          "Lista shares",                                 ""),
        ("smbmap",                "Mappa permessi shares",                         ""),
        ("CME users",             "Enum utenti via RPC",                          ""),
        ("CME password spray",    "Password spray su lista utenti",               "new"),
        ("CME pass-the-hash",     "Autenticazione con NTLM hash",                 "new"),
        ("CME shares + spider",   "Elenca e scarica files da shares",             "new"),
        ("impacket lookupsid",    "Brute force SID → utenti locali/domain",      "new"),
        ("nmap SMB vuln",         "MS17-010 / MS08-067 check",                    ""),
        ("rpcclient enum",        "RPC enum: querydominfo, enumdomusers",         ""),
    ]

    while True:
        print_menu("SMB ENUM", opts, back=True)
        choice = ask_choice("Selezione", len(opts))
        if choice == 0:
            break
        elif choice == 1:
            _enum4linux(target_ip, creds, out_dir, db)
        elif choice == 2:
            _cme_basic(target_ip, domain, creds, out_dir, db)
        elif choice == 3:
            _smbclient_list(target_ip, creds, out_dir, db)
        elif choice == 4:
            _smbmap(target_ip, creds, out_dir, db)
        elif choice == 5:
            _cme_users(target_ip, domain, creds, out_dir, db)
        elif choice == 6:
            new_creds = _cme_spray(target_ip, domain, session, out_dir, db)
            for u, p in new_creds:
                session.add_credential(u, password=p, service="smb", domain=domain)
        elif choice == 7:
            _cme_pth(target_ip, domain, session, out_dir, db)
        elif choice == 8:
            _cme_spider(target_ip, domain, creds, out_dir, db, jobs)
        elif choice == 9:
            _lookupsid(target_ip, creds, out_dir, db)
        elif choice == 10:
            _nmap_smb_vuln(target_ip, out_dir, db, jobs)
        elif choice == 11:
            _rpcclient(target_ip, creds, out_dir, db)
        pause()

    return domain


def _ask_creds(session) -> tuple:
    """Chiede credenziali SMB — usa quelle in sessione se disponibili."""
    if session.usernames and session.passwords:
        u = session.usernames[0]
        p = session.passwords[0]
        if ask_yes_no(f"Usare credenziali in sessione ({u})?", default=True):
            return u, p, None
    if session.hashes:
        u, h, ht = session.hashes[0]
        if ask_yes_no(f"Usare hash in sessione ({u}:{h[:16]}...)?", default=True):
            return u, None, h

    use_null = ask_yes_no("Accesso anonimo/null session?", default=True)
    if use_null:
        return "", "", None
    u = ask_string("Username SMB", allow_empty=True)
    p = ask_string("Password (INVIO = skip)", allow_empty=True)
    return u, p, None


def _creds_flags(user, password, hash_val) -> str:
    if hash_val:
        return f"-u '{user}' -H '{hash_val}'"
    if user or password:
        return f"-u '{user}' -p '{password}'"
    return "-u '' -p ''"


def _enum4linux(target_ip, creds, out_dir, db):
    section("enum4linux-ng — Full SMB Enumeration")
    user, pwd, _ = creds
    if tool_ok("enum4linux-ng"):
        tool = "enum4linux-ng"
        cred_flag = f"-u '{user}' -p '{pwd}'" if user else ""
        cmd = f"enum4linux-ng {cred_flag} -A {target_ip} 2>&1"
    elif tool_ok("enum4linux"):
        tool = "enum4linux"
        cred_flag = f"-u '{user}' -p '{pwd}'" if user else ""
        cmd = f"enum4linux {cred_flag} -a {target_ip} 2>&1"
    else:
        warn("enum4linux/enum4linux-ng non trovato.")
        return

    info(f"Tool: {tool}")
    info(f"Comando: {Y}{cmd}{RST}")
    if not confirm_action(cmd):
        return
    output, _ = run_live(cmd, timeout=300)
    save_output(out_dir, "smb_enum4linux.txt",
                f"# {tool} — {target_ip}\n# {now_ts()}\n\n{output}")

    _parse_enum4linux(output, target_ip, out_dir, db)
    analyze_and_alert(output, target_ip, port="445", module="smb", db=db)


def _parse_enum4linux(output, target_ip, out_dir, db):
    """Estrae utenti, share, dominio dall'output enum4linux."""
    users = re.findall(r"user:\s*\[([^\]]+)\]", output, re.IGNORECASE)
    if users:
        found(f"Utenti trovati: {len(users)}")
        for u in users:
            ok(f"  {M}{u}{RST}")
            if db:
                db.add_cred("smb", username=u, host_ip=target_ip)

    shares = re.findall(r"Sharename\s+Type\s+Comment\s+\n[-\s]+\n([\s\S]+?)(?:\n\n|\Z)", output)
    if shares:
        found("Share trovate")

    domain_match = re.search(r"Domain Name:\s*(\S+)", output, re.IGNORECASE)
    if domain_match:
        dom = domain_match.group(1)
        found(f"Dominio: {C}{dom}{RST}")
        if db:
            db.update_host(target_ip, domain=dom)


def _cme_basic(target_ip, domain, creds, out_dir, db):
    section("CrackMapExec — SMB Basic")
    cme = "crackmapexec" if tool_ok("crackmapexec") else ("cme" if tool_ok("cme") else None)
    if not cme:
        warn("CrackMapExec non trovato. Installa: pip install crackmapexec")
        return
    user, pwd, hash_val = creds
    dom_flag = f"--domain {domain}" if domain else ""
    if hash_val:
        cred_str = f"-u '{user}' -H '{hash_val}'"
    elif user:
        cred_str = f"-u '{user}' -p '{pwd}'"
    else:
        cred_str = "-u '' -p ''"
    cmd = f"{cme} smb {target_ip} {cred_str} {dom_flag} 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")
    output, _ = run_live(cmd, timeout=60)
    save_output(out_dir, "smb_cme_basic.txt", output)
    if "[+]" in output:
        found("Autenticazione SMB riuscita!")
        if db:
            db.add_cred("smb", username=user, password=pwd, hash_val=hash_val,
                        host_ip=target_ip, domain=domain)


def _smbclient_list(target_ip, creds, out_dir, db):
    section("smbclient — Lista Shares")
    user, pwd, _ = creds
    if user:
        cmd = f"smbclient -L //{target_ip} -U '{user}%{pwd}' --no-pass 2>&1"
    else:
        cmd = f"smbclient -L //{target_ip} -N 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")
    output, _ = run_live(cmd, timeout=30)
    save_output(out_dir, "smb_smbclient_list.txt", output)
    shares = re.findall(r"(\S+)\s+Disk", output)
    if shares:
        found(f"Shares trovate: {shares}")
        for s in shares:
            ok(f"  {Y}\\\\{target_ip}\\{s}{RST}")
            # Tenta accesso
            if ask_yes_no(f"Accedere a {s}?", default=False):
                mount_cmd = f"smbclient //{target_ip}/{s} -N 2>&1" if not user else \
                            f"smbclient //{target_ip}/{s} -U '{user}%{pwd}' 2>&1"
                import subprocess
                subprocess.run(mount_cmd, shell=True)


def _smbmap(target_ip, creds, out_dir, db):
    section("smbmap — Share Permission Map")
    if not tool_ok("smbmap"):
        warn("smbmap non trovato. Installa: pip install smbmap")
        return
    user, pwd, hash_val = creds
    if hash_val:
        cmd = f"smbmap -H {target_ip} -u '{user}' -p '{hash_val}' --no-banner 2>&1"
    elif user:
        cmd = f"smbmap -H {target_ip} -u '{user}' -p '{pwd}' --no-banner 2>&1"
    else:
        cmd = f"smbmap -H {target_ip} --no-banner 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")
    output, _ = run_live(cmd, timeout=60)
    save_output(out_dir, "smb_smbmap.txt", output)
    if "READ" in output or "WRITE" in output:
        found("Permessi share trovati!")


def _cme_users(target_ip, domain, creds, out_dir, db):
    section("CrackMapExec — User Enumeration")
    cme = "crackmapexec" if tool_ok("crackmapexec") else "cme"
    user, pwd, hash_val = creds
    cred_str = f"-u '{user}' -p '{pwd}'" if user else "-u '' -p ''"
    dom_flag = f"--domain {domain}" if domain else ""
    cmd = f"{cme} smb {target_ip} {cred_str} {dom_flag} --users 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")
    output, _ = run_live(cmd, timeout=120)
    save_output(out_dir, "smb_cme_users.txt", output)
    users = re.findall(r"\[\+\].*?\\(\w+)", output)
    if users:
        found(f"Utenti CME: {len(users)}")
        for u in users:
            ok(f"  {M}{u}{RST}")
            if db:
                db.add_cred("smb/ad", username=u, host_ip=target_ip, domain=domain)
    return users


def _cme_spray(target_ip, domain, session, out_dir, db) -> list:
    section("CME — Password Spray")
    cme = "crackmapexec" if tool_ok("crackmapexec") else "cme"
    warn("Password spray genera molti tentativi — attenzione al lockout!")

    users_src = ask_choice("Fonte utenti: 1=sessione 2=file", 2, allow_zero=False)
    if users_src == 1 and session.usernames:
        users_file = out_dir / "spray_users.txt"
        users_file.write_text("\n".join(session.usernames))
    else:
        users_file = ask_string("Path file utenti")

    pwd_src = ask_choice("Password: 1=singola 2=lista", 2, allow_zero=False)
    if pwd_src == 1:
        password = ask_string("Password")
        pwd_flag = f"-p '{password}'"
    else:
        pwd_file = ask_string("Path file password")
        pwd_flag = f"-p '{pwd_file}'"

    continue_on_success = ask_yes_no("Continue on success?", default=True)
    cont_flag = "--continue-on-success" if continue_on_success else ""
    dom_flag = f"--domain {domain}" if domain else ""

    cmd = f"{cme} smb {target_ip} -u {users_file} {pwd_flag} {dom_flag} {cont_flag} 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")
    if not confirm_action(cmd):
        return []

    output, _ = run_live(cmd, timeout=600)
    save_output(out_dir, "smb_spray.txt", output)

    valid = re.findall(r"\[\+\]\s+\S+\\(\S+):(\S+)", output)
    if valid:
        found(f"Credenziali valide trovate: {len(valid)}")
        for u, p in valid:
            ok(f"  {G}{u}:{p}{RST}")
    return valid


def _cme_pth(target_ip, domain, session, out_dir, db):
    section("CME — Pass-the-Hash")
    cme = "crackmapexec" if tool_ok("crackmapexec") else "cme"
    if session.hashes:
        user, hash_val, hash_type = session.hashes[0]
        if not ask_yes_no(f"Usare hash sessione: {user}:{hash_val[:16]}...?", default=True):
            user = ask_string("Username")
            hash_val = ask_string("NTLM hash (LM:NT)")
    else:
        user = ask_string("Username")
        hash_val = ask_string("NTLM hash (LM:NT o solo NT)")

    dom_flag = f"--domain {domain}" if domain else ""
    cmd = f"{cme} smb {target_ip} -u '{user}' -H '{hash_val}' {dom_flag} 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")
    output, _ = run_live(cmd, timeout=60)
    save_output(out_dir, "smb_pth.txt", output)
    if "Pwn3d!" in output:
        found("PWNED! Amministratore locale confermato!")
        if db:
            db.add_cred("smb/pth", username=user, hash_val=hash_val,
                        host_ip=target_ip, domain=domain, notes="PTH success")


def _cme_spider(target_ip, domain, creds, out_dir, db, jobs):
    section("CME — Share Spider")
    cme = "crackmapexec" if tool_ok("crackmapexec") else "cme"
    user, pwd, hash_val = creds
    cred_str = f"-u '{user}' -p '{pwd}'" if user else "-u '' -p ''"
    dom_flag = f"--domain {domain}" if domain else ""
    spider_dir = out_dir / "smb_loot"
    spider_dir.mkdir(exist_ok=True)
    cmd = f"{cme} smb {target_ip} {cred_str} {dom_flag} -M spider_plus -o OUTPUT_FOLDER={spider_dir} 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")
    if jobs and ask_yes_no("Eseguire in background?", default=True):
        jobs.submit("cme_spider", cmd, out_dir / "smb_spider.txt", timeout=600)
        return
    run_live(cmd, timeout=600)


def _lookupsid(target_ip, creds, out_dir, db):
    section("impacket-lookupsid — SID Brute Force")
    if not tool_ok("lookupsid.py") and not tool_ok("impacket-lookupsid"):
        warn("impacket-lookupsid non trovato. Installa: pip install impacket")
        return
    tool = "impacket-lookupsid" if tool_ok("impacket-lookupsid") else "lookupsid.py"
    user, pwd, _ = creds
    target_str = f"{user}:{pwd}@{target_ip}" if user else f"''@{target_ip}"
    cmd = f"{tool} {target_str} 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")
    output, _ = run_live(cmd, timeout=120)
    save_output(out_dir, "smb_lookupsid.txt", output)
    users = re.findall(r"SidTypeUser.*?\\\s*(\w+)", output)
    if users:
        found(f"Utenti locali trovati: {len(users)}")
        for u in users:
            ok(f"  {M}{u}{RST}")
            if db:
                db.add_cred("smb/local", username=u, host_ip=target_ip)


def _nmap_smb_vuln(target_ip, out_dir, db, jobs):
    section("nmap — SMB Vulnerability Check")
    cmd = (f"nmap -p 139,445 --script "
           f"smb-vuln-ms17-010,smb-vuln-ms08-067,smb-vuln-cve2009-3103,"
           f"smb2-security-mode,smb-security-mode "
           f"-Pn {target_ip} 2>&1")
    info(f"Comando: {Y}{cmd}{RST}")
    if jobs and ask_yes_no("Eseguire in background?", default=False):
        jobs.submit("nmap_smb_vuln", cmd, out_dir / "smb_nmap_vuln.txt", timeout=120)
        return
    output, _ = run_live(cmd, timeout=120)
    save_output(out_dir, "smb_nmap_vuln.txt", output)
    analyze_and_alert(output, target_ip, port="445", module="smb", db=db)


def _rpcclient(target_ip, creds, out_dir, db):
    section("rpcclient — RPC Enumeration")
    user, pwd, _ = creds
    cred_flag = f"-U '{user}%{pwd}'" if user else "-U '' -N"
    tip("Comandi rpcclient utili: querydominfo, enumdomusers, enumdomgroups, lookupnames, srvinfo")
    if ask_yes_no("Aprire sessione rpcclient interattiva?", default=True):
        import subprocess
        subprocess.run(f"rpcclient {cred_flag} {target_ip}", shell=True)
    else:
        cmds = ["querydominfo", "enumdomusers", "enumdomgroups", "srvinfo"]
        output = ""
        for c in cmds:
            out, _, _ = run(f'rpcclient {cred_flag} {target_ip} -c "{c}" 2>&1', timeout=20)
            output += f"\n# {c}\n{out}"
            print(f"\n{Y}# {c}{RST}")
            print(out)
        save_output(out_dir, "smb_rpcclient.txt", output)
