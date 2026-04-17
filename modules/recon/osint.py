# -*- coding: utf-8 -*-
"""
osint.py — GhostRecon
OSINT: Shodan, Censys, Recon-NG, TheHarvester, Hunter.io, cert.sh.
"""

import json
import re
import urllib.request
import urllib.parse
from pathlib import Path
from modules.output.ui import (
    section, info, ok, warn, err, found, tip, print_module_banner,
    print_menu, ask_choice, ask_string, ask_yes_no, pause,
    C, Y, G, R, M, W, BOLD, RST, DIM
)
from modules.output.utils import run, run_live, save_output, tool_ok, now_ts


def menu_osint(session, jobs=None):
    target_ip = session.active_ip
    out_dir   = session.out_dir
    db        = session.db

    print_module_banner(
        "OSINT MODULE",
        f"GhostRecon · target: {target_ip}",
        color=Y
    )

    opts = [
        ("Shodan lookup",         "Ricerca host in Shodan (API key richiesta)", "new"),
        ("Censys lookup",         "Ricerca host in Censys",                     "new"),
        ("Google Dorks",          "Genera query Google Dork per il target",     "new"),
        ("Hunter.io email",       "Email discovery via Hunter.io API",          "new"),
        ("Recon-NG",              "Lancia Recon-NG framework",                  ""),
        ("Maltego hints",         "Genera comandi/tips per Maltego",            "new"),
        ("LinkedIn OSINT",        "Enum dipendenti LinkedIn (manuale)",         "new"),
        ("Wayback Machine",       "Versioni storiche del sito",                 "new"),
        ("ASN / BGP lookup",      "Informazioni routing BGP",                   "new"),
    ]

    while True:
        print_menu("OSINT", opts, back=True)
        choice = ask_choice("Selezione", len(opts))
        if choice == 0:
            break
        elif choice == 1:
            _shodan(target_ip, session.domain, out_dir, db)
        elif choice == 2:
            _censys(target_ip, out_dir, db)
        elif choice == 3:
            _google_dorks(target_ip, session.domain, out_dir)
        elif choice == 4:
            _hunter_io(session.domain, out_dir, db)
        elif choice == 5:
            _recon_ng(session.domain, out_dir)
        elif choice == 6:
            _maltego_hints(target_ip, session.domain)
        elif choice == 7:
            _linkedin_osint(session.domain, out_dir)
        elif choice == 8:
            _wayback(session.domain, out_dir)
        elif choice == 9:
            _asn_lookup(target_ip, out_dir)
        pause()


# ── Implementations ───────────────────────────────────────────────────────────

def _shodan(target_ip, domain, out_dir, db):
    section("Shodan — Host Intelligence")
    if not tool_ok("shodan"):
        warn("Shodan CLI non trovato. Installa: pip install shodan")
        tip("Alternativa web: https://www.shodan.io/host/" + target_ip)
        return

    api_key = ask_string("Shodan API key (oppure usa 'shodan init KEY' prima)", allow_empty=True)
    if api_key:
        run(f"shodan init {api_key}", timeout=10)

    cmd = f"shodan host {target_ip} 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")
    output, _ = run(cmd, timeout=30)
    print(output)
    save_output(out_dir, "osint_shodan.txt", output)

    # Estrai porte e servizi
    ports = re.findall(r"(\d+)/(\w+)\s+(\S+)", output)
    if ports:
        found(f"Porte Shodan: {len(ports)}")
        for port, proto, svc in ports:
            ok(f"  {Y}{port}/{proto}{RST} → {svc}")

    if db:
        db.add_loot("shodan", f"host_{target_ip}", content=output, host_ip=target_ip)
        db.log_action("osint", "shodan", f"{len(ports)} ports", target_ip)


def _censys(target_ip, out_dir, db):
    section("Censys — Internet-Wide Scan Data")
    tip("Censys richiede API ID+Secret: https://censys.io/account/api")
    if not tool_ok("censys"):
        warn("Censys CLI non trovato. Installa: pip install censys")
        return

    cmd = f"censys view {target_ip} 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")
    output, _ = run_live(cmd, timeout=30)
    save_output(out_dir, "osint_censys.txt", output)
    if db:
        db.log_action("osint", "censys", target_ip, target_ip)


def _google_dorks(target_ip, domain, out_dir):
    section("Google Dorks Generator")
    target = domain or target_ip

    dorks = [
        f'site:{target}',
        f'site:{target} inurl:login',
        f'site:{target} inurl:admin',
        f'site:{target} filetype:pdf',
        f'site:{target} filetype:doc OR filetype:docx',
        f'site:{target} filetype:xls OR filetype:xlsx',
        f'site:{target} filetype:sql',
        f'site:{target} filetype:env OR filetype:config',
        f'site:{target} intitle:"index of"',
        f'site:{target} "password" OR "passwd" OR "secret"',
        f'site:{target} "phpMyAdmin"',
        f'site:{target} "error" OR "warning" OR "exception"',
        f'site:{target} inurl:wp-admin',
        f'site:{target} inurl:.git',
        f'site:{target} inurl:api',
        f'"{target}" site:pastebin.com',
        f'"{target}" site:github.com',
        f'"{target}" "leaked" OR "breach" OR "dump"',
        f'intext:"@{target}" email',
        f'"{target_ip}" site:shodan.io',
    ]

    print(f"\n  {B}{BOLD}Google Dorks per: {target}{RST}\n")
    for d in dorks:
        url = "https://www.google.com/search?q=" + urllib.parse.quote(d)
        print(f"  {DIM}❯{RST} {C}{d}{RST}")
        print(f"    {DIM}{url}{RST}\n")

    save_output(out_dir, "osint_google_dorks.txt",
                "\n".join(dorks))
    ok(f"Dorks salvati in osint_google_dorks.txt")


def _hunter_io(domain, out_dir, db):
    section("Hunter.io — Email Discovery")
    if not domain:
        domain = ask_string("Dominio target")
    api_key = ask_string("Hunter.io API key (INVIO skip)", allow_empty=True)
    if not api_key:
        tip(f"Manual: https://hunter.io/search/{domain}")
        return

    url = f"https://api.hunter.io/v2/domain-search?domain={domain}&api_key={api_key}"
    try:
        with urllib.request.urlopen(url, timeout=15) as resp:
            data = json.loads(resp.read())
        emails = data.get("data", {}).get("emails", [])
        if emails:
            found(f"Email trovate: {len(emails)}")
            for e in emails:
                addr = e.get("value", "")
                role = e.get("type", "")
                ok(f"  {M}{addr}{RST}  {DIM}({role}){RST}")
                if db:
                    db.add_loot("email", addr, host_ip=None, notes=f"hunter.io domain:{domain}")
            save_output(out_dir, "osint_hunter_emails.txt",
                        "\n".join(e["value"] for e in emails))
        else:
            info("Nessuna email trovata.")
    except Exception as e:
        err(f"Hunter.io error: {e}")


def _recon_ng(domain, out_dir):
    section("Recon-NG Framework")
    if not tool_ok("recon-ng"):
        warn("recon-ng non trovato. Installa: pip install recon-ng")
        return
    if not domain:
        domain = ask_string("Dominio target")

    tip("Avvio Recon-NG interattivo. Comandi suggeriti:")
    commands = [
        f"workspaces create {domain.replace('.','_')}",
        f"db insert domains name={domain}",
        "modules search hackertarget",
        "modules load recon/domains-hosts/hackertarget",
        "run",
        "modules load recon/hosts-ports/shodan_ip",
        "run",
        "modules load reporting/csv",
        "run",
    ]
    for c in commands:
        print(f"  {DIM}>{RST} {Y}{c}{RST}")

    if ask_yes_no("Aprire Recon-NG?", default=True):
        import subprocess
        subprocess.run(f"recon-ng -w {domain.replace('.','_')}", shell=True)


def _maltego_hints(target_ip, domain):
    section("Maltego — Hints & Transforms")
    target = domain or target_ip
    print(f"\n  {B}Trasformazioni Maltego suggerite per: {target}{RST}\n")
    hints = [
        ("DNS to IP",           f"Aggiungi DNS name '{target}' → To IP Address"),
        ("IP to Netblock",      f"Da IP {target_ip} → To Netblock"),
        ("Domain to Emails",    f"Domain '{target}' → To Email Addresses [BuiltIn]"),
        ("Domain to Subdomains",f"Domain '{target}' → To DNS Names [BuiltWith]"),
        ("IP to Shodan",        f"IP {target_ip} → Shodan Host [Shodan module]"),
        ("Person to LinkedIn",  f"Person entity → LinkedIn Profile [Social Links]"),
        ("Domain to Certs",     f"Domain → Certificate Transparency [Maltego CertGraph]"),
    ]
    for name, desc in hints:
        print(f"  {Y}▶{RST} {W}{name}{RST}")
        print(f"    {DIM}{desc}{RST}\n")


def _linkedin_osint(domain, out_dir):
    section("LinkedIn OSINT")
    if not domain:
        domain = ask_string("Azienda/dominio target")
    company = domain.split(".")[0].capitalize()
    dorks = [
        f'site:linkedin.com/in "{company}"',
        f'site:linkedin.com/in "{company}" "IT Security"',
        f'site:linkedin.com/in "{company}" "DevOps"',
        f'site:linkedin.com/in "{company}" "System Administrator"',
        f'site:linkedin.com/in "{company}" "Network Engineer"',
        f'site:linkedin.com/company "{company}"',
    ]
    print(f"\n  {B}Google Dorks LinkedIn per: {company}{RST}\n")
    for d in dorks:
        url = "https://www.google.com/search?q=" + urllib.parse.quote(d)
        print(f"  {DIM}❯{RST} {C}{d}{RST}")
    save_output(out_dir, "osint_linkedin.txt", "\n".join(dorks))


def _wayback(domain, out_dir):
    section("Wayback Machine — Historical URLs")
    if not domain:
        domain = ask_string("Dominio target")
    url = f"https://web.archive.org/cdx/search/cdx?url={domain}/*&output=json&limit=100&fl=original&collapse=urlkey"
    try:
        with urllib.request.urlopen(url, timeout=20) as resp:
            data = json.loads(resp.read())
        if data and len(data) > 1:
            urls = [row[0] for row in data[1:]]
            found(f"URL storici trovati: {len(urls)}")
            for u in urls[:20]:
                print(f"  {DIM}{u}{RST}")
            if len(urls) > 20:
                info(f"  ... e altri {len(urls)-20} URL")
            save_output(out_dir, "osint_wayback.txt", "\n".join(urls))
        else:
            info("Nessun URL storico trovato.")
    except Exception as e:
        err(f"Wayback error: {e}")
        tip(f"Manual: https://web.archive.org/web/*/{domain}")


def _asn_lookup(target_ip, out_dir):
    section("ASN / BGP Lookup")
    for tool in ("whois", "curl"):
        if tool_ok(tool):
            break

    # Team Cymru ASN lookup via whois
    out, _, _ = run(f"whois -h whois.cymru.com ' -v {target_ip}'", timeout=15)
    if out:
        print(out)
        save_output(out_dir, "osint_asn.txt", out)
        found_asn = re.search(r"\|\s*(\d+)\s*\|", out)
        if found_asn:
            found(f"ASN: {found_asn.group(1)}")

    # BGPView API
    try:
        url = f"https://api.bgpview.io/ip/{target_ip}"
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
        prefixes = data.get("data", {}).get("prefixes", [])
        for p in prefixes[:5]:
            info(f"Prefix: {p.get('prefix','?')}  ASN: {p.get('asn',{}).get('asn','?')}  "
                 f"Org: {p.get('asn',{}).get('name','?')}")
    except Exception:
        pass
