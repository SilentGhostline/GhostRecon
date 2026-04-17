# -*- coding: utf-8 -*-
"""
web_enum.py — GhostRecon
Web enumeration: gobuster, ffuf, feroxbuster, nikto, wpscan, whatweb, curl.
"""

import re
from pathlib import Path
from modules.output.ui import (
    section, info, ok, warn, err, found, tip, print_module_banner,
    print_menu, ask_choice, ask_string, ask_yes_no, confirm_action, pause,
    C, Y, G, R, M, W, BOLD, RST, DIM
)
from modules.output.utils import (
    run, run_live, save_output, tool_ok, get_wordlist,
    is_web_port, web_proto, now_ts
)
from modules.output.alert_engine import analyze_and_alert


def menu_web(session, jobs=None) -> set:
    target_ip = session.active_ip
    out_dir   = session.out_dir
    db        = session.db
    found_hosts = set()

    print_module_banner(
        "WEB ENUMERATION MODULE",
        f"GhostRecon · target: {target_ip}",
        color=G
    )

    # Determina URL target
    web_ports = [(p, s) for p, s in session.ports if is_web_port(p, s)]
    if not web_ports:
        warn("Nessuna porta web nota — inserisci manualmente.")
        p = ask_string("Porta web (es. 80, 8080)", default="80")
        web_ports = [(p, "http")]

    # Selezione porta/URL
    if len(web_ports) > 1:
        info("Porte web disponibili:")
        for i, (p, s) in enumerate(web_ports, 1):
            proto = web_proto(p)
            ok(f"  {i}. {proto}://{target_ip}:{p}")
        c = ask_choice("Seleziona porta", len(web_ports), allow_zero=False)
        port, svc = web_ports[c - 1]
    else:
        port, svc = web_ports[0]

    proto  = web_proto(port)
    base_url = f"{proto}://{target_ip}:{port}" if port not in ("80", "443") else f"{proto}://{target_ip}"

    # Override hostname se disponibile
    if session.hostnames:
        hosts_list = sorted(session.hostnames)
        info("Hostname disponibili:")
        for i, h in enumerate(hosts_list, 1):
            ok(f"  {i}. {proto}://{h}:{port}")
        ok(f"  {len(hosts_list)+1}. Usa IP ({base_url})")
        c = ask_choice("Seleziona target URL", len(hosts_list) + 1)
        if c and c <= len(hosts_list):
            chosen_host = hosts_list[c - 1]
            base_url = f"{proto}://{chosen_host}:{port}" if port not in ("80","443") else f"{proto}://{chosen_host}"

    info(f"Target URL: {C}{base_url}{RST}")

    opts = [
        ("whatweb",              "Fingerprint CMS/tecnologie",          "new"),
        ("curl headers",         "Analisi header HTTP",                 ""),
        ("gobuster dir",         "Directory brute force",               ""),
        ("ffuf dir",             "Directory + vhost fuzzing",           ""),
        ("feroxbuster",          "Recursive dir brute force",           ""),
        ("nikto",                "Vuln scanner web",                    ""),
        ("WPScan",               "WordPress scanner",                   "new"),
        ("SQLMap (form test)",   "SQL injection auto-scan",             "new"),
        ("ffuf vhost",           "Virtual host discovery",              "new"),
        ("gobuster vhost",       "VHost bruteforce",                    ""),
        ("nuclei web",           "Template-based web vuln scan",        "new"),
        ("Screenshot (cutycapt)","Screenshot pagina web",               ""),
    ]

    while True:
        print_menu(f"WEB ENUM — {base_url}", opts, back=True)
        choice = ask_choice("Selezione", len(opts))
        if choice == 0:
            break

        if choice == 1:
            _whatweb(base_url, target_ip, out_dir, db)
        elif choice == 2:
            _curl_headers(base_url, target_ip, out_dir, db)
        elif choice == 3:
            _gobuster_dir(base_url, target_ip, out_dir, db, jobs)
        elif choice == 4:
            _ffuf_dir(base_url, target_ip, out_dir, db, jobs)
        elif choice == 5:
            _feroxbuster(base_url, target_ip, out_dir, db, jobs)
        elif choice == 6:
            _nikto(base_url, target_ip, out_dir, db, jobs)
        elif choice == 7:
            _wpscan(base_url, target_ip, out_dir, db, jobs)
        elif choice == 8:
            _sqlmap(base_url, target_ip, out_dir, db, jobs)
        elif choice == 9:
            new_hosts = _ffuf_vhost(base_url, target_ip, session.domain, out_dir, db, jobs)
            found_hosts.update(new_hosts)
        elif choice == 10:
            new_hosts = _gobuster_vhost(base_url, target_ip, session.domain, out_dir, db, jobs)
            found_hosts.update(new_hosts)
        elif choice == 11:
            _nuclei_web(base_url, target_ip, out_dir, db, jobs)
        elif choice == 12:
            _screenshot(base_url, out_dir)
        pause()

    return found_hosts


# ── Tool implementations ──────────────────────────────────────────────────────

def _whatweb(url, target_ip, out_dir, db):
    section("whatweb — Technology Fingerprint")
    if not tool_ok("whatweb"):
        warn("whatweb non trovato. Installa: apt install whatweb")
        return
    cmd = f"whatweb -a 3 {url} 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")
    output, _ = run_live(cmd, timeout=60)
    save_output(out_dir, "web_whatweb.txt", output)
    analyze_and_alert(output, target_ip, module="web", db=db)
    if db:
        db.log_action("web", "whatweb", url, target_ip)


def _curl_headers(url, target_ip, out_dir, db):
    section("curl — HTTP Headers Analysis")
    cmd = f"curl -sI -L --max-redirs 5 {url} 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")
    output, _ = run(cmd, timeout=30)
    print(output)
    save_output(out_dir, "web_headers.txt", output)

    interesting = {
        "server": "Web server",
        "x-powered-by": "Backend tech",
        "x-aspnet": "ASP.NET",
        "set-cookie": "Cookie",
        "www-authenticate": "Auth required",
        "location": "Redirect",
        "content-security-policy": "CSP",
        "x-frame-options": "Clickjacking protection",
        "strict-transport-security": "HSTS",
    }
    print(f"\n  {B}Header rilevanti:{RST}")
    for line in output.split("\n"):
        for k, label in interesting.items():
            if line.lower().startswith(k + ":"):
                found(f"  {label}: {C}{line.strip()}{RST}")
    if db:
        db.log_action("web", "headers", url, target_ip)


def _gobuster_dir(url, target_ip, out_dir, db, jobs):
    section("gobuster — Directory Brute Force")
    if not tool_ok("gobuster"):
        warn("gobuster non trovato. Installa: apt install gobuster")
        return
    wl_opts = [
        ("common (piccola, veloce)", "common"),
        ("medium (standard)",        "medium"),
        ("large (lenta, completa)",  "large"),
        ("custom path",              None),
    ]
    print_menu("Wordlist", wl_opts, back=False)
    wc = ask_choice("Wordlist", 4, allow_zero=False)
    if wc == 4:
        wl = ask_string("Path wordlist")
    else:
        wl = get_wordlist(wl_opts[wc-1][1])
    if not wl:
        warn("Wordlist non trovata.")
        return

    ext = ask_string("Estensioni (es. php,html,txt oppure INVIO skip)", allow_empty=True)
    ext_flag = f"-x {ext}" if ext else ""
    threads = ask_string("Thread", default="50")
    out_file = out_dir / "web_gobuster.txt"
    cmd = f"gobuster dir -u {url} -w {wl} {ext_flag} -t {threads} -o {out_file} -q --no-error 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")

    if jobs and ask_yes_no("Eseguire in background?", default=False):
        jobs.submit(f"gobuster: {url}", cmd, out_file, timeout=600)
        return

    output, _ = run_live(cmd, timeout=600)
    paths = re.findall(r"((?:Status: \d+|/[\w/\.-]+))", output)
    if paths:
        found(f"Percorsi trovati: {len(paths)}")
    if db:
        db.log_action("web", "gobuster", f"{len(paths)} paths", target_ip)


def _ffuf_dir(url, target_ip, out_dir, db, jobs):
    section("ffuf — Fast Fuzzer")
    if not tool_ok("ffuf"):
        warn("ffuf non trovato. Installa: apt install ffuf")
        return
    wl = get_wordlist("medium") or ask_string("Path wordlist")
    filters = ask_string("Filter status codes (es. 404,400)", default="404")
    ext = ask_string("Estensioni (es. php,html oppure INVIO skip)", allow_empty=True)
    ext_flag = f"-e .{ext.replace(',', ',.')}" if ext else ""
    out_file = out_dir / "web_ffuf.txt"
    cmd = f"ffuf -u {url}/FUZZ {ext_flag} -w {wl} -fc {filters} -o {out_file} -of json -s 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")

    if jobs and ask_yes_no("Eseguire in background?", default=False):
        jobs.submit(f"ffuf: {url}", cmd, out_file, timeout=600)
        return

    run_live(cmd, timeout=600)
    if db:
        db.log_action("web", "ffuf", url, target_ip)


def _feroxbuster(url, target_ip, out_dir, db, jobs):
    section("feroxbuster — Recursive Fuzzer")
    if not tool_ok("feroxbuster"):
        warn("feroxbuster non trovato. Installa: apt install feroxbuster")
        return
    wl = get_wordlist("medium") or ask_string("Path wordlist")
    out_file = out_dir / "web_feroxbuster.txt"
    depth = ask_string("Profondità ricorsione", default="3")
    cmd = f"feroxbuster -u {url} -w {wl} -o {out_file} -d {depth} -q --no-state 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")

    if jobs and ask_yes_no("Eseguire in background?", default=True):
        jobs.submit(f"feroxbuster: {url}", cmd, out_file, timeout=900)
        return

    run_live(cmd, timeout=900)
    if db:
        db.log_action("web", "feroxbuster", url, target_ip)


def _nikto(url, target_ip, out_dir, db, jobs):
    section("nikto — Web Vulnerability Scanner")
    if not tool_ok("nikto"):
        warn("nikto non trovato. Installa: apt install nikto")
        return
    out_file = out_dir / "web_nikto.txt"
    cmd = f"nikto -h {url} -output {out_file} -Format txt 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")

    if jobs and ask_yes_no("Eseguire in background?", default=True):
        jobs.submit(f"nikto: {url}", cmd, out_file, timeout=600)
        return

    output, _ = run_live(cmd, timeout=600)
    analyze_and_alert(output, target_ip, module="nikto", db=db)
    if db:
        db.log_action("web", "nikto", url, target_ip)


def _wpscan(url, target_ip, out_dir, db, jobs):
    section("WPScan — WordPress Scanner")
    if not tool_ok("wpscan"):
        warn("wpscan non trovato. Installa: gem install wpscan")
        return
    api_token = ask_string("WPScan API token (INVIO skip)", allow_empty=True)
    api_flag = f"--api-token {api_token}" if api_token else ""
    enumerate = ask_string("Enumerate (es. vp,vt,u,ap)", default="vp,vt,u,ap")
    out_file = out_dir / "web_wpscan.txt"
    cmd = f"wpscan --url {url} -e {enumerate} {api_flag} --format cli-no-colour -o {out_file} 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")

    if jobs and ask_yes_no("Eseguire in background?", default=True):
        jobs.submit(f"wpscan: {url}", cmd, out_file, timeout=300)
        return

    output, _ = run_live(cmd, timeout=300)
    analyze_and_alert(output, target_ip, module="wpscan", db=db)
    if db:
        db.log_action("web", "wpscan", url, target_ip)


def _sqlmap(url, target_ip, out_dir, db, jobs):
    section("SQLMap — SQL Injection Scanner")
    if not tool_ok("sqlmap"):
        warn("sqlmap non trovato. Installa: apt install sqlmap")
        return
    target_url = ask_string("URL con parametro (es. http://target/page.php?id=1)", default=url)
    level  = ask_string("Level (1-5)", default="3")
    risk   = ask_string("Risk (1-3)", default="2")
    out_dir_sql = out_dir / "sqlmap_output"
    cmd = f"sqlmap -u {target_url} --level={level} --risk={risk} --batch --output-dir={out_dir_sql} 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")

    if jobs and ask_yes_no("Eseguire in background?", default=True):
        jobs.submit(f"sqlmap: {target_url}", cmd, out_dir / "web_sqlmap.txt", timeout=600)
        return

    output, _ = run_live(cmd, timeout=600)
    if "sqlmap identified the following injection point" in output.lower():
        from modules.output.ui import alert_critical
        alert_critical("SQL Injection rilevata!", f"URL: {target_url}")
        if db:
            db.add_vuln(target_ip, "SQL Injection", cvss=9.8, desc=f"URL: {target_url}")
    if db:
        db.log_action("web", "sqlmap", target_url, target_ip)


def _ffuf_vhost(url, target_ip, domain, out_dir, db, jobs):
    section("ffuf — VHost Discovery")
    if not domain:
        domain = ask_string("Dominio base (es. target.htb)")
    wl = get_wordlist("vhost") or ask_string("Path wordlist subdomini")
    out_file = out_dir / "web_vhosts.txt"
    cmd = f"ffuf -u http://{target_ip} -H 'Host: FUZZ.{domain}' -w {wl} -fc 302,404 -o {out_file} -of csv -s 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")

    if jobs and ask_yes_no("Eseguire in background?", default=True):
        jobs.submit(f"ffuf_vhost: {domain}", cmd, out_file, timeout=300)
        return set()

    output, _ = run_live(cmd, timeout=300)
    hosts = set()
    for line in output.split("\n"):
        if domain in line and "FUZZ" not in line:
            h = line.split(",")[0].strip()
            if h:
                hosts.add(h)
                found(f"VHost trovato: {C}{h}.{domain}{RST}")
    return hosts


def _gobuster_vhost(url, target_ip, domain, out_dir, db, jobs):
    section("gobuster — VHost Enumeration")
    if not tool_ok("gobuster"):
        warn("gobuster non trovato.")
        return set()
    if not domain:
        domain = ask_string("Dominio base")
    wl = get_wordlist("vhost") or ask_string("Path wordlist")
    out_file = out_dir / "web_gobuster_vhost.txt"
    cmd = f"gobuster vhost -u http://{target_ip} --domain {domain} -w {wl} -o {out_file} -q 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")

    if jobs and ask_yes_no("Eseguire in background?", default=True):
        jobs.submit(f"gobuster_vhost: {domain}", cmd, out_file, timeout=300)
        return set()

    output, _ = run_live(cmd, timeout=300)
    hosts = set(re.findall(r"Found: ([\w\.-]+)", output))
    if hosts:
        found(f"VHost trovati: {len(hosts)}")
    return hosts


def _nuclei_web(url, target_ip, out_dir, db, jobs):
    section("nuclei — Template-based Web Scan")
    if not tool_ok("nuclei"):
        warn("nuclei non trovato. Installa: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest")
        return
    severity = ask_string("Severity filter (es. critical,high,medium)", default="critical,high,medium")
    out_file = out_dir / "web_nuclei.txt"
    cmd = f"nuclei -u {url} -s {severity} -o {out_file} -nc 2>&1"
    info(f"Comando: {Y}{cmd}{RST}")

    if jobs and ask_yes_no("Eseguire in background?", default=True):
        jobs.submit(f"nuclei: {url}", cmd, out_file, timeout=600)
        return

    output, _ = run_live(cmd, timeout=600)
    analyze_and_alert(output, target_ip, module="nuclei", db=db)
    if db:
        db.log_action("web", "nuclei", url, target_ip)


def _screenshot(url, out_dir):
    section("Screenshot web page")
    for tool in ("cutycapt", "wkhtmltoimage", "chromium", "google-chrome"):
        if tool_ok(tool):
            out_file = out_dir / "screenshot.png"
            if tool == "cutycapt":
                cmd = f"cutycapt --url={url} --out={out_file}"
            elif tool == "wkhtmltoimage":
                cmd = f"wkhtmltoimage {url} {out_file}"
            else:
                cmd = f"{tool} --headless --screenshot={out_file} {url} 2>/dev/null"
            run(cmd, timeout=30)
            if out_file.exists():
                ok(f"Screenshot salvato: {out_file}")
            return
    warn("Nessun tool per screenshot trovato (cutycapt/wkhtmltoimage/chromium).")
