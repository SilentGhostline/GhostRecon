# -*- coding: utf-8 -*-
"""
report.py — GhostRecon
Report engine: TXT, Markdown, HTML dark-themed, /etc/hosts auto-update.
"""

from datetime import datetime
from pathlib import Path
from modules.output.ui import (
    section, info, ok, warn, err, found, tip,
    C, Y, G, R, M, W, BOLD, RST, DIM
)
from modules.output.utils import save_output, now_ts, check_root


def generate_report(session, db):
    """Genera tutti i formati di report."""
    section("REPORT GENERATOR — GhostRecon")

    out_dir  = session.out_dir
    target   = session.active_ip
    domain   = session.domain or ""
    os_type  = session.os_type
    scope    = session.scope
    started  = session.started

    # Raccogli dati
    summary  = db.summary() if db else {}
    vulns    = db.get_vulns() if db else []
    creds    = db.get_creds() if db else []

    # 1. Testo
    txt_path = _gen_txt(out_dir, target, domain, os_type, scope,
                        started, session, summary, vulns, creds)
    ok(f"TXT: {txt_path}")

    # 2. Markdown
    md_path = _gen_markdown(out_dir, target, domain, os_type, scope,
                             started, session, summary, vulns, creds)
    ok(f"MD:  {md_path}")

    # 3. HTML dark-themed
    html_path = _gen_html(out_dir, target, domain, os_type, scope,
                           started, session, summary, vulns, creds)
    ok(f"HTML:{html_path}")

    # 4. /etc/hosts update
    if session.hostnames:
        _update_etc_hosts(target, session.hostnames)

    return html_path


def _gen_txt(out_dir, target, domain, os_type, scope, started,
             session, summary, vulns, creds) -> Path:
    ts = now_ts()
    lines = [
        "=" * 70,
        "  GhostRecon v3.0 — Penetration Test Report",
        "  Author  : dderosa | SilentGhostline",
        "  GitHub  : github.com/SilentGhostline/ghostrecon",
        "=" * 70,
        "",
        f"  Target    : {target}",
        f"  Domain    : {domain or 'N/A'}",
        f"  OS        : {os_type}",
        f"  Scope     : {scope}",
        f"  Started   : {started}",
        f"  Generated : {ts}",
        "",
        "─" * 70,
        "SUMMARY",
        "─" * 70,
    ]
    for k, v in summary.items():
        lines.append(f"  {k:<15}: {v}")

    lines += ["", "─" * 70, "OPEN PORTS", "─" * 70]
    for port, svc in sorted(session.ports, key=lambda x: int(x[0])):
        lines.append(f"  {port:<6} → {svc}")

    if vulns:
        lines += ["", "─" * 70, "VULNERABILITIES", "─" * 70]
        for v in vulns:
            lines.append(f"  [{v['severity']:<8}] CVSS:{v['cvss']:>4}  {v['name']}")
            if v.get("desc"):
                lines.append(f"             {v['desc']}")

    if creds:
        lines += ["", "─" * 70, "CREDENTIALS FOUND", "─" * 70]
        for c in creds:
            lines.append(f"  [{c.get('service','?')}] {c.get('username','?')}" +
                         (f":{c.get('password','')}" if c.get('password') else "") +
                         (f"  HASH:{c.get('hash_val','')[:20]}" if c.get('hash_val') else ""))

    lines += ["", "─" * 70,
              "Report generato da GhostRecon v3.0",
              "dderosa | github.com/SilentGhostline | linkedin.com/in/dderosa87",
              "─" * 70]

    return save_output(out_dir, "REPORT.txt", "\n".join(lines))


def _gen_markdown(out_dir, target, domain, os_type, scope, started,
                  session, summary, vulns, creds) -> Path:
    ts = now_ts()
    sev_emoji = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}
    scope_emoji = {"black": "⬛", "gray": "🔲", "white": "⬜"}

    lines = [
        "# 🎯 GhostRecon — Penetration Test Report",
        "",
        "> **Author**: `dderosa` | SilentGhostline  ",
        "> **GitHub**: [github.com/SilentGhostline/ghostrecon](https://github.com/SilentGhostline/ghostrecon)",
        "",
        "---",
        "",
        "## 📋 Target Information",
        "",
        f"| Field      | Value |",
        f"|------------|-------|",
        f"| **Target** | `{target}` |",
        f"| **Domain** | `{domain or 'N/A'}` |",
        f"| **OS**     | `{os_type}` |",
        f"| **Scope**  | {scope_emoji.get(scope,'?')} `{scope.upper()}` |",
        f"| **Started**| `{started}` |",
        f"| **Report** | `{ts}` |",
        "",
        "---",
        "",
        "## 📊 Summary",
        "",
        "| Metric | Count |",
        "|--------|-------|",
    ]
    for k, v in summary.items():
        lines.append(f"| {k.capitalize()} | **{v}** |")

    if session.ports:
        lines += ["", "---", "", "## 🔌 Open Ports", "",
                  "| Port | Service |", "|------|---------|"]
        for port, svc in sorted(session.ports, key=lambda x: int(x[0])):
            lines.append(f"| `{port}` | {svc} |")

    if session.hostnames:
        lines += ["", "---", "", "## 🌐 Hostnames Found", ""]
        for h in sorted(session.hostnames):
            lines.append(f"- `{h}`")

    if vulns:
        lines += ["", "---", "", "## 🔍 Vulnerabilities", "",
                  "| Severity | CVSS | Name | Description |",
                  "|----------|------|------|-------------|"]
        for v in vulns:
            emoji = sev_emoji.get(v['severity'], '⚪')
            desc  = (v.get('desc') or '').replace('|', '/')
            lines.append(f"| {emoji} {v['severity']} | `{v['cvss']}` | {v['name']} | {desc[:60]} |")

    if creds:
        lines += ["", "---", "", "## 🔑 Credentials Found", "",
                  "| Service | Username | Password/Hash |",
                  "|---------|----------|----------------|"]
        for c in creds:
            pwd_h = c.get('password','') or (c.get('hash_val','')[:20] + '...' if c.get('hash_val') else '')
            lines.append(f"| {c.get('service','?')} | `{c.get('username','?')}` | `{pwd_h}` |")

    lines += ["", "---",
              "",
              "> *Report generato da [GhostRecon](https://github.com/SilentGhostline/ghostrecon) v3.0*  ",
              f"> *dderosa | {ts}*"]

    return save_output(out_dir, "REPORT.md", "\n".join(lines))


def _gen_html(out_dir, target, domain, os_type, scope, started,
              session, summary, vulns, creds) -> Path:
    ts = now_ts()

    def sev_color(sev):
        return {"CRITICAL": "#ff3333", "HIGH": "#ff8800",
                "MEDIUM": "#ffcc00", "LOW": "#00cc66"}.get(sev, "#aaaaaa")

    # Vuln rows
    vuln_rows = ""
    for v in vulns:
        sc = sev_color(v['severity'])
        vuln_rows += f"""
        <tr>
            <td><span class="badge" style="background:{sc}">{v['severity']}</span></td>
            <td class="cvss">{v['cvss']}</td>
            <td>{v['name']}</td>
            <td class="dim">{v.get('desc','')[:80]}</td>
            <td class="dim">{v.get('host_ip','')}</td>
        </tr>"""

    # Port rows
    port_rows = ""
    for port, svc in sorted(session.ports, key=lambda x: int(x[0])):
        port_rows += f"<tr><td><code>{port}/tcp</code></td><td>{svc}</td></tr>"

    # Cred rows
    cred_rows = ""
    for c in creds:
        pwd = c.get('password','') or ''
        h = c.get('hash_val','')
        disp = f"<code>{pwd}</code>" if pwd else (f"<code>{h[:24]}...</code>" if h else "—")
        cred_rows += f"<tr><td>{c.get('service','?')}</td><td><code>{c.get('username','?')}</code></td><td>{disp}</td></tr>"

    # Hostname list
    host_items = "".join(f"<li><code>{h}</code></li>" for h in sorted(session.hostnames))

    # Summary cards
    summary_cards = ""
    for k, v in summary.items():
        color = "#ff3333" if k == "critical" and v > 0 else \
                "#ff8800" if k == "high" and v > 0 else "#00d4aa"
        summary_cards += f'<div class="card"><div class="card-val" style="color:{color}">{v}</div><div class="card-label">{k}</div></div>'

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GhostRecon Report — {target}</title>
<style>
  :root {{
    --bg: #0d0d0f;
    --bg2: #161618;
    --bg3: #1e1e22;
    --acc: #00ff41;
    --acc2: #00aaff;
    --text: #e0e0e0;
    --dim: #888;
    --border: #2a2a2e;
    --red: #ff3333;
    --orange: #ff8800;
    --yellow: #ffcc00;
  }}
  * {{ box-sizing: border-box; margin:0; padding:0; }}
  body {{ background: var(--bg); color: var(--text); font-family: 'Segoe UI', monospace; }}
  .topbar {{ background: linear-gradient(135deg, #020802 0%, #020c10 100%);
             border-bottom: 2px solid #00ff41;
             padding: 24px 40px; }}
  .topbar h1 {{ font-size: 2rem; color: var(--acc); letter-spacing: 3px; font-family: monospace; }}
  .topbar .skull {{ color: #ff2244; margin-right: 10px; }}
  .topbar .sub {{ color: var(--dim); margin-top:4px; font-size:0.85rem; font-family: monospace; }}
  .content {{ padding: 32px 40px; max-width: 1200px; margin: 0 auto; }}
  .meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px,1fr));
               gap: 12px; margin: 24px 0; }}
  .meta-card {{ background: var(--bg2); border: 1px solid var(--border);
               border-radius: 8px; padding: 16px; }}
  .meta-card .label {{ color: var(--dim); font-size:0.75rem; text-transform: uppercase; letter-spacing:1px; }}
  .meta-card .value {{ color: var(--acc); font-size:1.1rem; font-weight: bold; margin-top:4px; }}
  .cards {{ display: flex; flex-wrap: wrap; gap: 12px; margin: 24px 0; }}
  .card {{ background: var(--bg2); border: 1px solid var(--border);
           border-radius: 8px; padding: 16px 24px; text-align:center; min-width:100px; }}
  .card-val {{ font-size: 2rem; font-weight: bold; }}
  .card-label {{ color: var(--dim); font-size:0.75rem; text-transform:uppercase; margin-top:4px; }}
  h2 {{ color: var(--acc2); margin: 32px 0 12px; font-size: 1.2rem; letter-spacing:1px;
        border-bottom: 1px solid var(--border); padding-bottom: 8px; }}
  table {{ width:100%; border-collapse: collapse; background: var(--bg2);
           border-radius: 8px; overflow: hidden; margin-bottom: 24px; }}
  th {{ background: var(--bg3); color: var(--dim); text-align:left;
        padding: 10px 14px; font-size:0.8rem; text-transform:uppercase; letter-spacing:1px; }}
  td {{ padding: 10px 14px; border-bottom: 1px solid var(--border);
        font-size:0.9rem; vertical-align: top; }}
  tr:last-child td {{ border-bottom: none; }}
  tr:hover {{ background: rgba(0,212,170,0.04); }}
  code {{ background: var(--bg3); color: var(--acc); padding: 2px 6px;
          border-radius: 4px; font-size:0.85rem; }}
  .badge {{ padding: 2px 8px; border-radius: 4px; color: #000;
            font-size:0.75rem; font-weight:bold; }}
  .cvss {{ color: var(--yellow); font-weight:bold; }}
  .dim {{ color: var(--dim); font-size:0.85rem; }}
  ul {{ list-style:none; padding:0; }}
  li {{ padding:4px 0; }}
  .footer {{ text-align:center; padding:32px; color: var(--dim); font-size:0.8rem;
             border-top:1px solid var(--border); margin-top:40px; }}
  .scope-badge {{ display:inline-block; padding:3px 10px; border-radius:4px;
                  font-size:0.8rem; font-weight:bold; }}
  .scope-black {{ background:#222; color:#fff; }}
  .scope-gray  {{ background:#444; color:#fff; }}
  .scope-white {{ background:#eee; color:#000; }}
</style>
</head>
<body>
<div class="topbar">
  <h1><span class="skull">&#9760;</span> GhostRecon v3.0 <span class="skull">&#9760;</span></h1>
  <div class="sub">Penetration Test Report &nbsp;·&nbsp; dderosa &nbsp;·&nbsp; SilentGhostline &nbsp;·&nbsp; github.com/SilentGhostline/ghostrecon</div>
</div>
<div class="content">

<div class="meta-grid">
  <div class="meta-card"><div class="label">Target</div><div class="value">{target}</div></div>
  <div class="meta-card"><div class="label">Domain</div><div class="value">{domain or 'N/A'}</div></div>
  <div class="meta-card"><div class="label">OS</div><div class="value">{os_type.upper()}</div></div>
  <div class="meta-card"><div class="label">Scope</div><div class="value"><span class="scope-badge scope-{scope}">{scope.upper()}</span></div></div>
  <div class="meta-card"><div class="label">Started</div><div class="value" style="font-size:0.9rem">{started}</div></div>
  <div class="meta-card"><div class="label">Generated</div><div class="value" style="font-size:0.9rem">{ts}</div></div>
</div>

<h2>📊 Summary</h2>
<div class="cards">{summary_cards}</div>

<h2>🔌 Open Ports ({len(session.ports)})</h2>
<table><thead><tr><th>Port</th><th>Service</th></tr></thead>
<tbody>{port_rows or '<tr><td colspan="2" class="dim">Nessuna porta</td></tr>'}</tbody></table>

{'<h2>🌐 Hostnames</h2><ul>' + host_items + '</ul>' if session.hostnames else ''}

<h2>🔍 Vulnerabilities ({len(vulns)})</h2>
<table><thead><tr><th>Severity</th><th>CVSS</th><th>Name</th><th>Description</th><th>Host</th></tr></thead>
<tbody>{vuln_rows or '<tr><td colspan="5" class="dim">Nessuna vulnerabilità</td></tr>'}</tbody></table>

<h2>🔑 Credentials ({len(creds)})</h2>
<table><thead><tr><th>Service</th><th>Username</th><th>Password / Hash</th></tr></thead>
<tbody>{cred_rows or '<tr><td colspan="3" class="dim">Nessuna credenziale</td></tr>'}</tbody></table>

</div>
<div class="footer">
  Report generato da <strong>GhostRecon v3.0</strong> &nbsp;·&nbsp;
  dderosa &nbsp;·&nbsp; <a href="https://github.com/SilentGhostline/ghostrecon" style="color:#00ff41">github.com/SilentGhostline/ghostrecon</a>
  &nbsp;·&nbsp; {ts}
</div>
</body>
</html>"""

    return save_output(out_dir, "REPORT.html", html)


def _update_etc_hosts(target_ip: str, hostnames: set):
    section("/etc/hosts Update")
    new_entries = [f"{target_ip}\t{h}" for h in sorted(hostnames)]
    preview = "\n".join(new_entries)
    print(f"\n  {B}Entry da aggiungere:{RST}\n{Y}{preview}{RST}\n")

    if not check_root():
        warn("Non sei root — copia manualmente le righe sopra in /etc/hosts")
        tip(f"Oppure: echo '{new_entries[0]}' | sudo tee -a /etc/hosts")
        return

    etc_hosts = Path("/etc/hosts").read_text()
    to_add = [e for e in new_entries if e.split("\t")[1] not in etc_hosts]

    if not to_add:
        ok("Tutti gli hostname sono già in /etc/hosts")
        return

    from modules.output.ui import ask_yes_no
    if ask_yes_no(f"Aggiungere {len(to_add)} entry a /etc/hosts?", default=True):
        with open("/etc/hosts", "a") as fh:
            fh.write(f"\n# GhostRecon — {target_ip}\n")
            fh.write("\n".join(to_add) + "\n")
        ok(f"Aggiunte {len(to_add)} entry a /etc/hosts")
