# -*- coding: utf-8 -*-
"""
ai_stub.py — GhostRecon
Stub per integrazione AI locale (Ollama).
Interfaccia predisposta — da collegare nella prossima versione.
"""

from modules.output.ui import (
    section, info, ok, warn, tip,
    C, Y, G, R, M, W, BOLD, RST, DIM
)


# ──────────────────────────────────────────────────────────────────────────────
# CONFIGURAZIONE (da riempire con Ollama attivo)
# ──────────────────────────────────────────────────────────────────────────────
OLLAMA_URL   = "http://localhost:11434/api/generate"
DEFAULT_MODEL = "llama3"       # oppure "mistral", "codellama", ecc.
ENABLED       = False          # Imposta True quando Ollama è in esecuzione


# ──────────────────────────────────────────────────────────────────────────────
# INTERFACCIA PUBBLICA
# ──────────────────────────────────────────────────────────────────────────────

def analyze_findings(findings: list, target_ip: str = "", scope: str = "black") -> str:
    """
    Analizza i findings raccolti e suggerisce prossimi passi.
    Input: lista di dict {name, cvss, desc}
    Output: stringa di raccomandazioni
    """
    if not ENABLED:
        return _stub_analyze(findings, target_ip)

    prompt = _build_analysis_prompt(findings, target_ip, scope)
    return _query_ollama(prompt)


def suggest_next_step(ports: list, os_type: str = "unknown",
                      scope: str = "black", completed: list = None) -> str:
    """
    Suggerisce il prossimo modulo/tecnica da usare.
    Input: lista porte, os_type, scope, moduli già completati
    Output: suggerimento testo
    """
    if not ENABLED:
        return _stub_suggest(ports, os_type, scope, completed)

    prompt = _build_suggest_prompt(ports, os_type, scope, completed or [])
    return _query_ollama(prompt)


def explain_vuln(vuln_name: str, context: str = "") -> str:
    """Spiega una vulnerabilità e come sfruttarla."""
    if not ENABLED:
        return f"[AI stub] Spiega: {vuln_name} — abilita Ollama per analisi AI"
    prompt = (f"Explain the vulnerability '{vuln_name}' for a penetration tester. "
              f"Context: {context}. Include exploitation steps and remediation.")
    return _query_ollama(prompt)


def menu_ai(session, db=None):
    """Menu AI interattivo."""
    section("AI ASSISTANT — GhostRecon")
    if not ENABLED:
        warn("AI locale non abilitata.")
        info("Installa Ollama: https://ollama.ai")
        tip("Avvia: ollama serve")
        tip("Pull model: ollama pull llama3")
        tip(f"Poi imposta ENABLED=True e DEFAULT_MODEL in {__file__}")
        _show_static_tips(session)
        return

    from modules.output.ui import print_menu, ask_choice
    opts = [
        ("Analizza findings",   "AI review delle vulnerabilità trovate"),
        ("Suggerisci passo",    "Prossima tecnica da usare"),
        ("Spiega vulnerabilità","Dettagli su una vuln specifica"),
        ("Chat libera",         "Domanda libera al modello"),
    ]
    print_menu("AI ASSISTANT", opts, back=True)
    c = ask_choice("Selezione", len(opts))

    if c == 0:
        return
    elif c == 1:
        vulns = db.get_vulns() if db else []
        result = analyze_findings(vulns, session.active_ip, session.scope)
        print(f"\n  {C}{result}{RST}")
    elif c == 2:
        result = suggest_next_step(session.ports, session.os_type, session.scope)
        print(f"\n  {C}{result}{RST}")
    elif c == 3:
        from modules.output.ui import ask_string
        vuln = ask_string("Nome vulnerabilità")
        result = explain_vuln(vuln)
        print(f"\n  {C}{result}{RST}")
    elif c == 4:
        from modules.output.ui import ask_string
        question = ask_string("Domanda")
        result = _query_ollama(question)
        print(f"\n  {C}{result}{RST}")


# ──────────────────────────────────────────────────────────────────────────────
# INTERNALS
# ──────────────────────────────────────────────────────────────────────────────

def _query_ollama(prompt: str) -> str:
    """Query a Ollama API."""
    import json
    import urllib.request
    try:
        data = json.dumps({
            "model": DEFAULT_MODEL,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": 0.3, "num_predict": 512}
        }).encode()
        req = urllib.request.Request(
            OLLAMA_URL, data=data,
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            result = json.loads(resp.read())
            return result.get("response", "")
    except Exception as e:
        return f"[Ollama error: {e}]"


def _build_analysis_prompt(findings: list, target_ip: str, scope: str) -> str:
    findings_str = "\n".join(
        f"- {f.get('name','?')} (CVSS: {f.get('cvss',0)}, {f.get('desc','')})"
        for f in findings[:10]
    )
    return (f"You are a senior penetration tester. Target: {target_ip} ({scope} box).\n"
            f"Findings:\n{findings_str}\n\n"
            f"Provide: 1) Risk summary 2) Top 3 exploitation paths 3) Recommended next steps.")


def _build_suggest_prompt(ports: list, os_type: str, scope: str, completed: list) -> str:
    port_str = ", ".join(f"{p}/{s}" for p, s in ports[:15])
    comp_str = ", ".join(completed) if completed else "none"
    return (f"Penetration test ({scope} box). OS: {os_type}. Open ports: {port_str}. "
            f"Completed: {comp_str}. "
            f"Suggest the single most impactful next step with exact commands.")


def _stub_analyze(findings: list, target_ip: str) -> str:
    if not findings:
        return "Nessun finding da analizzare."
    critical = [f for f in findings if f.get('cvss', 0) >= 9.0]
    high     = [f for f in findings if 7.0 <= f.get('cvss', 0) < 9.0]
    msg = f"[AI stub — abilita Ollama] Trovati {len(findings)} findings. "
    if critical:
        msg += f"{len(critical)} CRITICI: {', '.join(f['name'] for f in critical[:3])}. "
    if high:
        msg += f"{len(high)} HIGH severity."
    return msg


def _stub_suggest(ports: list, os_type: str, scope: str, completed: list) -> str:
    port_nums = [p for p, _ in ports]
    if "445" in port_nums and "smb_enum" not in completed:
        return "[AI stub] Suggerito: SMB Enumeration (porta 445 aperta)"
    if "389" in port_nums and "ldap_enum" not in completed:
        return "[AI stub] Suggerito: LDAP Enumeration (porta 389 aperta)"
    if "80" in port_nums or "443" in port_nums:
        return "[AI stub] Suggerito: Web Enumeration (HTTP/HTTPS presente)"
    return "[AI stub] Suggerito: Nmap version scan su tutte le porte aperte"


def _show_static_tips(session):
    """Tips statici quando AI non disponibile."""
    info("Analisi statica basata su porte e scope:")
    ports = [p for p, _ in session.ports]
    if "445" in ports or "139" in ports:
        tip("SMB presente → Prova enum4linux + CrackMapExec")
    if "88" in ports:
        tip("Kerberos presente → AS-REP Roasting + Kerberoasting")
    if "389" in ports or "636" in ports:
        tip("LDAP presente → ldapsearch + bloodhound-python")
    if "3389" in ports:
        tip("RDP presente → BlueKeep check + credenziali trovate")
    if "22" in ports:
        tip("SSH presente → key auth check + brute force")
    if any(p in ports for p in ["80","443","8080","8443"]):
        tip("Web presente → gobuster + nikto + nuclei")
