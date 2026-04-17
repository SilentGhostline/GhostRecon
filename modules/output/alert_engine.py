# -*- coding: utf-8 -*-
"""
alert_engine.py — GhostRecon
Rilevamento vulnerabilità in output, banner colorati, scrittura DB.
"""

from modules.output.ui import alert_critical, alert_high, alert_medium, alert_low, found
from modules.output.utils import check_known_vuln, KNOWN_VULNS


def analyze_and_alert(output: str, host_ip: str, port: str = None,
                      module: str = "unknown", db=None) -> list:
    """
    Analizza output di un tool, rileva vulnerabilità note,
    stampa alert e scrive nel DB.
    Ritorna lista di vuln trovate.
    """
    if not output:
        return []

    vulns_found = check_known_vuln(output)
    results = []

    for v in vulns_found:
        name  = v["name"]
        cvss  = v.get("cvss", 0)
        desc  = v.get("desc", "")
        vid   = v.get("id", "")

        # Stampa banner in base a severity
        if cvss >= 9.0:
            alert_critical(f"{name} (CVSS {cvss})", f"{desc} | host: {host_ip}" + (f" port: {port}" if port else ""))
        elif cvss >= 7.0:
            alert_high(f"{name} (CVSS {cvss})", f"{desc} | host: {host_ip}")
        elif cvss >= 4.0:
            alert_medium(f"{name} (CVSS {cvss})", f"{desc}")
        else:
            alert_low(f"{name}", f"{desc}")

        # Scrivi nel DB
        if db:
            db.add_vuln(
                host_ip=host_ip,
                name=name,
                cvss=cvss,
                port=port,
                vuln_id=vid,
                desc=desc,
                output=output[:2000]
            )
            db.log_action(
                module=module,
                action=f"vuln_found: {name}",
                result=f"CVSS={cvss}",
                host_ip=host_ip
            )

        results.append(v)

    # Controlla anche output grezzo per marker generici
    _check_generic_markers(output, host_ip, port, module, db, results)

    return results


def _check_generic_markers(output: str, host_ip: str, port: str = None,
                            module: str = "unknown", db=None, existing: list = None):
    """Cerca marker generici non coperti dal dizionario."""
    existing_names = {v["name"] for v in (existing or [])}

    markers_high = [
        ("Remote Code Execution", 9.0),
        ("Command Injection", 9.0),
        ("SQL injection", 8.5),
        ("Directory Traversal", 7.5),
        ("Path Traversal", 7.5),
        ("SSRF", 8.0),
        ("XXE", 7.5),
        ("Deserialization", 8.5),
    ]
    markers_med = [
        ("Cross-Site Scripting", 6.1),
        ("Open Redirect", 6.1),
        ("CSRF", 5.9),
        ("Information Disclosure", 5.3),
        ("Default Credentials", 7.0),
        ("Anonymous access", 5.0),
    ]

    output_l = output.lower()

    for name, cvss in markers_high:
        if name.lower() in output_l and name not in existing_names:
            alert_high(f"{name} (detected)", f"host: {host_ip}")
            if db:
                db.add_vuln(host_ip=host_ip, name=name, cvss=cvss,
                             port=port, vuln_id="generic", output=output[:1000])

    for name, cvss in markers_med:
        if name.lower() in output_l and name not in existing_names:
            alert_medium(f"{name} (detected)", f"host: {host_ip}")
            if db:
                db.add_vuln(host_ip=host_ip, name=name, cvss=cvss,
                             port=port, vuln_id="generic", output=output[:1000])


def check_service_defaults(host_ip: str, port: str, service: str, db=None):
    """
    Controlla servizi noti per credenziali default comuni.
    """
    defaults = {
        "ftp":    ("anonymous", "", "Anonymous FTP login", 6.5),
        "smtp":   (None, None, "SMTP open relay check", 5.0),
        "snmp":   ("public", None, "SNMP default community string", 7.5),
        "redis":  (None, None, "Redis no auth", 9.8),
        "mongodb":(None, None, "MongoDB no auth", 9.8),
        "elasticsearch": (None, None, "Elasticsearch no auth", 9.8),
    }

    svc_l = service.lower() if service else ""
    for svc_key, (user, pwd, desc, cvss) in defaults.items():
        if svc_key in svc_l or svc_key in port:
            if cvss >= 7.0:
                alert_high(f"Potenziale {desc}", f"host: {host_ip} port: {port}")
            else:
                alert_medium(f"Potenziale {desc}", f"host: {host_ip} port: {port}")
            if db:
                db.add_vuln(
                    host_ip=host_ip, name=desc, cvss=cvss,
                    port=port, vuln_id="default_cred", desc=desc
                )
