# -*- coding: utf-8 -*-
"""
utils.py — GhostRecon
Funzioni condivise: run, run_live, tool_ok, save_output, wordlists, validazione.
"""

import subprocess
import os
import socket
import re
import json
from datetime import datetime
from pathlib import Path

# ──────────────────────────────────────────────────────────────────────────────
# ESECUZIONE COMANDI
# ──────────────────────────────────────────────────────────────────────────────
def run(cmd: str, timeout: int = 120) -> tuple:
    """Esegue comando shell. Ritorna (stdout, stderr, returncode)."""
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True,
            text=True, timeout=timeout
        )
        return result.stdout, result.stderr, result.returncode
    except subprocess.TimeoutExpired:
        return "", "timeout", 1
    except Exception as exc:
        return "", str(exc), 1


def run_live(cmd: str, timeout: int = 300, prefix: str = "  ") -> tuple:
    """
    Esegue comando mostrando output in tempo reale.
    Ritorna (stdout_completo, returncode).
    """
    full_output = []
    try:
        proc = subprocess.Popen(
            cmd, shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True, bufsize=1
        )
        for line in proc.stdout:
            print(f"{prefix}{line}", end="", flush=True)
            full_output.append(line)
        proc.wait(timeout=timeout)
        return "".join(full_output), proc.returncode
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except Exception:
            pass
        return "".join(full_output), 1
    except Exception as exc:
        return "", 1


def run_background(cmd: str, out_file: Path, timeout: int = 1800) -> subprocess.Popen:
    """
    Avvia un processo in background redirigendo stdout/stderr su file.
    Ritorna il Popen object (non bloccante).
    """
    fh = open(out_file, "w", encoding="utf-8", errors="replace")
    proc = subprocess.Popen(
        cmd, shell=True,
        stdout=fh, stderr=fh,
        text=True
    )
    return proc


def tool_ok(tool: str) -> bool:
    """Ritorna True se il tool è nel PATH."""
    out, _, rc = run(f"which {tool} 2>/dev/null", timeout=5)
    return rc == 0 and bool(out.strip())


def check_root() -> bool:
    return os.geteuid() == 0


def tools_check(tools: list) -> dict:
    """Controlla disponibilità di una lista di tool. Ritorna {tool: bool}."""
    return {t: tool_ok(t) for t in tools}


# ──────────────────────────────────────────────────────────────────────────────
# OUTPUT
# ──────────────────────────────────────────────────────────────────────────────
def setup_output(target_ip: str, base_dir: str = ".") -> Path:
    ts      = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = Path(base_dir) / f"recon_{target_ip.replace('.', '_')}_{ts}"
    out_dir.mkdir(parents=True, exist_ok=True)
    loot = out_dir / "loot"
    loot.mkdir(exist_ok=True)
    return out_dir


def save_output(out_dir: Path, filename: str, content: str) -> Path:
    path = out_dir / filename
    with open(path, "w", encoding="utf-8", errors="replace") as fh:
        fh.write(content)
    return path


def append_output(out_dir: Path, filename: str, content: str) -> Path:
    path = out_dir / filename
    with open(path, "a", encoding="utf-8", errors="replace") as fh:
        fh.write(content)
    return path


def save_loot(out_dir: Path, filename: str, content: str) -> Path:
    loot_dir = out_dir / "loot"
    loot_dir.mkdir(exist_ok=True)
    path = loot_dir / filename
    with open(path, "w", encoding="utf-8", errors="replace") as fh:
        fh.write(content)
    return path


# ──────────────────────────────────────────────────────────────────────────────
# WORDLISTS
# ──────────────────────────────────────────────────────────────────────────────
WORDLISTS: dict = {
    "common": [
        "/usr/share/wordlists/dirb/common.txt",
        "/usr/share/seclists/Discovery/Web-Content/common.txt",
        "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
    ],
    "medium": [
        "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
        "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt",
    ],
    "large": [
        "/usr/share/wordlists/dirbuster/directory-list-2.3-big.txt",
        "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-big.txt",
    ],
    "vhost": [
        "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
        "/usr/share/seclists/Discovery/DNS/bitquark-subdomains-top100000.txt",
    ],
    "api": [
        "/usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt",
        "/usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt",
    ],
    "users": [
        "/usr/share/seclists/Usernames/Names/names.txt",
        "/usr/share/seclists/Usernames/xato-net-10-million-usernames.txt",
        "/usr/share/wordlists/metasploit/unix_users.txt",
    ],
    "passwords": [
        "/usr/share/wordlists/rockyou.txt",
        "/usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-1000.txt",
    ],
    "ldap_users": [
        "/usr/share/seclists/Usernames/Names/names.txt",
    ],
}


def get_wordlist(key: str) -> str | None:
    for wl in WORDLISTS.get(key, []):
        if Path(wl).exists():
            return wl
    return None


def list_available_wordlists() -> dict:
    return {k: get_wordlist(k) for k in WORDLISTS}


# ──────────────────────────────────────────────────────────────────────────────
# VALIDAZIONE / NETWORK
# ──────────────────────────────────────────────────────────────────────────────
def validate_ip(ip: str) -> bool:
    try:
        socket.inet_aton(ip)
        return len(ip.split(".")) == 4
    except socket.error:
        return False


def validate_cidr(cidr: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_network(cidr, strict=False)
        return True
    except ValueError:
        return False


def validate_domain(domain: str) -> bool:
    pattern = r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$"
    return bool(re.match(pattern, domain))


def ttl_to_os(target_ip: str) -> str:
    out, _, rc = run(f"ping -c 2 -W 2 {target_ip}", timeout=10)
    if rc != 0:
        return "unknown"
    m = re.search(r"ttl=(\d+)", out, re.IGNORECASE)
    if m:
        ttl = int(m.group(1))
        if ttl <= 64:
            return "linux"
        elif ttl <= 128:
            return "windows"
    return "unknown"


def infer_os_from_ports(ports: list) -> str:
    port_nums = [p for p, _ in ports]
    if any(p in port_nums for p in ("88", "3389", "5985", "5986", "389", "636")):
        return "windows"
    if "22" in port_nums and "445" not in port_nums:
        return "linux"
    return "unknown"


def extract_ports(nmap_output: str) -> list:
    return re.findall(r"(\d+)/tcp\s+open\s+(\S+)", nmap_output)


def extract_ports_udp(nmap_output: str) -> list:
    return re.findall(r"(\d+)/udp\s+open\s+(\S+)", nmap_output)


def is_web_port(port: str, svc: str = "") -> bool:
    return (
        port in ("80", "443", "8080", "8443", "8000", "8888", "3000", "5000", "9090", "4443")
        or "http" in svc.lower()
    )


def web_proto(port: str) -> str:
    return "https" if port in ("443", "8443", "4443") else "http"


def now_ts() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def short_ts() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


# ──────────────────────────────────────────────────────────────────────────────
# HASH DETECTION
# ──────────────────────────────────────────────────────────────────────────────
HASH_PATTERNS = [
    (r"^\$2[aby]\$", "bcrypt"),
    (r"^\$6\$", "sha512crypt"),
    (r"^\$5\$", "sha256crypt"),
    (r"^\$1\$", "md5crypt"),
    (r"^[a-fA-F0-9]{32}$", "MD5"),
    (r"^[a-fA-F0-9]{40}$", "SHA1"),
    (r"^[a-fA-F0-9]{56}$", "SHA224"),
    (r"^[a-fA-F0-9]{64}$", "SHA256"),
    (r"^[a-fA-F0-9]{96}$", "SHA384"),
    (r"^[a-fA-F0-9]{128}$", "SHA512"),
    (r"^[a-fA-F0-9]{32}:[a-fA-F0-9]{32}$", "NTLM"),
    (r"^\$nt\$", "NTLM"),
    (r"^[a-zA-Z0-9+/]{43}=$", "SHA256base64"),
]


def detect_hash_type(h: str) -> str:
    h = h.strip()
    for pattern, name in HASH_PATTERNS:
        if re.match(pattern, h):
            return name
    return "unknown"


# ──────────────────────────────────────────────────────────────────────────────
# CVE / VULN PATTERNS
# ──────────────────────────────────────────────────────────────────────────────
KNOWN_VULNS = {
    "ms17-010":      {"name": "EternalBlue", "cvss": 9.8, "desc": "SMB RCE — Windows 7/2008R2/8/2012/10/2016"},
    "ms08-067":      {"name": "Conficker/NetAPI", "cvss": 10.0, "desc": "NetAPI RCE — Windows XP/2003/Vista/2008"},
    "cve-2021-44228": {"name": "Log4Shell", "cvss": 10.0, "desc": "Log4j2 JNDI RCE"},
    "cve-2021-21985": {"name": "vSphere RCE", "cvss": 9.8, "desc": "VMware vCenter RCE"},
    "cve-2020-1472":  {"name": "Zerologon", "cvss": 10.0, "desc": "Netlogon privilege escalation — DC takeover"},
    "cve-2019-0708":  {"name": "BlueKeep", "cvss": 9.8, "desc": "RDP RCE — Windows 7/2008"},
    "cve-2022-30190": {"name": "Follina", "cvss": 7.8, "desc": "MSDT RCE via Office"},
    "cve-2023-23397": {"name": "Outlook NTLM Leak", "cvss": 9.8, "desc": "Outlook NTLM hash leak"},
    "cve-2023-4966":  {"name": "CitrixBleed", "cvss": 9.4, "desc": "Citrix NetScaler session hijack"},
    "anonymous ftp":  {"name": "Anonymous FTP", "cvss": 6.5, "desc": "FTP accesso anonimo abilitato"},
    "anonymous smb":  {"name": "SMB Null Session", "cvss": 5.0, "desc": "SMB null session / anonymous access"},
    "shellshock":     {"name": "ShellShock", "cvss": 10.0, "desc": "Bash CGI RCE — CVE-2014-6271"},
    "heartbleed":     {"name": "Heartbleed", "cvss": 7.5, "desc": "OpenSSL memory leak — CVE-2014-0160"},
}


def check_known_vuln(text: str) -> list:
    """
    Scansiona testo per pattern di vulnerabilità note.
    Ritorna lista di dict {id, name, cvss, desc}.
    """
    results = []
    text_l = text.lower()
    for vid, vdata in KNOWN_VULNS.items():
        if vid in text_l:
            results.append({"id": vid, **vdata})
    if "vulnerable" in text_l:
        results.append({"id": "generic", "name": "Vulnerabilità generica (VULNERABLE)", "cvss": 7.0, "desc": "Trovato marker VULNERABLE nell'output"})
    return results
