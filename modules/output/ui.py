# -*- coding: utf-8 -*-
"""
ui.py — GhostRecon
Colori ANSI, banner custom, helper menu/input interattivi.
"""

import os
import sys
import shutil

# ──────────────────────────────────────────────────────────────────────────────
# ANSI COLORS
# ──────────────────────────────────────────────────────────────────────────────
R     = "\033[91m"
G     = "\033[92m"
Y     = "\033[93m"
B     = "\033[94m"
M     = "\033[95m"
C     = "\033[96m"
W     = "\033[97m"
BOLD  = "\033[1m"
DIM   = "\033[2m"
BLINK = "\033[5m"
RST   = "\033[0m"
UNDER = "\033[4m"

# Severity colors
SEV_CRIT   = f"\033[91m\033[1m"   # bright red bold
SEV_HIGH   = f"\033[38;5;202m"    # orange
SEV_MED    = f"\033[93m"          # yellow
SEV_LOW    = f"\033[96m"          # cyan
SEV_INFO   = f"\033[2m"           # dim

VERSION = "3.0.0"
TOOL_NAME = "GhostRecon"

# ──────────────────────────────────────────────────────────────────────────────
# BANNER PRINCIPALE
# ──────────────────────────────────────────────────────────────────────────────
def _get_terminal_width() -> int:
    return shutil.get_terminal_size((100, 24)).columns

# Skull ASCII art
_SKULL = f"""\
{G}   (  )   (   )  )       (   )   (  )
{G}    ) (   )  (  (         )  (   )  (
{G}    ( )  (    )  )       (    )  (    )
{R}    ___)( ___(___________) ___(___) ___
{R}   (  _____________________  ___________  )
{R}   |  ( ) ( ) ( ) ( ) ( ) |( ) ( ) ( ) ( ) |
{R}   |.-.-.-.-.-.-.-.-.-.-.-.-.-.-.-.-.-.-.-..|
{R}   |_________________________________________|{RST}"""

BANNER_ART = (
    f"\n"
    f"{G}{BOLD}"
    f"  ░██████╗░██╗  ██╗░█████╗░░██████╗████████╗  ██████╗░███████╗░█████╗░░█████╗░███╗░░██╗\n"
    f"  ██╔════╝░██║  ██║██╔══██╗██╔════╝╚══██╔══╝  ██╔══██╗██╔════╝██╔══██╗██╔══██╗████╗░██║\n"
    f"  ██║░░██╗░███████║██║░░██║╚█████╗░░░░██║░░░  ██████╔╝█████╗░░██║░░╚═╝██║░░██║██╔██╗██║\n"
    f"  ██║░░╚██╗██╔══██║██║░░██║░╚═══██╗░░░██║░░░  ██╔══██╗██╔══╝░░██║░░██╗██║░░██║██║╚████║\n"
    f"  ╚██████╔╝██║░░██║╚█████╔╝██████╔╝░░░██║░░░  ██║░░██║███████╗╚█████╔╝╚█████╔╝██║░╚███║\n"
    f"  ░╚═════╝░╚═╝░░╚═╝░╚════╝░╚═════╝░░░░╚═╝░░░  ╚═╝░░╚═╝╚══════╝░╚════╝░░╚════╝░╚═╝░░╚══╝\n"
    f"{RST}"
)

def print_banner():
    os.system("clear")
    w = _get_terminal_width()
    line_g  = f"{G}{'━' * min(w - 2, 88)}{RST}"
    line_b  = f"{C}{'─' * min(w - 2, 88)}{RST}"
    line_r  = f"{R}{'·' * min(w - 2, 88)}{RST}"

    print(BANNER_ART)

    # Teschi ASCII
    skull = (
        f"  {G}  (skull)  {RST}          {R}[ {W}{BOLD}GhostRecon{RST} {R}]{RST}          {G}  (skull)  {RST}"
    )
    # Riga skulls disegnati in ASCII
    print(f"  {G}   ░░░     ░░░{RST}                                            {G}   ░░░     ░░░{RST}")
    print(f"  {G}  (   )   (   ){RST}                                           {G}  (   )   (   ){RST}")
    print(f"  {G}   ) (     ) ({RST}    {R}{BOLD}╔{'═'*42}╗{RST}    {G}   ) (     ) ({RST}")
    print(f"  {R}  .--.   .--. {RST}   {R}{BOLD}║{RST}  {W}{BOLD}  ☠  GhostRecon v{VERSION}  ☠  {RST}  {R}{BOLD}║{RST}   {R}  .--.   .--. {RST}")
    print(f"  {R} |o  o| |o  o|{RST}   {R}{BOLD}║{RST}  {G}  by SilentGhostline · dderosa  {RST}  {R}{BOLD}║{RST}   {R} |o  o| |o  o|{RST}")
    print(f"  {R}  \\/     \\/ {RST}    {R}{BOLD}╚{'═'*42}╝{RST}    {R}  \\/     \\/{RST}")
    print()
    print(line_g)

    # Info bar con colori misti
    print(f"  {G}▸{RST} {W}{BOLD}GhostRecon v{VERSION}{RST}  {DIM}|{RST}  "
          f"{C}Professional Penetration Testing Framework{RST}")
    print(f"  {R}▸{RST} {DIM}Author:{RST} {G}dderosa{RST}  "
          f"{DIM}·{RST}  {C}HTB:{RST} {G}SilentGhostline{RST}  "
          f"{DIM}·{RST}  {C}github.com/SilentGhostline/ghostrecon{RST}")
    print(f"  {R}▸{RST} {DIM}Scope:{RST}  "
          f"{G}Black Box{RST}  {DIM}·{RST}  "
          f"{Y}Gray Box{RST}   {DIM}·{RST}  "
          f"{C}White Box{RST}  {DIM}·{RST}  "
          f"{R}AD · Cloud · Web · Linux{RST}")
    print(line_g)
    print()


def print_module_banner(title: str, subtitle: str = "", color: str = None):
    """Banner per ogni modulo con titolo custom."""
    c = color or C
    w = _get_terminal_width()
    line = "━" * min(w - 4, 74)
    print(f"\n{c}{BOLD}  ┌{line}┐{RST}")
    print(f"{c}{BOLD}  │  {R}☠  {W}{BOLD}{title:<66}{c}  │{RST}")
    if subtitle:
        print(f"{c}  │  {DIM}   {subtitle:<66}{c}  │{RST}")
    print(f"{c}{BOLD}  └{line}┘{RST}\n")


def section(title: str):
    bar = "━" * 64
    print(f"\n{B}{BOLD}{bar}{RST}")
    print(f"{B}{BOLD}  ▶  {title}{RST}")
    print(f"{B}{BOLD}{bar}{RST}\n")


# ──────────────────────────────────────────────────────────────────────────────
# LOGGING
# ──────────────────────────────────────────────────────────────────────────────
def info(msg: str):    print(f"  {C}[*]{RST} {msg}")
def ok(msg: str):      print(f"  {G}[+]{RST} {msg}")
def warn(msg: str):    print(f"  {Y}[!]{RST} {msg}")
def err(msg: str):     print(f"  {R}[-]{RST} {msg}")
def found(msg: str):   print(f"  {M}{BOLD}[★]{RST} {msg}")
def saved(fname: str): print(f"  {DIM}    └─ salvato: {fname}{RST}")
def tip(msg: str):     print(f"  {Y}{DIM}[→]{RST} {msg}")
def loot(msg: str):    print(f"  {G}{BOLD}[💰]{RST} {msg}")
def debug(msg: str):   print(f"  {DIM}[D]{RST} {DIM}{msg}{RST}")


def alert_critical(title: str, detail: str):
    """Banner alert per vulnerabilità critiche CVSS >= 9."""
    w = _get_terminal_width()
    bar = "█" * min(w - 2, 78)
    print(f"\n{SEV_CRIT}{bar}{RST}")
    print(f"{SEV_CRIT}  ⚠  VULNERABILITÀ CRITICA RILEVATA  ⚠{RST}")
    print(f"{SEV_CRIT}  ▶  {title}{RST}")
    print(f"{SEV_CRIT}  ▷  {detail}{RST}")
    print(f"{SEV_CRIT}{bar}{RST}\n")


def alert_high(title: str, detail: str):
    """Banner alert per vulnerabilità HIGH CVSS >= 7."""
    w = _get_terminal_width()
    bar = "▓" * min(w - 2, 78)
    print(f"\n{SEV_HIGH}{bar}{RST}")
    print(f"{SEV_HIGH}  ⚠  HIGH SEVERITY  —  {title}{RST}")
    print(f"{SEV_HIGH}  ▷  {detail}{RST}")
    print(f"{SEV_HIGH}{bar}{RST}\n")


def alert_medium(title: str, detail: str):
    print(f"\n{SEV_MED}  [MEDIUM] {title} — {detail}{RST}")


def alert_low(title: str, detail: str):
    print(f"  {SEV_LOW}[LOW] {title} — {detail}{RST}")


# ──────────────────────────────────────────────────────────────────────────────
# JOB STATUS BAR
# ──────────────────────────────────────────────────────────────────────────────
def print_jobs_bar(jobs: list):
    """Stampa una barra compatta con lo stato dei job attivi."""
    if not jobs:
        return
    print(f"\n  {DIM}{'─'*64}{RST}")
    print(f"  {C}[JOBS]{RST}")
    for j in jobs:
        jid    = j.get("id", "?")
        name   = j.get("name", "unknown")[:30]
        status = j.get("status", "unknown")
        elapsed= j.get("elapsed", "")

        if status == "RUNNING":
            sc = G
        elif status == "DONE":
            sc = C
        elif status == "FAILED":
            sc = R
        elif status == "QUEUED":
            sc = Y
        else:
            sc = DIM

        findings = j.get("findings", "")
        f_str = f"  → {findings}" if findings else ""
        print(f"  {DIM}[{jid}]{RST} {sc}{status:<8}{RST} {name:<32} {DIM}{elapsed}{RST}{G}{f_str}{RST}")
    print(f"  {DIM}{'─'*64}{RST}\n")


# ──────────────────────────────────────────────────────────────────────────────
# MENU HELPERS
# ──────────────────────────────────────────────────────────────────────────────
def print_menu(title: str, options: list, back: bool = True):
    print(f"\n{B}{BOLD}  ┌─ {title} {'─'*max(0,52-len(title))}┐{RST}")
    for i, opt in enumerate(options, 1):
        label = opt[0]
        desc  = opt[1] if len(opt) > 1 else ""
        num   = f"{Y}{BOLD}{i:>2}{RST}"
        tag   = f" {M}[NEW]{RST}" if len(opt) > 2 and opt[2] == "new" else ""
        if desc:
            print(f"  {B}│{RST}  {num}  {W}{label:<28}{RST} {DIM}{desc}{RST}{tag}")
        else:
            print(f"  {B}│{RST}  {num}  {W}{label}{RST}{tag}")
    if back:
        print(f"  {B}│{RST}  {Y}{BOLD} 0{RST}  {DIM}← Torna indietro{RST}")
    print(f"{B}{BOLD}  └{'─'*55}┘{RST}")


def ask_choice(prompt: str, max_val: int, allow_zero: bool = True) -> int:
    while True:
        try:
            raw = input(f"\n  {C}❯{RST} {prompt} [{0 if allow_zero else 1}-{max_val}]: ").strip()
            val = int(raw)
            low = 0 if allow_zero else 1
            if low <= val <= max_val:
                return val
            warn(f"Valore fuori range ({low}-{max_val})")
        except (ValueError, EOFError):
            warn("Input non valido — inserisci un numero.")
        except KeyboardInterrupt:
            print(f"\n{Y}  Ctrl+C — ritorno al menu precedente.{RST}")
            return 0


def ask_string(prompt: str, default: str = "", allow_empty: bool = False) -> str:
    d = f" [{DIM}{default}{RST}]" if default else ""
    while True:
        try:
            raw = input(f"  {C}❯{RST} {prompt}{d}: ").strip()
            if not raw and default:
                return default
            if not raw and not allow_empty:
                warn("Campo obbligatorio.")
                continue
            return raw
        except (EOFError, KeyboardInterrupt):
            return default


def ask_yes_no(prompt: str, default: bool = True) -> bool:
    hint = f"{G}Y{RST}/{DIM}n{RST}" if default else f"{DIM}y{RST}/{G}N{RST}"
    try:
        raw = input(f"  {C}❯{RST} {prompt} [{hint}]: ").strip().lower()
        if not raw:
            return default
        return raw in ("y", "yes", "si", "s", "1")
    except (EOFError, KeyboardInterrupt):
        return default


def ask_multi_choice(prompt: str, options: list) -> list:
    """Permette selezione multipla separata da virgola."""
    print_menu(prompt, options, back=False)
    raw = ask_string("Seleziona (es: 1,3,5 oppure 'all')", allow_empty=True)
    if not raw or raw.lower() == "all":
        return list(range(1, len(options) + 1))
    selected = []
    for p in raw.split(","):
        try:
            v = int(p.strip())
            if 1 <= v <= len(options):
                selected.append(v)
        except ValueError:
            pass
    return selected


def confirm_action(cmd: str) -> bool:
    print(f"\n  {DIM}Comando:{RST} {Y}{cmd}{RST}")
    return ask_yes_no("Eseguire?", default=True)


def pause():
    try:
        input(f"\n  {DIM}[ premi INVIO per continuare ]{RST}")
    except (EOFError, KeyboardInterrupt):
        pass


def fmt_size(size: int) -> str:
    if size < 1024:
        return f"{size}B"
    elif size < 1024 * 1024:
        return f"{size//1024}KB"
    else:
        return f"{size//(1024*1024)}MB"


def scope_badge(scope: str) -> str:
    badges = {
        "black": f"{R}[BLACK BOX]{RST}",
        "gray":  f"{Y}[GRAY BOX]{RST}",
        "white": f"{G}[WHITE BOX]{RST}",
    }
    return badges.get(scope, f"{DIM}[UNKNOWN]{RST}")


def os_badge(os_type: str) -> str:
    badges = {
        "linux":   f"{G}[LINUX]{RST}",
        "windows": f"{Y}[WINDOWS]{RST}",
        "cloud":   f"{C}[CLOUD]{RST}",
        "unknown": f"{DIM}[UNKNOWN]{RST}",
    }
    return badges.get(os_type.lower(), f"{DIM}[{os_type.upper()}]{RST}")
