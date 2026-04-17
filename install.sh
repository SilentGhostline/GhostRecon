#!/bin/bash
# ─────────────────────────────────────────────────────────────────────────────
# GhostRecon v3.0 — Install Script
# dderosa | github.com/SilentGhostline/ghostrecon
# ─────────────────────────────────────────────────────────────────────────────

set -e

RED='\033[91m'
GREEN='\033[92m'
YELLOW='\033[93m'
CYAN='\033[96m'
BOLD='\033[1m'
RST='\033[0m'

banner() {
echo -e "${GREEN}${BOLD}"
cat << 'EOF'
  ░██████╗░██╗  ██╗░█████╗░░██████╗████████╗  ██████╗░███████╗░█████╗░░█████╗░███╗░░██╗
  ██╔════╝░██║  ██║██╔══██╗██╔════╝╚══██╔══╝  ██╔══██╗██╔════╝██╔══██╗██╔══██╗████╗░██║
  ██║░░██╗░███████║██║░░██║╚█████╗░░░░██║░░░  ██████╔╝█████╗░░██║░░╚═╝██║░░██║██╔██╗██║
  ██║░░╚██╗██╔══██║██║░░██║░╚═══██╗░░░██║░░░  ██╔══██╗██╔══╝░░██║░░██╗██║░░██║██║╚████║
  ╚██████╔╝██║░░██║╚█████╔╝██████╔╝░░░██║░░░  ██║░░██║███████╗╚█████╔╝╚█████╔╝██║░╚███║
  ░╚═════╝░╚═╝░░╚═╝░╚════╝░╚═════╝░░░░╚═╝░░░  ╚═╝░░╚═╝╚══════╝░╚════╝░░╚════╝░╚═╝░░╚══╝
EOF
echo -e "${RST}"
echo -e "  ${RED}   (   )  (skull)  (   )            (   )  (skull)  (   )   ${RST}"
echo -e "  ${RED}    \\_/    .--.    \\_/               \\_/    .--.    \\_/    ${RST}"
echo -e "  ${RED}          |oo|                              |oo|            ${RST}"
echo -e "  ${RED}           \\/                                \\/             ${RST}"
echo -e "  ${GREEN}──────────────────────────────────────────────────────────${RST}"
echo -e "  ${CYAN}☠  GhostRecon v3.0 — Install Script${RST}"
echo -e "  ${GREEN}Author : ${CYAN}dderosa${RST}  ${GREEN}·${RST}  ${CYAN}SilentGhostline${RST}  ${GREEN}·${RST}  ${CYAN}github.com/SilentGhostline/ghostrecon${RST}"
echo -e "  ${GREEN}──────────────────────────────────────────────────────────${RST}"
echo ""
}

info()  { echo -e "  ${CYAN}[*]${RST} $1"; }
ok()    { echo -e "  ${GREEN}[+]${RST} $1"; }
warn()  { echo -e "  ${YELLOW}[!]${RST} $1"; }
fail()  { echo -e "  ${RED}[-]${RST} $1"; }

check_root() {
    if [ "$EUID" -ne 0 ]; then
        warn "Alcuni tool richiedono root (apt install)."
        warn "Consigliato: sudo bash install.sh"
    fi
}

# ─── APT packages ─────────────────────────────────────────────────────────────
install_apt() {
    info "Installazione pacchetti APT..."
    apt_packages=(
        nmap nikto gobuster ffuf feroxbuster
        smbclient enum4linux ldap-utils whois
        snmp snmp-mibs-downloader onesixtyone
        hydra john hashcat medusa
        net-tools dnsutils curl wget git
        python3 python3-pip python3-venv
        freerdp2-x11 rpcbind nfs-common
        smtp-user-enum finger
        sqlmap
    )
    if command -v apt &>/dev/null; then
        apt update -q
        for pkg in "${apt_packages[@]}"; do
            if ! dpkg -l "$pkg" &>/dev/null; then
                apt install -y -q "$pkg" 2>/dev/null && ok "$pkg" || warn "$pkg (skip)"
            else
                ok "$pkg (già installato)"
            fi
        done
    else
        warn "apt non trovato — installa manualmente i pacchetti"
    fi
}

# ─── Python packages ──────────────────────────────────────────────────────────
install_python() {
    info "Installazione pacchetti Python..."
    python_packages=(
        impacket
        bloodhound
        crackmapexec
        ldapdomaindump
        scoutsuite
        shodan
        censys
        boto3
        azure-cli
        roadtools
    )
    for pkg in "${python_packages[@]}"; do
        pip3 install --quiet "$pkg" 2>/dev/null && ok "pip: $pkg" || warn "pip: $pkg (skip)"
    done
}

# ─── Go tools ─────────────────────────────────────────────────────────────────
install_go_tools() {
    if ! command -v go &>/dev/null; then
        warn "Go non trovato — skip tool Go (subfinder, nuclei, amass, kerbrute)"
        info "Installa Go: https://go.dev/doc/install"
        return
    fi
    info "Installazione tool Go..."
    go_tools=(
        "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
        "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
        "github.com/ropnop/kerbrute@latest"
        "github.com/owasp-amass/amass/v4/...@master"
    )
    for tool in "${go_tools[@]}"; do
        tool_name=$(echo "$tool" | awk -F/ '{print $NF}' | cut -d@ -f1)
        go install "$tool" 2>/dev/null && ok "go: $tool_name" || warn "go: $tool_name (skip)"
    done
}

# ─── Ruby gems ────────────────────────────────────────────────────────────────
install_gems() {
    if ! command -v gem &>/dev/null; then
        warn "gem non trovato — skip WPScan, evil-winrm"
        return
    fi
    info "Installazione Ruby gems..."
    gem install wpscan --quiet 2>/dev/null && ok "wpscan" || warn "wpscan (skip)"
    gem install evil-winrm --quiet 2>/dev/null && ok "evil-winrm" || warn "evil-winrm (skip)"
}

# ─── SecLists ─────────────────────────────────────────────────────────────────
install_seclists() {
    if [ -d "/usr/share/seclists" ]; then
        ok "SecLists già installato"
        return
    fi
    if command -v apt &>/dev/null; then
        info "Installazione SecLists..."
        apt install -y -q seclists 2>/dev/null && ok "SecLists" || \
            warn "SecLists via apt fallito — clona manualmente: git clone https://github.com/danielmiessler/SecLists /usr/share/seclists"
    fi
}

# ─── Chisel ───────────────────────────────────────────────────────────────────
install_chisel() {
    if command -v chisel &>/dev/null; then
        ok "chisel già installato"
        return
    fi
    info "Download chisel..."
    LATEST=$(curl -s "https://api.github.com/repos/jpillora/chisel/releases/latest" | grep '"tag_name"' | cut -d'"' -f4)
    wget -q "https://github.com/jpillora/chisel/releases/download/${LATEST}/chisel_${LATEST#v}_linux_amd64.gz" -O /tmp/chisel.gz 2>/dev/null && \
        gunzip /tmp/chisel.gz && \
        mv /tmp/chisel /usr/local/bin/chisel && \
        chmod +x /usr/local/bin/chisel && \
        ok "chisel" || warn "chisel (installa manualmente)"
}

# ─── Summary ──────────────────────────────────────────────────────────────────
print_summary() {
    echo ""
    echo -e "  ${GREEN}☠  ────────────────────────────────────────────── ☠${RST}"
    echo -e "  ${GREEN}${BOLD}  Installazione completata! GhostRecon è pronto.${RST}"
    echo -e "  ${GREEN}☠  ────────────────────────────────────────────── ☠${RST}"
    echo ""
    echo -e "  ${RED}▶  Avvio framework:${RST}"
    echo -e "  ${GREEN}     sudo python3 main.py${RST}"
    echo ""
    echo -e "  ${RED}▶  Con parametri:${RST}"
    echo -e "  ${GREEN}     sudo python3 main.py -t 10.10.11.100 --scope black${RST}"
    echo -e "  ${GREEN}     sudo python3 main.py -t 10.10.11.100 --os windows --scope gray${RST}"
    echo -e "  ${GREEN}     sudo python3 main.py --resume ./ghostrecon_SESSION/session.json${RST}"
    echo ""
    echo -e "  ${CYAN}▶  Tool manuali consigliati (non inclusi):${RST}"
    echo -e "  ${DIM}     BloodHound GUI : https://github.com/BloodHoundAD/BloodHound${RST}"
    echo -e "  ${DIM}     Metasploit     : https://www.metasploit.com/download${RST}"
    echo -e "  ${DIM}     Burp Suite     : https://portswigger.net/burp${RST}"
    echo -e "  ${DIM}     Ollama (AI)    : https://ollama.ai  [richiesto per AI v3.0]${RST}"
    echo ""
    echo -e "  ${GREEN}──────────────────────────────────────────────────────${RST}"
    echo -e "  ${GREEN}${BOLD}  ☠  GhostRecon v3.0${RST}  ${DIM}·  dderosa  ·  SilentGhostline${RST}"
    echo -e "  ${CYAN}     github.com/SilentGhostline/ghostrecon${RST}"
    echo -e "  ${GREEN}──────────────────────────────────────────────────────${RST}"
    echo ""
}

# ─── Main ─────────────────────────────────────────────────────────────────────
banner
check_root

case "${1:-all}" in
    apt)    install_apt ;;
    python) install_python ;;
    go)     install_go_tools ;;
    gems)   install_gems ;;
    all)
        install_apt
        install_python
        install_go_tools
        install_gems
        install_seclists
        install_chisel
        ;;
    *)
        echo "Usage: $0 [all|apt|python|go|gems]"
        exit 1
        ;;
esac

print_summary
