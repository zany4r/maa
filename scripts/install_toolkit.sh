#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Malware Analysis Anything (MAA) — Cross-Platform Master Toolkit Installer
# Supports Linux (apt/dnf/pacman), macOS (Homebrew), and WSL.
#
# SAFETY WARNING:
#   Always analyze untrusted malware inside an isolated VM (e.g., REMnux or
#   FLARE-VM) with host-only/disconnected networking and clean snapshots.
#   Never execute malware samples on a host or production workstation.
# ==============================================================================

DRY_RUN=0
CATEGORY="all"

usage() {
  cat <<'EOF'
Usage: install_toolkit.sh [OPTIONS]

Install the Malware Analysis Master Tools List across 8 core categories.

Options:
  --dry-run              Preview planned commands and hints without modifying the system
  --category <name>      Install only a specific category (default: all)
  -h, --help             Show this help message and exit

Categories:
  all                    Install all supported categories (default)
  static                 Static Malware Analysis (diec, capa, floss, yara, yara-x, sigcheck, exiftool, binwalk, strings, trid, pestudio, pe-bear)
  re                     Reverse Engineering (ghidra, rizin, cutter, radare2, jadx, apktool, ilspycmd, dnSpyEx, gdb, lldb)
  dynamic                Dynamic Analysis & Debugging (frida-tools, x64dbg, procmon, procexp, sysmon, autoruns, tcpview, windbg)
  network                Network Malware Analysis (wireshark/tshark, mitmproxy, zeek, suricata, tcpdump, fakenet-ng)
  memory                 Memory Forensics (volatility3, memprocfs)
  document               Document Malware Analysis (oletools, pdfid, pdf-parser, oledump)
  mobile                 Android & Mobile (adb, objection, androguard, apkleaks)
  dfir                   DFIR (chainsaw, hayabusa, velociraptor, sleuthkit, kape/zimmerman hints)

Safety Notes:
  - Use an isolated analysis VM such as REMnux (Linux) or FLARE-VM (Windows).
  - Take a clean VM snapshot before installing dynamic/debugging tools or running samples.
  - Use host-only or simulated networking (e.g., INetSim / FakeNet-NG) during dynamic runs.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --category)
      if [[ $# -lt 2 ]]; then
        echo "[ERROR] --category requires a value." >&2
        exit 1
      fi
      CATEGORY="${2,,}"
      shift 2
      ;;
    --category=*)
      CATEGORY="${1#*=}"
      CATEGORY="${CATEGORY,,}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown argument: $1" >&2
      usage
      exit 1
      ;;
  esac
done

# Normalize category aliases
case "$CATEGORY" in
  all) ;;
  static|static-analysis) CATEGORY="static" ;;
  re|reverse|reverse-engineering) CATEGORY="re" ;;
  dynamic|debugging) CATEGORY="dynamic" ;;
  network|net) CATEGORY="network" ;;
  memory|mem|forensics) CATEGORY="memory" ;;
  document|documents|doc|docs) CATEGORY="document" ;;
  mobile|android) CATEGORY="mobile" ;;
  dfir) CATEGORY="dfir" ;;
  *)
    echo "[ERROR] Unknown category: $CATEGORY" >&2
    usage
    exit 1
    ;;
esac

OS_NAME="$(uname -s)"
PKG_MGR="none"
if [[ "$OS_NAME" == "Darwin" ]]; then
  command -v brew >/dev/null 2>&1 && PKG_MGR="brew"
elif [[ "$OS_NAME" == "Linux" ]]; then
  if command -v apt-get >/dev/null 2>&1; then
    PKG_MGR="apt"
  elif command -v dnf >/dev/null 2>&1; then
    PKG_MGR="dnf"
  elif command -v pacman >/dev/null 2>&1; then
    PKG_MGR="pacman"
  fi
fi

PYTHON_BIN=""
if command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi

log_section() {
  printf '\n=== %s ===\n' "$1"
}

log_info() {
  printf '[INFO] %s\n' "$1"
}

log_hint() {
  printf '[HINT] %s\n' "$1"
}

log_warn() {
  printf '[WARN] %s\n' "$1"
}

run_cmd() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[DRY-RUN] %s\n' "$*"
  else
    printf '[RUN] %s\n' "$*"
    "$@"
  fi
}

has_cmd() {
  command -v "$1" >/dev/null 2>&1
}

install_os_pkg() {
  local apt_pkg="$1"
  local dnf_pkg="${2:-$1}"
  local pacman_pkg="${3:-$1}"
  local brew_pkg="${4:-$1}"

  case "$PKG_MGR" in
    apt)
      [[ -n "$apt_pkg" ]] && run_cmd sudo apt-get install -y "$apt_pkg" || return 1
      ;;
    dnf)
      [[ -n "$dnf_pkg" ]] && run_cmd sudo dnf install -y "$dnf_pkg" || return 1
      ;;
    pacman)
      [[ -n "$pacman_pkg" ]] && run_cmd sudo pacman -S --noconfirm --needed "$pacman_pkg" || return 1
      ;;
    brew)
      [[ -n "$brew_pkg" ]] && run_cmd brew install "$brew_pkg" || return 1
      ;;
    *)
      return 1
      ;;
  esac
}

install_pip_pkg() {
  local pkg="$1"
  if has_cmd pipx; then
    run_cmd pipx install "$pkg" || run_cmd pipx upgrade "$pkg" || true
  elif [[ -n "$PYTHON_BIN" ]]; then
    run_cmd "$PYTHON_BIN" -m pip install --user --upgrade "$pkg"
  else
    log_warn "Python/pip not found; cannot install $pkg automatically. Install Python 3 + pipx first."
  fi
}

print_safety_banner() {
  cat <<'EOF'
+------------------------------------------------------------------------------+
| MALWARE ANALYSIS SAFETY NOTICE                                               |
| * Run dynamic analysis and untrusted samples ONLY inside an isolated VM      |
|   (REMnux for Linux, FLARE-VM for Windows).                                  |
| * Snapshot your VM cleanly before installing debuggers or running samples.   |
| * Disable shared folders and use host-only/isolated networking.              |
+------------------------------------------------------------------------------+
EOF
  log_info "Detected OS: $OS_NAME | Package manager: $PKG_MGR | Mode: $([[ $DRY_RUN -eq 1 ]] && echo DRY-RUN || echo INSTALL) | Category: $CATEGORY"
}

install_static() {
  log_section "Static Malware Analysis"
  # yara, exiftool, binwalk, strings (binutils)
  install_os_pkg "yara" "yara" "yara" "yara" || log_hint "YARA: https://virustotal.github.io/yara/"
  install_os_pkg "libimage-exiftool-perl" "perl-Image-ExifTool" "perl-image-exiftool" "exiftool" || log_hint "ExifTool: https://exiftool.org/"
  install_os_pkg "binwalk" "binwalk" "binwalk" "binwalk" || install_pip_pkg "binwalk"
  install_os_pkg "binutils" "binutils" "binutils" "binutils" || true

  # Python-based static tools
  install_pip_pkg "flare-capa"
  install_pip_pkg "flare-floss"

  # yara-x (yr)
  if has_cmd cargo; then
    run_cmd cargo install yara-x-cli || true
  else
    log_hint "yara-x (yr): Install Rust/cargo and run 'cargo install yara-x-cli' or download release from https://github.com/VirusTotal/yara-x/releases"
  fi

  # DIE (diec), PE-bear, PEStudio, Sigcheck, TrID
  if [[ "$PKG_MGR" == "brew" ]]; then
    run_cmd brew install --cask detect-it-easy || log_hint "DIE (diec): https://github.com/horsicq/DIE-engine/releases"
  else
    log_hint "Detect It Easy (diec/DIE): Download AppImage/tarball from https://github.com/horsicq/DIE-engine/releases"
  fi
  log_hint "TrID: Download Linux/macOS binary + defs from https://mark0.net/soft-trid-e.html"
  log_hint "PE-bear: https://github.com/hasherezade/pe-bear/releases (cross-platform Qt/AppImage or Windows)"
  log_hint "PEStudio & Sigcheck: Windows-native tools — use FLARE-VM with install_toolkit.ps1 (or Sysinternals on Windows)."
}

install_re() {
  log_section "Reverse Engineering"
  install_os_pkg "radare2" "radare2" "radare2" "radare2" || log_hint "radare2: https://github.com/radareorg/radare2"
  install_os_pkg "gdb" "gdb" "gdb" "gdb" || log_hint "GDB: Install via system package manager"
  install_os_pkg "lldb" "lldb" "lldb" "lldb" || log_hint "LLDB: Install via system package manager"
  install_os_pkg "apktool" "apktool" "android-apktool" "apktool" || log_hint "Apktool: https://apktool.org/"

  if [[ "$PKG_MGR" == "brew" ]]; then
    run_cmd brew install --cask ghidra || true
    run_cmd brew install jadx rizin || true
    run_cmd brew install --cask cutter || true
  else
    install_os_pkg "rizin" "rizin" "rizin" "rizin" || log_hint "Rizin: https://rizin.re/"
    install_os_pkg "jadx" "jadx" "jadx" "jadx" || log_hint "JADX: https://github.com/skylot/jadx/releases"
    log_hint "Ghidra: Download from https://ghidra-sre.org/ (requires JDK 17+)"
    log_hint "Cutter: Download AppImage from https://cutter.re/"
  fi

  # .NET ilspycmd
  if has_cmd dotnet; then
    run_cmd dotnet tool install --global ilspycmd || run_cmd dotnet tool update --global ilspycmd || true
  else
    log_hint "ilspycmd (ILSpy): Install .NET SDK and run 'dotnet tool install -g ilspycmd'"
  fi
  log_hint "dnSpyEx: Windows .NET debugger/decompiler — use FLARE-VM with install_toolkit.ps1 (https://github.com/dnSpyEx/dnSpy/releases)"
}

install_dynamic() {
  log_section "Dynamic Analysis & Debugging"
  install_pip_pkg "frida-tools"
  log_hint "x64dbg, Process Monitor (procmon), Process Explorer (procexp), Sysmon, Autoruns, TCPView, WinDbg:"
  log_hint "  These are Windows-native tools. Run scripts/install_toolkit.ps1 inside an isolated FLARE-VM."
}

install_network() {
  log_section "Network Malware Analysis"
  install_os_pkg "tshark" "wireshark-cli" "wireshark-cli" "wireshark" || log_hint "Wireshark/tshark: https://www.wireshark.org/"
  install_os_pkg "tcpdump" "tcpdump" "tcpdump" "tcpdump" || log_hint "tcpdump: https://www.tcpdump.org/"
  install_os_pkg "suricata" "suricata" "suricata" "suricata" || log_hint "Suricata: https://suricata.io/"
  install_os_pkg "zeek" "zeek" "zeek" "zeek" || log_hint "Zeek: https://zeek.org/get-zeek/"

  install_pip_pkg "mitmproxy"
  install_pip_pkg "flare-fakenet-ng"
}

install_memory() {
  log_section "Memory Forensics"
  install_pip_pkg "volatility3"
  log_hint "MemProcFS: Download release from https://github.com/ufrisk/MemProcFS/releases"
}

install_document() {
  log_section "Document Malware Analysis"
  install_pip_pkg "oletools"
  log_hint "Didier Stevens Suite (pdfid.py, pdf-parser.py, oledump.py):"
  log_hint "  Clone or download from https://github.com/DidierStevens/DidierStevensSuite (or preinstalled on REMnux)."
}

install_mobile() {
  log_section "Android & Mobile"
  install_os_pkg "adb" "android-tools" "android-tools" "android-platform-tools" || log_hint "ADB: Install Android platform-tools"
  install_pip_pkg "objection"
  install_pip_pkg "androguard"
  install_pip_pkg "apkleaks"
}

install_dfir() {
  log_section "Digital Forensics & Incident Response (DFIR)"
  install_os_pkg "sleuthkit" "sleuthkit" "sleuthkit" "sleuthkit" || log_hint "The Sleuth Kit: https://www.sleuthkit.org/"
  if has_cmd cargo; then
    run_cmd cargo install chainsaw || true
  else
    log_hint "Chainsaw: Download binary from https://github.com/WithSecureLabs/chainsaw/releases"
  fi
  log_hint "Hayabusa: Download binary from https://github.com/Yamato-Security/hayabusa/releases"
  log_hint "Velociraptor: Download binary from https://docs.velociraptor.app/downloads/"
  log_hint "KAPE & Eric Zimmerman Tools (EvtxECmd, PECmd, AmcacheParser, MFTECmd): Windows-native — see https://ericzimmerman.github.io/ and https://www.kroll.com/en/services/cyber-risk/incident-response-litigation-support/kroll-artifact-parser-extractor-kape"
}

main() {
  print_safety_banner

  if [[ "$PKG_MGR" == "apt" ]]; then
    run_cmd sudo apt-get update
  fi

  case "$CATEGORY" in
    all)
      install_static
      install_re
      install_dynamic
      install_network
      install_memory
      install_document
      install_mobile
      install_dfir
      ;;
    static) install_static ;;
    re) install_re ;;
    dynamic) install_dynamic ;;
    network) install_network ;;
    memory) install_memory ;;
    document) install_document ;;
    mobile) install_mobile ;;
    dfir) install_dfir ;;
  esac

  printf '\n[DONE] Toolkit setup complete (category=%s, dry_run=%d).\n' "$CATEGORY" "$DRY_RUN"
}

main
