<#
.SYNOPSIS
    Malware Analysis Anything (MAA) — Windows Master Toolkit Installer.

.DESCRIPTION
    Installs the Malware Analysis Master Tools List across 8 core categories on
    Windows using winget, Chocolatey, Scoop, pip/pipx, and dotnet tools, plus
    upstream download hints for portable/manual tools.

    SAFETY WARNING:
    Always analyze untrusted malware inside an isolated VM (e.g., FLARE-VM or
    REMnux) with host-only/disconnected networking and clean snapshots.
    Never execute malware samples on a host or production workstation.

.PARAMETER DryRun
    Preview planned commands and hints without modifying the system.

.PARAMETER Category
    Install only a specific category (default: all).
    Valid values: all, static, re, dynamic, network, memory, document, mobile, dfir.

.PARAMETER Help
    Show usage information and exit.
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [string]$Category = "all",
    [switch]$Help
)

$ErrorActionPreference = "Stop"

function Show-Usage {
    @"
Usage: install_toolkit.ps1 [-DryRun] [-Category <name>] [-Help]

Install the Malware Analysis Master Tools List across 8 core categories.

Options:
  -DryRun                Preview planned commands and hints without modifying the system
  -Category <name>       Install only a specific category (default: all)
  -Help                  Show this help message and exit

Categories:
  all                    Install all supported categories (default)
  static                 Static Malware Analysis (diec/DIE, capa, flare-floss, yara, yara-x, sigcheck, exiftool, binwalk, strings, trid, pestudio, pe-bear)
  re                     Reverse Engineering (ghidra, rizin, cutter, radare2, jadx, apktool, ilspycmd/ILSpy, dnSpyEx, gdb, lldb)
  dynamic                Dynamic Analysis & Debugging (x64dbg, frida-tools, procmon, procexp, sysmon, autoruns, tcpview, windbg)
  network                Network Malware Analysis (wireshark/tshark, mitmproxy, zeek, suricata, tcpdump, fakenet-ng)
  memory                 Memory Forensics (volatility3, memprocfs)
  document               Document Malware Analysis (oletools/olevba/oleid/mraptor, pdfid, pdf-parser, oledump)
  mobile                 Android & Mobile (adb, objection, androguard, apkleaks)
  dfir                   DFIR (chainsaw, hayabusa, velociraptor, sleuthkit, kape/zimmerman hints)

Safety Notes:
  - Use an isolated analysis VM such as FLARE-VM (Windows) or REMnux (Linux).
  - Take a clean VM snapshot before installing debuggers or running samples.
  - Disable shared folders and use host-only or simulated networking (FakeNet-NG / INetSim).
"@ | Write-Host
}

if ($Help) {
    Show-Usage
    exit 0
}

$NormalizedCategory = $Category.Trim().ToLowerInvariant()
switch ($NormalizedCategory) {
    "all" { }
    { $_ -in @("static", "static-analysis") } { $NormalizedCategory = "static" }
    { $_ -in @("re", "reverse", "reverse-engineering") } { $NormalizedCategory = "re" }
    { $_ -in @("dynamic", "debugging") } { $NormalizedCategory = "dynamic" }
    { $_ -in @("network", "net") } { $NormalizedCategory = "network" }
    { $_ -in @("memory", "mem", "forensics") } { $NormalizedCategory = "memory" }
    { $_ -in @("document", "documents", "doc", "docs") } { $NormalizedCategory = "document" }
    { $_ -in @("mobile", "android") } { $NormalizedCategory = "mobile" }
    "dfir" { }
    default {
        Write-Error "Unknown category: $Category"
        Show-Usage
        exit 1
    }
}

function Test-CommandExists {
    param([Parameter(Mandatory = $true)][string]$Name)
    return [bool](Get-Command -Name $Name -ErrorAction SilentlyContinue)
}

$HasWinget = Test-CommandExists "winget"
$HasChoco  = Test-CommandExists "choco"
$HasScoop  = Test-CommandExists "scoop"
$HasPipx   = Test-CommandExists "pipx"
$HasDotnet = Test-CommandExists "dotnet"
$HasCargo  = Test-CommandExists "cargo"

$PythonCmd = $null
if (Test-CommandExists "python") {
    $PythonCmd = "python"
} elseif (Test-CommandExists "py") {
    $PythonCmd = "py"
}

function Write-Section {
    param([string]$Title)
    Write-Host ""
    Write-Host "=== $Title ===" -ForegroundColor Cyan
}

function Write-Info {
    param([string]$Message)
    Write-Host "[INFO] $Message"
}

function Write-Hint {
    param([string]$Message)
    Write-Host "[HINT] $Message" -ForegroundColor Yellow
}

function Invoke-Step {
    param(
        [Parameter(Mandatory = $true)][string]$DisplayCommand,
        [Parameter(Mandatory = $true)][scriptblock]$Action
    )
    if ($DryRun) {
        Write-Host "[DRY-RUN] $DisplayCommand" -ForegroundColor DarkGray
    } else {
        Write-Host "[RUN] $DisplayCommand" -ForegroundColor Green
        & $Action
    }
}

function Install-WinPkg {
    param(
        [string]$WingetId,
        [string]$ChocoId,
        [string]$ScoopId,
        [string]$FallbackHint
    )
    if ($WingetId -and $HasWinget) {
        Invoke-Step "winget install --id $WingetId -e --accept-source-agreements --accept-package-agreements" {
            winget install --id $WingetId -e --accept-source-agreements --accept-package-agreements
        }
        return
    }
    if ($ChocoId -and $HasChoco) {
        Invoke-Step "choco install $ChocoId -y" {
            choco install $ChocoId -y
        }
        return
    }
    if ($ScoopId -and $HasScoop) {
        Invoke-Step "scoop install $ScoopId" {
            scoop install $ScoopId
        }
        return
    }
    if ($FallbackHint) {
        Write-Hint $FallbackHint
    }
}

function Install-PipPkg {
    param([Parameter(Mandatory = $true)][string]$Package)
    if ($HasPipx) {
        Invoke-Step "pipx install $Package" {
            pipx install $Package
        }
    } elseif ($PythonCmd) {
        Invoke-Step "$PythonCmd -m pip install --user --upgrade $Package" {
            & $PythonCmd -m pip install --user --upgrade $Package
        }
    } else {
        Write-Hint "Python/pip not found; install Python 3 first, then run: pip install $Package"
    }
}

function Show-SafetyBanner {
    Write-Host "+------------------------------------------------------------------------------+" -ForegroundColor Yellow
    Write-Host "| MALWARE ANALYSIS SAFETY NOTICE                                               |" -ForegroundColor Yellow
    Write-Host "| * Run dynamic analysis and untrusted samples ONLY inside an isolated VM      |" -ForegroundColor Yellow
    Write-Host "|   (FLARE-VM for Windows, REMnux for Linux).                                  |" -ForegroundColor Yellow
    Write-Host "| * Snapshot your VM cleanly before installing debuggers or running samples.   |" -ForegroundColor Yellow
    Write-Host "| * Disable shared folders and use host-only/isolated networking.              |" -ForegroundColor Yellow
    Write-Host "+------------------------------------------------------------------------------+" -ForegroundColor Yellow

    $ModeLabel = if ($DryRun) { "DRY-RUN" } else { "INSTALL" }
    Write-Info "Package managers -> winget:$HasWinget choco:$HasChoco scoop:$HasScoop python:$($null -ne $PythonCmd) dotnet:$HasDotnet | Mode: $ModeLabel | Category: $NormalizedCategory"
}

function Install-StaticCategory {
    Write-Section "Static Malware Analysis"
    Install-WinPkg -WingetId "horsicq.DIE-engine" -ChocoId "die" -ScoopId "die" -FallbackHint "Detect It Easy (diec/DIE): https://github.com/horsicq/DIE-engine/releases"
    Install-WinPkg -WingetId "VirusTotal.YARA" -ChocoId "yara" -ScoopId "yara" -FallbackHint "YARA: https://github.com/VirusTotal/yara/releases"
    Install-WinPkg -WingetId "OliverBetz.ExifTool" -ChocoId "exiftool" -ScoopId "exiftool" -FallbackHint "ExifTool: https://exiftool.org/"
    Install-WinPkg -WingetId "Microsoft.Sysinternals.Suite" -ChocoId "sysinternals" -ScoopId "sysinternals" -FallbackHint "Sysinternals (sigcheck, strings): https://learn.microsoft.com/en-us/sysinternals/"
    Install-WinPkg -WingetId "" -ChocoId "pestudio" -ScoopId "" -FallbackHint "PEStudio: https://www.winitor.com/download"
    Install-WinPkg -WingetId "" -ChocoId "pebear" -ScoopId "" -FallbackHint "PE-bear: https://github.com/hasherezade/pe-bear/releases"

    Install-PipPkg "flare-capa"
    Install-PipPkg "flare-floss"
    Install-PipPkg "binwalk"

    if ($HasCargo) {
        Invoke-Step "cargo install yara-x-cli" { cargo install yara-x-cli }
    } else {
        Write-Hint "yara-x (yr): Download Windows release from https://github.com/VirusTotal/yara-x/releases (or 'cargo install yara-x-cli')"
    }
    Write-Hint "TrID: Download Windows binary + definitions from https://mark0.net/soft-trid-e.html"
}

function Install-ReCategory {
    Write-Section "Reverse Engineering"
    Install-WinPkg -WingetId "NationalSecurityAgency.Ghidra" -ChocoId "ghidra" -ScoopId "ghidra" -FallbackHint "Ghidra: https://ghidra-sre.org/ (requires JDK 17+)"
    Install-WinPkg -WingetId "Rizin.Rizin" -ChocoId "" -ScoopId "rizin" -FallbackHint "Rizin: https://github.com/rizinorg/rizin/releases"
    Install-WinPkg -WingetId "Rizin.Cutter" -ChocoId "cutter" -ScoopId "cutter" -FallbackHint "Cutter: https://cutter.re/"
    Install-WinPkg -WingetId "Radare.Radare2" -ChocoId "radare2" -ScoopId "radare2" -FallbackHint "radare2: https://github.com/radareorg/radare2/releases"
    Install-WinPkg -WingetId "Skylot.jadx" -ChocoId "jadx" -ScoopId "jadx" -FallbackHint "JADX: https://github.com/skylot/jadx/releases"
    Install-WinPkg -WingetId "Apktool.Apktool" -ChocoId "apktool" -ScoopId "apktool" -FallbackHint "Apktool: https://apktool.org/"
    Install-WinPkg -WingetId "icsharpcode.ILSpy" -ChocoId "ilspy" -ScoopId "ilspy" -FallbackHint "ILSpy: https://github.com/icsharpcode/ILSpy/releases"
    Install-WinPkg -WingetId "" -ChocoId "dnspyex" -ScoopId "dnspyex" -FallbackHint "dnSpyEx: https://github.com/dnSpyEx/dnSpy/releases"
    Install-WinPkg -WingetId "LLVM.LLVM" -ChocoId "llvm" -ScoopId "llvm" -FallbackHint "LLDB (via LLVM): https://releases.llvm.org/"

    if ($HasDotnet) {
        Invoke-Step "dotnet tool install --global ilspycmd" { dotnet tool install --global ilspycmd }
    } else {
        Write-Hint "ilspycmd: Install .NET SDK and run 'dotnet tool install -g ilspycmd'"
    }
    Write-Hint "GDB on Windows: Install via MSYS2 ('pacman -S mingw-w64-x86_64-gdb') or use WSL / REMnux."
}

function Install-DynamicCategory {
    Write-Section "Dynamic Analysis & Debugging"
    Install-WinPkg -WingetId "x64dbg.x64dbg" -ChocoId "x64dbg.portable" -ScoopId "x64dbg" -FallbackHint "x64dbg: https://x64dbg.com/"
    Install-WinPkg -WingetId "Microsoft.WinDbg" -ChocoId "windbg" -ScoopId "" -FallbackHint "WinDbg: https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/"
    Install-WinPkg -WingetId "Microsoft.Sysinternals.Suite" -ChocoId "sysinternals" -ScoopId "sysinternals" -FallbackHint "Sysinternals (procmon, procexp, sysmon, autoruns, tcpview): https://learn.microsoft.com/en-us/sysinternals/"
    Install-PipPkg "frida-tools"
}

function Install-NetworkCategory {
    Write-Section "Network Malware Analysis"
    Install-WinPkg -WingetId "WiresharkFoundation.Wireshark" -ChocoId "wireshark" -ScoopId "wireshark" -FallbackHint "Wireshark/tshark: https://www.wireshark.org/"
    Install-WinPkg -WingetId "mitmproxy.mitmproxy" -ChocoId "mitmproxy" -ScoopId "mitmproxy" -FallbackHint "mitmproxy: https://mitmproxy.org/"
    Install-PipPkg "flare-fakenet-ng"
    Write-Hint "Suricata (Windows): https://suricata.io/download/ (or run on REMnux/WSL)"
    Write-Hint "Zeek & tcpdump: Linux-native — run inside REMnux or WSL (on Windows, use tshark/Npcap or pktmon)."
}

function Install-MemoryCategory {
    Write-Section "Memory Forensics"
    Install-PipPkg "volatility3"
    Write-Hint "MemProcFS: Download Windows release from https://github.com/ufrisk/MemProcFS/releases"
}

function Install-DocumentCategory {
    Write-Section "Document Malware Analysis"
    Install-PipPkg "oletools"
    Write-Hint "Didier Stevens Suite (pdfid.py, pdf-parser.py, oledump.py): https://github.com/DidierStevens/DidierStevensSuite"
}

function Install-MobileCategory {
    Write-Section "Android & Mobile"
    Install-WinPkg -WingetId "Google.PlatformTools" -ChocoId "adb" -ScoopId "adb" -FallbackHint "ADB (Android Platform Tools): https://developer.android.com/tools/releases/platform-tools"
    Install-PipPkg "objection"
    Install-PipPkg "androguard"
    Install-PipPkg "apkleaks"
}

function Install-DfirCategory {
    Write-Section "Digital Forensics & Incident Response (DFIR)"
    Install-WinPkg -WingetId "" -ChocoId "sleuthkit" -ScoopId "sleuthkit" -FallbackHint "The Sleuth Kit: https://www.sleuthkit.org/sleuthkit/download.php"
    if ($HasCargo) {
        Invoke-Step "cargo install chainsaw" { cargo install chainsaw }
    } else {
        Write-Hint "Chainsaw: Download Windows binary from https://github.com/WithSecureLabs/chainsaw/releases"
    }
    Write-Hint "Hayabusa: Download Windows binary from https://github.com/Yamato-Security/hayabusa/releases"
    Write-Hint "Velociraptor: Download Windows MSI/binary from https://docs.velociraptor.app/downloads/"
    Write-Hint "KAPE & Eric Zimmerman Tools (EvtxECmd, PECmd, AmcacheParser, MFTECmd): https://ericzimmerman.github.io/ and Kroll KAPE."
}

Show-SafetyBanner

switch ($NormalizedCategory) {
    "all" {
        Install-StaticCategory
        Install-ReCategory
        Install-DynamicCategory
        Install-NetworkCategory
        Install-MemoryCategory
        Install-DocumentCategory
        Install-MobileCategory
        Install-DfirCategory
    }
    "static"   { Install-StaticCategory }
    "re"       { Install-ReCategory }
    "dynamic"  { Install-DynamicCategory }
    "network"  { Install-NetworkCategory }
    "memory"   { Install-MemoryCategory }
    "document" { Install-DocumentCategory }
    "mobile"   { Install-MobileCategory }
    "dfir"     { Install-DfirCategory }
}

Write-Host ""
Write-Info "Toolkit setup complete (category=$NormalizedCategory, dry_run=$DryRun)."
