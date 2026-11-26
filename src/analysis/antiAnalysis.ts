import type {
  AntiAnalysisCategory,
  AntiAnalysisHit,
  AntiAnalysisReport,
  Severity,
} from "../types/index.js";

interface AntiAnalysisRule {
  id: string;
  name: string;
  category: AntiAnalysisCategory;
  pattern: RegExp;
  severity: Severity;
  description: string;
  mitreId: string;
}

const ANTI_ANALYSIS_RULES: AntiAnalysisRule[] = [
  // === Anti-Debug (14 rules) ===
  {
    id: "AD-001",
    name: "IsDebuggerPresent API",
    category: "antiDebug",
    pattern: /\bIsDebuggerPresent\b/i,
    severity: "medium",
    description: "Checks PEB.BeingDebugged flag via kernel32!IsDebuggerPresent.",
    mitreId: "T1622",
  },
  {
    id: "AD-002",
    name: "CheckRemoteDebuggerPresent API",
    category: "antiDebug",
    pattern: /\bCheckRemoteDebuggerPresent\b/i,
    severity: "high",
    description: "Queries whether the process is being debugged by another process.",
    mitreId: "T1622",
  },
  {
    id: "AD-003",
    name: "NtQueryInformationProcess",
    category: "antiDebug",
    pattern: /\b(?:Nt|Zw)QueryInformationProcess\b/i,
    severity: "high",
    description:
      "Queries ProcessDebugPort, ProcessDebugObjectHandle, or ProcessDebugFlags.",
    mitreId: "T1622",
  },
  {
    id: "AD-004",
    name: "OutputDebugString Anti-Debug",
    category: "antiDebug",
    pattern: /\bOutputDebugString[AW]?\b/i,
    severity: "low",
    description: "Classic GetLastError check with OutputDebugString to detect debuggers.",
    mitreId: "T1622",
  },
  {
    id: "AD-005",
    name: "PEB BeingDebugged / NtGlobalFlag Access",
    category: "antiDebug",
    pattern: /\b(?:BeingDebugged|NtGlobalFlag|ProcessHeap|ForceFlags)\b/i,
    severity: "high",
    description: "Direct Process Environment Block (PEB) inspection for debugger flags.",
    mitreId: "T1622",
  },
  {
    id: "AD-006",
    name: "ThreadHideFromDebugger",
    category: "antiDebug",
    pattern: /\b(?:Nt|Zw)SetInformationThread\b|ThreadHideFromDebugger|0x11\b/i,
    severity: "high",
    description: "Hides thread from attached debugger using NtSetInformationThread.",
    mitreId: "T1622",
  },
  {
    id: "AD-007",
    name: "Hardware Breakpoint Detection",
    category: "antiDebug",
    pattern: /\b(?:CONTEXT_DEBUG_REGISTERS|Dr0|Dr1|Dr2|Dr3|Dr6|Dr7)\b/,
    severity: "high",
    description: "Inspects CPU debug registers (Dr0-Dr7) for hardware breakpoints.",
    mitreId: "T1622",
  },
  {
    id: "AD-008",
    name: "INT 2D / INT 3 Trap",
    category: "antiDebug",
    pattern: /\b(?:__debugbreak|int\s+0x?2d|int\s+3)\b/i,
    severity: "medium",
    description: "Uses software interrupt traps (INT 2D / INT 3) to detect debuggers.",
    mitreId: "T1622",
  },
  {
    id: "AD-009",
    name: "UnhandledExceptionFilter Anti-Debug",
    category: "antiDebug",
    pattern: /\bSetUnhandledExceptionFilter\b/i,
    severity: "medium",
    description: "Uses exception handler redirection to detect debugger interception.",
    mitreId: "T1622",
  },
  {
    id: "AD-010",
    name: "CloseHandle Invalid Handle Exception",
    category: "antiDebug",
    pattern: /\bCloseHandle\s*\(\s*(?:0xdead|INVALID_HANDLE|-1)\b/i,
    severity: "medium",
    description: "Triggers EXCEPTION_INVALID_HANDLE under a debugger.",
    mitreId: "T1622",
  },
  {
    id: "AD-011",
    name: "Linux ptrace Self-Trace",
    category: "antiDebug",
    pattern: /\bptrace\s*\(\s*PTRACE_TRACEME\b/,
    severity: "high",
    description: "Prevents debugger attachment on Linux/macOS via PTRACE_TRACEME.",
    mitreId: "T1622",
  },
  {
    id: "AD-012",
    name: "Linux /proc/self/status TracerPid",
    category: "antiDebug",
    pattern: /\/proc\/self\/status|TracerPid/i,
    severity: "high",
    description: "Reads /proc/self/status to check for non-zero TracerPid.",
    mitreId: "T1622",
  },
  {
    id: "AD-013",
    name: "macOS PT_DENY_ATTACH",
    category: "antiDebug",
    pattern: /\bPT_DENY_ATTACH\b|sysctl.*P_TRACED/i,
    severity: "high",
    description: "Blocks or detects lldb/gdb attachment on macOS.",
    mitreId: "T1622",
  },
  {
    id: "AD-014",
    name: "Debugger Window / Process Enumeration",
    category: "antiDebug",
    pattern: /\bFindWindow[AW]?\b.*(?:OLLYDBG|x64dbg|x32dbg|WinDbg|IDA|Immunity)/i,
    severity: "medium",
    description: "Searches for known debugger window class names.",
    mitreId: "T1622",
  },

  // === Anti-VM (13 rules) ===
  {
    id: "AVM-001",
    name: "VMware Artifacts",
    category: "antiVm",
    pattern: /\b(?:VMware|vmtoolsd|vmmouse|vmhgfs|VMXh)\b/i,
    severity: "medium",
    description: "Detects VMware guest tools, drivers, or I/O backdoor port (VMXh).",
    mitreId: "T1497.001",
  },
  {
    id: "AVM-002",
    name: "VirtualBox Artifacts",
    category: "antiVm",
    pattern: /\b(?:VirtualBox|VBoxService|VBoxGuest|VBoxMouse|VBoxSF|VBOX)\b/i,
    severity: "medium",
    description: "Detects VirtualBox guest additions, services, or ACPI tables.",
    mitreId: "T1497.001",
  },
  {
    id: "AVM-003",
    name: "QEMU / KVM Detection",
    category: "antiVm",
    pattern: /\b(?:QEMU|KVMKVMKVM|VirtIO|BOCHS)\b/i,
    severity: "medium",
    description: "Detects QEMU, KVM, or Bochs hypervisor signatures.",
    mitreId: "T1497.001",
  },
  {
    id: "AVM-004",
    name: "Xen / Parallels / Hyper-V",
    category: "antiVm",
    pattern: /\b(?:XenVMMXenVMM|prl_tools|Parallels|Microsoft Hv|VMBus)\b/i,
    severity: "medium",
    description: "Detects Xen, Parallels, or Hyper-V hypervisor artifacts.",
    mitreId: "T1497.001",
  },
  {
    id: "AVM-005",
    name: "CPUID Hypervisor Check",
    category: "antiVm",
    pattern: /\b(?:__cpuid|cpuid)\b|0x40000000/i,
    severity: "medium",
    description: "Executes CPUID instruction to check hypervisor-present bit or leaf 0x40000000.",
    mitreId: "T1497.001",
  },
  {
    id: "AVM-006",
    name: "VM MAC Address OUI Check",
    category: "antiVm",
    pattern: /(?:00:05:69|00:0C:29|00:1C:14|00:50:56|08:00:27|00:16:3E|52:54:00)/i,
    severity: "medium",
    description: "Checks NIC MAC address OUI prefixes belonging to VMware/VBox/Xen/QEMU.",
    mitreId: "T1497.001",
  },
  {
    id: "AVM-007",
    name: "WMI ComputerSystem VM Query",
    category: "antiVm",
    pattern: /\bWin32_(?:ComputerSystem|BIOS|BaseBoard|DiskDrive)\b/i,
    severity: "medium",
    description: "Queries WMI hardware classes for virtualized vendor strings.",
    mitreId: "T1497.001",
  },
  {
    id: "AVM-008",
    name: "Registry SystemBiosVersion Check",
    category: "antiVm",
    pattern: /HARDWARE\\DESCRIPTION\\System\\(?:BIOS|CentralProcessor)|SystemBiosVersion/i,
    severity: "medium",
    description: "Reads Windows registry BIOS/CPU description for VM strings.",
    mitreId: "T1497.001",
  },
  {
    id: "AVM-009",
    name: "DMI / Sysfs Product Name (Linux)",
    category: "antiVm",
    pattern: /\/sys\/class\/dmi\/id\/(?:product_name|sys_vendor|bios_vendor)/i,
    severity: "medium",
    description: "Inspects Linux DMI sysfs entries for hypervisor/VM identifiers.",
    mitreId: "T1497.001",
  },
  {
    id: "AVM-010",
    name: "Red Pill / SIDT / SGDT / SLDT",
    category: "antiVm",
    pattern: /\b(?:sidt|sgdt|sldt|str\s+eax)\b/i,
    severity: "high",
    description: "Uses x86 descriptor table instructions to fingerprint VM environments.",
    mitreId: "T1497.001",
  },
  {
    id: "AVM-011",
    name: "SCSI / Disk Model VM Check",
    category: "antiVm",
    pattern: /\b(?:VBOX HARDDISK|VMware Virtual|QEMU HARDDISK)\b/i,
    severity: "medium",
    description: "Checks storage device model strings for virtual disk names.",
    mitreId: "T1497.001",
  },
  {
    id: "AVM-012",
    name: "GPU / Display Adapter VM Check",
    category: "antiVm",
    pattern: /\b(?:VMware SVGA|VirtualBox Graphics|QXL|Red Hat VirtIO)\b/i,
    severity: "low",
    description: "Checks display adapter names for virtualized graphics drivers.",
    mitreId: "T1497.001",
  },
  {
    id: "AVM-013",
    name: "GetSystemFirmwareTable SMBIOS Check",
    category: "antiVm",
    pattern: /\bGetSystemFirmwareTable\b/i,
    severity: "medium",
    description: "Parses raw SMBIOS/ACPI firmware tables for hypervisor indicators.",
    mitreId: "T1497.001",
  },

  // === Anti-Sandbox (11 rules) ===
  {
    id: "ASB-001",
    name: "Sandboxie DLL Detection",
    category: "antiSandbox",
    pattern: /\bSbieDll\.dll\b/i,
    severity: "high",
    description: "Checks for loaded Sandboxie runtime DLL (SbieDll.dll).",
    mitreId: "T1497.001",
  },
  {
    id: "ASB-002",
    name: "Security Sandbox DLLs (Avast/Comodo/Cuckoo)",
    category: "antiSandbox",
    pattern: /\b(?:snxhk\.dll|cmdvrt32\.dll|cmdvrt64\.dll|cuckoomon\.dll|api_log\.dll)\b/i,
    severity: "high",
    description: "Detects known sandbox instrumentation DLLs.",
    mitreId: "T1497.001",
  },
  {
    id: "ASB-003",
    name: "Wine Detection",
    category: "antiSandbox",
    pattern: /\bwine_get_unix_file_name\b/i,
    severity: "medium",
    description: "Detects Wine emulation environment.",
    mitreId: "T1497.001",
  },
  {
    id: "ASB-004",
    name: "Mouse Movement / Cursor Check",
    category: "antiSandbox",
    pattern: /\bGetCursorPos\b/i,
    severity: "medium",
    description: "Monitors cursor movement to distinguish real user activity from sandboxes.",
    mitreId: "T1497.002",
  },
  {
    id: "ASB-005",
    name: "User Idle Time Check",
    category: "antiSandbox",
    pattern: /\bGetLastInputInfo\b/i,
    severity: "medium",
    description: "Checks last user keyboard/mouse input timestamp.",
    mitreId: "T1497.002",
  },
  {
    id: "ASB-006",
    name: "Low RAM Sandbox Check",
    category: "antiSandbox",
    pattern: /\bGlobalMemoryStatusEx\b/i,
    severity: "medium",
    description: "Checks physical RAM size to abort in low-memory analysis sandboxes.",
    mitreId: "T1497.001",
  },
  {
    id: "ASB-007",
    name: "Low Disk Size Sandbox Check",
    category: "antiSandbox",
    pattern: /\bGetDiskFreeSpaceEx[AW]?\b/i,
    severity: "medium",
    description: "Checks total disk capacity to detect small sandbox images.",
    mitreId: "T1497.001",
  },
  {
    id: "ASB-008",
    name: "CPU Core Count Check",
    category: "antiSandbox",
    pattern: /\b(?:dwNumberOfProcessors|GetSystemInfo|GetNativeSystemInfo)\b/i,
    severity: "low",
    description: "Inspects CPU core count to evade single/dual-core sandboxes.",
    mitreId: "T1497.001",
  },
  {
    id: "ASB-009",
    name: "Analysis Tool Process Enumeration",
    category: "antiSandbox",
    pattern: /\b(?:wireshark|procmon|procexp|processhacker|fiddler|tcpview|autoruns|regmon|filemon|ghidra|idaq64?)\b/i,
    severity: "high",
    description: "Scans running processes for malware analysis and monitoring tools.",
    mitreId: "T1057",
  },
  {
    id: "ASB-010",
    name: "Sandbox Username / Hostname Check",
    category: "antiSandbox",
    pattern: /\b(?:SANDBOX|MALTEST|VIRUS|JOHN-PC|REMNUX|FLARE-VM|WDAGUtilityAccount)\b/i,
    severity: "high",
    description: "Compares username/hostname against known sandbox default names.",
    mitreId: "T1497.001",
  },
  {
    id: "ASB-011",
    name: "Recent Documents / Browser History Check",
    category: "antiSandbox",
    pattern: /\bSHGetFolderPath[AW]?\b.*(?:Recent|History|Cookies)/i,
    severity: "medium",
    description: "Checks for user artifacts (recent files) absent in fresh sandboxes.",
    mitreId: "T1497.002",
  },

  // === Timing Evasion (7 rules) ===
  {
    id: "TE-001",
    name: "RDTSC / RDTSCP Timing Check",
    category: "timingEvasion",
    pattern: /\b(?:__rdtsc|rdtsc|rdtscp)\b/i,
    severity: "high",
    description: "Uses CPU timestamp counter to detect single-stepping or VM exits.",
    mitreId: "T1497.003",
  },
  {
    id: "TE-002",
    name: "GetTickCount / GetTickCount64",
    category: "timingEvasion",
    pattern: /\bGetTickCount(?:64)?\b/,
    severity: "low",
    description: "Measures elapsed execution time or system uptime.",
    mitreId: "T1497.003",
  },
  {
    id: "TE-003",
    name: "QueryPerformanceCounter",
    category: "timingEvasion",
    pattern: /\bQueryPerformanceCounter\b/,
    severity: "medium",
    description: "High-resolution timing check often used to detect debugger pauses.",
    mitreId: "T1497.003",
  },
  {
    id: "TE-004",
    name: "timeGetTime Timing Check",
    category: "timingEvasion",
    pattern: /\btimeGetTime\b/,
    severity: "low",
    description: "Multimedia timer check for execution delay or sleep acceleration.",
    mitreId: "T1497.003",
  },
  {
    id: "TE-005",
    name: "NtDelayExecution / Extended Sleep",
    category: "timingEvasion",
    pattern: /\b(?:Nt|Zw)DelayExecution\b|\bSleepEx?\s*\(\s*(?:[6-9]\d{4,}|\d{6,})/i,
    severity: "medium",
    description: "Delays execution to outlast automated sandbox analysis timeouts.",
    mitreId: "T1497.003",
  },
  {
    id: "TE-006",
    name: "SetWaitableTimer / CreateTimerQueueTimer",
    category: "timingEvasion",
    pattern: /\b(?:SetWaitableTimer|CreateTimerQueueTimer)\b/,
    severity: "medium",
    description: "Uses OS waitable timers to evade Sleep-hooking sandboxes.",
    mitreId: "T1497.003",
  },
  {
    id: "TE-007",
    name: "NTP / External Time Verification",
    category: "timingEvasion",
    pattern: /\b(?:pool\.ntp\.org|time\.windows\.com|time\.nist\.gov)\b/i,
    severity: "medium",
    description: "Queries external time servers to detect sandbox time-fast-forwarding.",
    mitreId: "T1497.003",
  },

  // === Direct Syscall / SSN (6 rules) ===
  {
    id: "DS-001",
    name: "x64 Direct Syscall Stub",
    category: "directSyscall",
    pattern: /mov\s+r10\s*,\s*rcx[\s\S]{0,40}mov\s+eax\s*,\s*(?:0x[0-9a-f]+|\d+)[\s\S]{0,40}syscall/i,
    severity: "critical",
    description: "x64 direct syscall assembly stub bypassing user-mode EDR hooks.",
    mitreId: "T1106",
  },
  {
    id: "DS-002",
    name: "SysWhispers / HellsGate / HalosGate",
    category: "directSyscall",
    pattern: /\b(?:SysWhispers|SW2_|SW3_|HellsGate|HalosGate|TartarusGate|VX_TABLE)\b/i,
    severity: "critical",
    description: "References known direct/indirect syscall SSN resolution frameworks.",
    mitreId: "T1106",
  },
  {
    id: "DS-003",
    name: "Direct Syscall Instruction",
    category: "directSyscall",
    pattern: /\b(?:syscall|sysenter|int\s+0x2e)\b/i,
    severity: "high",
    description: "Raw syscall/sysenter/int 2e instruction outside ntdll.",
    mitreId: "T1106",
  },
  {
    id: "DS-004",
    name: "Dynamic SSN Extraction from ntdll",
    category: "directSyscall",
    pattern: /\b(?:Zw|Nt)(?:AllocateVirtualMemory|WriteVirtualMemory|ProtectVirtualMemory|CreateThreadEx)\b/,
    severity: "high",
    description: "Low-level NT native API often resolved dynamically for SSN extraction.",
    mitreId: "T1106",
  },
  {
    id: "DS-005",
    name: "Ntdll Unhooking via Disk/KnownDlls",
    category: "directSyscall",
    pattern: /\\KnownDlls\\ntdll\.dll|C:\\Windows\\System32\\ntdll\.dll/i,
    severity: "critical",
    description: "Reads clean ntdll.dll copy to unhook EDR inline hooks.",
    mitreId: "T1562.001",
  },
  {
    id: "DS-006",
    name: "Indirect Syscall Gadget Jump",
    category: "directSyscall",
    pattern: /\bjmp\s+(?:qword\s+ptr\s+)?\[?(?:r11|rax|syscall_addr)\]?/i,
    severity: "high",
    description: "Indirect syscall jump to ntdll syscall gadget to spoof call stack.",
    mitreId: "T1106",
  },

  // === AMSI / ETW Bypass (7 rules) ===
  {
    id: "AE-001",
    name: "AmsiScanBuffer Patching",
    category: "amsiEtwBypass",
    pattern: /\bAmsiScanBuffer\b/i,
    severity: "critical",
    description: "Targets amsi.dll!AmsiScanBuffer for memory patching to disable AMSI.",
    mitreId: "T1562.001",
  },
  {
    id: "AE-002",
    name: "PowerShell AmsiUtils Reflection Bypass",
    category: "amsiEtwBypass",
    pattern: /\b(?:AmsiUtils|amsiInitFailed|amsiContext|amsiSession)\b/i,
    severity: "critical",
    description: "PowerShell reflection tamper to force AMSI initialization failure.",
    mitreId: "T1562.001",
  },
  {
    id: "AE-003",
    name: "AMSI DLL Reference",
    category: "amsiEtwBypass",
    pattern: /\bamsi\.dll\b/i,
    severity: "high",
    description: "Explicit reference to amsi.dll (often for locating AmsiScanBuffer).",
    mitreId: "T1562.001",
  },
  {
    id: "AE-004",
    name: "EtwEventWrite Patching",
    category: "amsiEtwBypass",
    pattern: /\b(?:EtwEventWrite|EtwEventWriteFull|EtwEventWriteEx)\b/i,
    severity: "critical",
    description: "Targets ntdll!EtwEventWrite to blind ETW telemetry.",
    mitreId: "T1562.006",
  },
  {
    id: "AE-005",
    name: "NtTraceEvent Tampering",
    category: "amsiEtwBypass",
    pattern: /\b(?:NtTraceEvent|EtwNotificationRegister)\b/i,
    severity: "high",
    description: "Targets NtTraceEvent / ETW registration to suppress event logging.",
    mitreId: "T1562.006",
  },
  {
    id: "AE-006",
    name: "COMPlus_ETWEnabled Disable",
    category: "amsiEtwBypass",
    pattern: /\bCOMPlus_ETWEnabled\b/i,
    severity: "high",
    description: "Disables .NET CLR ETW logging via environment variable.",
    mitreId: "T1562.006",
  },
  {
    id: "AE-007",
    name: "ScriptBlockLogging Disable",
    category: "amsiEtwBypass",
    pattern: /\bEnableScriptBlockLogging\b|\bScriptBlockLogging\b/i,
    severity: "high",
    description: "Targets PowerShell Script Block Logging configuration.",
    mitreId: "T1562.001",
  },

  // === Geofencing (6 rules) ===
  {
    id: "GF-001",
    name: "Keyboard Layout / Locale ID Check",
    category: "geofencing",
    pattern: /\b(?:GetUserDefaultLCID|GetSystemDefaultLCID|GetKeyboardLayoutList|GetSystemDefaultUILanguage)\b/i,
    severity: "medium",
    description: "Checks OS locale or keyboard layout (common CIS/region geofencing).",
    mitreId: "T1614.001",
  },
  {
    id: "GF-002",
    name: "User GeoName / GeoID Check",
    category: "geofencing",
    pattern: /\b(?:GetUserDefaultGeoName|GetUserGeoID|GetLocaleInfo[AW]?)\b/i,
    severity: "medium",
    description: "Queries Windows geographical location ID or ISO country code.",
    mitreId: "T1614.001",
  },
  {
    id: "GF-003",
    name: "TimeZone Geofencing",
    category: "geofencing",
    pattern: /\bGetTimeZoneInformation\b/i,
    severity: "low",
    description: "Inspects system timezone for regional targeting or sandbox evasion.",
    mitreId: "T1614",
  },
  {
    id: "GF-004",
    name: "External IP Geolocation Lookup",
    category: "geofencing",
    pattern: /\b(?:ip-api\.com|ipinfo\.io|ipapi\.co|geoplugin\.net|freegeoip)\b/i,
    severity: "medium",
    description: "Queries external IP geolocation API to gate execution by country.",
    mitreId: "T1614",
  },
  {
    id: "GF-005",
    name: "CIS Country Exclusion List",
    category: "geofencing",
    pattern: /\b(?:ru-RU|uk-UA|be-BY|kk-KZ)\b/,
    severity: "high",
    description: "Hardcoded CIS locale codes typical of ransomware/stealer geofencing.",
    mitreId: "T1614.001",
  },
  {
    id: "GF-006",
    name: "Active Directory Domain Check",
    category: "geofencing",
    pattern: /\b(?:NetGetJoinInformation|GetComputerNameEx[AW]?|USERDNSDOMAIN)\b/i,
    severity: "medium",
    description: "Checks AD domain membership to restrict payload to target organization.",
    mitreId: "T1480.001",
  },

  // === Process Injection (10 rules) ===
  {
    id: "PI-001",
    name: "VirtualAllocEx + WriteProcessMemory",
    category: "processInjection",
    pattern: /\bVirtualAllocEx\b[\s\S]{0,400}\bWriteProcessMemory\b/i,
    severity: "critical",
    description: "Classic remote process memory allocation and write pattern.",
    mitreId: "T1055",
  },
  {
    id: "PI-002",
    name: "CreateRemoteThread",
    category: "processInjection",
    pattern: /\bCreateRemoteThread(?:Ex)?\b/,
    severity: "critical",
    description: "Creates execution thread in a remote process.",
    mitreId: "T1055",
  },
  {
    id: "PI-003",
    name: "QueueUserAPC / Early Bird Injection",
    category: "processInjection",
    pattern: /\b(?:QueueUserAPC|NtQueueApcThread)\b/,
    severity: "critical",
    description: "Queues Asynchronous Procedure Call (APC) to inject into suspended/alertable thread.",
    mitreId: "T1055.004",
  },
  {
    id: "PI-004",
    name: "Process Hollowing (NtUnmapViewOfSection)",
    category: "processInjection",
    pattern: /\b(?:Nt|Zw)UnmapViewOfSection\b/,
    severity: "critical",
    description: "Unmaps legitimate process image for Process Hollowing.",
    mitreId: "T1055.012",
  },
  {
    id: "PI-005",
    name: "Section Mapping Injection",
    category: "processInjection",
    pattern: /\b(?:Nt|Zw)CreateSection\b[\s\S]{0,300}\b(?:Nt|Zw)MapViewOfSection\b/i,
    severity: "critical",
    description: "Shared section mapping injection across processes.",
    mitreId: "T1055",
  },
  {
    id: "PI-006",
    name: "Thread Context Hijacking",
    category: "processInjection",
    pattern: /\b(?:SetThreadContext|Wow64SetThreadContext)\b/,
    severity: "critical",
    description: "Modifies thread instruction pointer (RIP/EIP) for thread hijacking or hollowing.",
    mitreId: "T1055.003",
  },
  {
    id: "PI-007",
    name: "CREATE_SUSPENDED Process Spawn",
    category: "processInjection",
    pattern: /\bCREATE_SUSPENDED\b/,
    severity: "high",
    description: "Spawns child process in suspended state prior to hollowing or APC injection.",
    mitreId: "T1055.012",
  },
  {
    id: "PI-008",
    name: "RtlCreateUserThread",
    category: "processInjection",
    pattern: /\bRtlCreateUserThread\b/,
    severity: "critical",
    description: "Undocumented ntdll API for creating remote threads.",
    mitreId: "T1055",
  },
  {
    id: "PI-009",
    name: "SetWindowsHookEx DLL Injection",
    category: "processInjection",
    pattern: /\bSetWindowsHookEx[AW]?\b/,
    severity: "high",
    description: "Installs hook procedure to inject DLL into GUI processes.",
    mitreId: "T1055.001",
  },
  {
    id: "PI-010",
    name: "Linux process_vm_writev / LD_PRELOAD",
    category: "processInjection",
    pattern: /\b(?:process_vm_writev|LD_PRELOAD|ptrace.*PTRACE_POKETEXT)\b/,
    severity: "high",
    description: "Linux process memory injection or shared library preloading.",
    mitreId: "T1055",
  },
];

const SEVERITY_WEIGHT: Record<Severity, number> = {
  info: 2,
  low: 5,
  medium: 10,
  high: 18,
  critical: 25,
};

export interface AntiAnalysisInput {
  text?: string;
  strings?: string[];
  imports?: string[];
  code?: string;
}

/**
 * Detect 70+ anti-debug, anti-VM, anti-sandbox, timing evasion, direct syscall,
 * AMSI/ETW bypass, geofencing, and process-injection patterns.
 */
export function detectAntiAnalysis(
  input: string | AntiAnalysisInput
): AntiAnalysisReport {
  const sources: Array<{ label: string; content: string }> = [];

  if (typeof input === "string") {
    sources.push({ label: "input", content: input });
  } else {
    if (input.text) sources.push({ label: "text", content: input.text });
    if (input.strings?.length) {
      sources.push({ label: "strings", content: input.strings.join("\n") });
    }
    if (input.imports?.length) {
      sources.push({ label: "imports", content: input.imports.join("\n") });
    }
    if (input.code) sources.push({ label: "code", content: input.code });
  }

  const categories: Record<AntiAnalysisCategory, AntiAnalysisHit[]> = {
    antiDebug: [],
    antiVm: [],
    antiSandbox: [],
    timingEvasion: [],
    directSyscall: [],
    amsiEtwBypass: [],
    geofencing: [],
    processInjection: [],
  };

  const hits: AntiAnalysisHit[] = [];
  const seenRuleIds = new Set<string>();

  for (const rule of ANTI_ANALYSIS_RULES) {
    for (const src of sources) {
      const match = rule.pattern.exec(src.content);
      if (match && !seenRuleIds.has(rule.id)) {
        seenRuleIds.add(rule.id);
        const hit: AntiAnalysisHit = {
          id: rule.id,
          name: rule.name,
          category: rule.category,
          pattern: match[0].slice(0, 120),
          location: src.label,
          severity: rule.severity,
          description: rule.description,
          mitreId: rule.mitreId,
        };
        hits.push(hit);
        categories[rule.category].push(hit);
      }
    }
  }

  let rawScore = 0;
  for (const hit of hits) {
    rawScore += SEVERITY_WEIGHT[hit.severity];
  }
  const activeCategories = Object.values(categories).filter(
    (arr) => arr.length > 0
  ).length;
  rawScore += activeCategories * 4;

  const evasionScore = Math.min(100, rawScore);

  return {
    totalDetected: hits.length,
    categories,
    hits,
    evasionScore,
  };
}
