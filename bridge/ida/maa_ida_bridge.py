"""
Malware Analysis Anything (MAA) IDA Pro / Hex-Rays Bridge
Exports imports, suspicious API xrefs, defined strings, and Hex-Rays C pseudocode
for downstream static malware triage, IOC extraction, and MITRE ATT&CK mapping.

Usage (headless):
  idat64 -A -S"maa_ida_bridge.py output.json" target_binary
"""

import json
import os
import ida_auto
import ida_funcs
import ida_ida
import ida_loader
import ida_nalt
import idautils
import idc

try:
    import ida_hexrays
    HAS_HEXRAYS = bool(ida_hexrays.init_hexrays_plugin())
except Exception:
    HAS_HEXRAYS = False

SUSPICIOUS_API_KEYWORDS = (
    "VirtualAlloc",
    "VirtualProtect",
    "WriteProcessMemory",
    "ReadProcessMemory",
    "CreateRemoteThread",
    "NtCreateThreadEx",
    "QueueUserAPC",
    "NtUnmapViewOfSection",
    "SetWindowsHookEx",
    "OpenProcess",
    "GetProcAddress",
    "LoadLibrary",
    "WinExec",
    "ShellExecute",
    "CreateProcess",
    "CryptEncrypt",
    "CryptDecrypt",
    "BCryptEncrypt",
    "BCryptDecrypt",
    "WinHttpOpen",
    "InternetOpen",
    "InternetConnect",
    "HttpSendRequest",
    "URLDownloadToFile",
    "WSAStartup",
    "connect",
    "send",
    "recv",
    "RegSetValue",
    "RegCreateKey",
    "CreateService",
    "StartService",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess",
    "OutputDebugString",
    "GetTickCount",
    "QueryPerformanceCounter",
    "AmsiScanBuffer",
    "EtwEventWrite",
    "CreateMutex",
    "MiniDumpWriteDump",
    "CredEnumerate",
    "CryptUnprotectData",
)


def _is_suspicious_api(name: str) -> bool:
    if not name:
        return False
    lower = name.lower()
    return any(kw.lower() in lower for kw in SUSPICIOUS_API_KEYWORDS)


def extract_for_maa(output_path=None, include_decompile=True, max_strings=500, max_decompile=30):
    ida_auto.auto_wait()

    imports_out = []
    suspicious_xrefs = []
    funcs_to_decompile = {}  # fea -> set of suspicious API names

    nimps = ida_nalt.get_import_module_qty()
    for i in range(nimps):
        mod_name = ida_nalt.get_import_module_name(i) or f"module_{i}"

        def _imp_cb(ea, name, ordinal):
            api_name = name or f"ord_{ordinal}"
            suspicious = _is_suspicious_api(api_name)
            imports_out.append({
                "dll": mod_name,
                "name": api_name,
                "ordinal": ordinal,
                "virtualAddress": f"0x{ea:x}",
                "suspicious": suspicious,
            })
            if suspicious or len(suspicious_xrefs) < 2000:
                for xref in idautils.XrefsTo(ea):
                    fn = ida_funcs.get_func(xref.frm)
                    fn_name = ida_funcs.get_func_name(fn.start_ea) if fn else None
                    fn_entry = f"0x{fn.start_ea:x}" if fn else None
                    suspicious_xrefs.append({
                        "api": f"{mod_name}!{api_name}",
                        "callSite": f"0x{xref.frm:x}",
                        "callerFunction": fn_name,
                        "callerEntry": fn_entry,
                    })
                    if fn and len(funcs_to_decompile) < max_decompile:
                        funcs_to_decompile.setdefault(fn.start_ea, set()).add(api_name)
            return True

        ida_nalt.enum_import_names(i, _imp_cb)

    strings_out = []
    for s in idautils.Strings():
        if len(strings_out) >= max_strings:
            break
        text = str(s)
        if len(text.strip()) < 3:
            continue
        file_offset = ida_loader.get_fileregion_offset(s.ea)
        xrefs = []
        for xref in idautils.XrefsTo(s.ea):
            fn = ida_funcs.get_func(xref.frm)
            if fn is not None:
                name = ida_funcs.get_func_name(fn.start_ea)
                sig = f"{name}@0x{fn.start_ea:x}"
                if sig not in xrefs:
                    xrefs.append(sig)
                if include_decompile and len(funcs_to_decompile) < max_decompile:
                    funcs_to_decompile.setdefault(fn.start_ea, set())

        strings_out.append({
            "id": f"ida_{s.ea:x}",
            "text": text,
            "virtualAddress": f"0x{s.ea:x}",
            "fileOffset": file_offset,
            "byteLength": s.length,
            "strType": s.strtype,
            "xrefFunctions": xrefs,
        })

    functions_out = []
    for fea in idautils.Functions():
        fn = ida_funcs.get_func(fea)
        fname = ida_funcs.get_func_name(fea) or f"sub_{fea:x}"
        fsize = (fn.end_ea - fn.start_ea) if fn else 0
        functions_out.append({
            "name": fname,
            "address": f"0x{fea:x}",
            "size": fsize,
        })
        if include_decompile and (
            fname.lower() in ("main", "_main", "wmain", "_wmain", "winmain", "wwinmain", "start", "_start")
            or fname.lower().startswith("entry")
        ):
            funcs_to_decompile.setdefault(fea, set())

    # Ensure we also include the first several functions if few were queued
    for fitem in functions_out[:15]:
        if len(funcs_to_decompile) >= max_decompile:
            break
        funcs_to_decompile.setdefault(int(fitem["address"], 16), set())

    decompiled = []
    if include_decompile and HAS_HEXRAYS:
        for fea in sorted(funcs_to_decompile.keys())[:max_decompile]:
            try:
                cfunc = ida_hexrays.decompile(fea)
                if cfunc:
                    decompiled.append({
                        "name": ida_funcs.get_func_name(fea),
                        "entry": f"0x{fea:x}",
                        "cCode": str(cfunc),
                        "suspiciousApis": sorted(funcs_to_decompile[fea]),
                    })
            except Exception:
                pass

    md5_bytes = ida_nalt.retrieve_input_file_md5()
    sha256_bytes = ida_nalt.retrieve_input_file_sha256()
    bitness = 64 if ida_ida.inf_is_64bit() else (32 if ida_ida.inf_is_32bit_exactly() else 16)

    result = {
        "engine": "ida_pro",
        "programName": ida_nalt.get_root_filename(),
        "imageBase": f"0x{ida_nalt.get_imagebase():x}",
        "bitness": bitness,
        "md5": md5_bytes.hex() if md5_bytes else None,
        "sha256": sha256_bytes.hex() if sha256_bytes else None,
        "hasHexRays": HAS_HEXRAYS,
        "functionCount": ida_funcs.get_func_qty(),
        "functions": functions_out,
        "imports": imports_out,
        "suspiciousApiXrefs": suspicious_xrefs,
        "strings": strings_out,
        "decompiledFunctions": decompiled,
    }

    if output_path:
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
    return result


if __name__ == "__main__":
    out = os.environ.get("MAA_IDA_OUT") or (idc.ARGV[1] if len(idc.ARGV) > 1 else "maa_ida_output.json")
    extract_for_maa(out, include_decompile=True)
    idc.qexit(0)
