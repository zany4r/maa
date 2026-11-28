"""
Malware Analysis Anything (MAA) — IDA Pro Live JSON-RPC Plugin

Lightweight loopback-only (127.0.0.1) HTTP JSON-RPC server running inside IDA Pro.
Exposes interactive reverse-engineering primitives over thread-safe
`ida_kernwin.execute_sync` calls.

Installation:
  Copy to %APPDATA%\\Hex-Rays\\IDA Pro\\plugins\\maa_ida_live.py (Windows)
  or ~/.idapro/plugins/maa_ida_live.py (Linux/macOS), or run `maa setup --ida-plugin`.

Environment:
  MAA_IDA_PORT  Loopback port (default: 18473)
"""

import base64
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import ida_bytes
import ida_funcs
import ida_ida
import ida_idaapi
import ida_kernwin
import ida_lines
import ida_nalt
import ida_name
import ida_ua
import ida_xref
import idautils
import idc

try:
    import ida_hexrays
except Exception:
    ida_hexrays = None

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = int(os.environ.get("MAA_IDA_PORT", "18473") or "18473")

_SERVER_INSTANCE = None
_SERVER_THREAD = None


def _has_hexrays() -> bool:
    if ida_hexrays is None:
        return False
    try:
        return bool(ida_hexrays.init_hexrays_plugin())
    except Exception:
        return False


def _run_in_ida(fn, write: bool = False):
    """Execute a callable safely on IDA's main thread via execute_sync."""
    result_box = {"value": None, "error": None}

    def _wrapper():
        try:
            result_box["value"] = fn()
        except Exception as exc:
            result_box["error"] = str(exc)
        return 1

    flag = ida_kernwin.MFF_WRITE if write else ida_kernwin.MFF_READ
    ida_kernwin.execute_sync(_wrapper, flag)
    if result_box["error"] is not None:
        raise RuntimeError(result_box["error"])
    return result_box["value"]


def _resolve_ea(target) -> int:
    if isinstance(target, int):
        return target
    s = str(target).strip()
    if not s:
        raise ValueError("Empty target address or symbol name")
    try:
        if s.lower().startswith("0x"):
            return int(s, 16)
        if all(c in "0123456789abcdefABCDEF" for c in s) and any(
            c in "abcdefABCDEF" for c in s
        ):
            return int(s, 16)
        if s.isdigit():
            return int(s, 10)
    except ValueError:
        pass

    ea = ida_name.get_name_ea(idc.BADADDR, s)
    if ea != idc.BADADDR:
        return ea

    # Try substring match on function names as fallback
    lower = s.lower()
    for fea in idautils.Functions():
        fname = ida_funcs.get_func_name(fea) or ""
        if fname.lower() == lower or lower in fname.lower():
            return fea

    raise ValueError(f"Could not resolve address or symbol: {s}")


def _disassemble_range(start_ea: int, end_ea: int, max_insns: int = 200):
    instructions = []
    ea = start_ea
    while ea < end_ea and ea != idc.BADADDR and len(instructions) < max_insns:
        insn = ida_ua.insn_t()
        size = ida_ua.decode_insn(insn, ea)
        if size <= 0:
            break
        raw = ida_bytes.get_bytes(ea, size) or b""
        disasm_line = ida_lines.tag_remove(idc.generate_disasm_line(ea, 0) or "")
        mnemonic = idc.print_insn_mnem(ea) or ""
        op0 = idc.print_operand(ea, 0) or ""
        op1 = idc.print_operand(ea, 1) or ""
        op2 = idc.print_operand(ea, 2) or ""
        operands = ", ".join([op for op in (op0, op1, op2) if op])
        cmt = idc.get_cmt(ea, 0) or idc.get_cmt(ea, 1) or ""
        instructions.append(
            {
                "address": f"0x{ea:x}",
                "bytes": raw.hex(),
                "mnemonic": mnemonic,
                "operands": operands,
                "opstr": disasm_line,
                "comment": cmt or None,
            }
        )
        ea += size
    return instructions


def _action_info(_params):
    def _do():
        md5_bytes = ida_nalt.retrieve_input_file_md5()
        sha256_bytes = ida_nalt.retrieve_input_file_sha256()
        bitness = (
            64
            if ida_ida.inf_is_64bit()
            else (32 if ida_ida.inf_is_32bit_exactly() else 16)
        )
        return {
            "status": "ok",
            "engine": "ida-live",
            "idaVersion": ida_kernwin.get_kernel_version(),
            "programName": ida_nalt.get_root_filename() or "",
            "inputFilePath": ida_nalt.get_input_file_path() or "",
            "imageBase": f"0x{ida_nalt.get_imagebase():x}",
            "bitness": bitness,
            "md5": md5_bytes.hex() if md5_bytes else None,
            "sha256": sha256_bytes.hex() if sha256_bytes else None,
            "hasHexRays": _has_hexrays(),
            "functionCount": ida_funcs.get_func_qty(),
            "port": DEFAULT_PORT,
        }

    return _run_in_ida(_do, write=False)


def _action_list_functions(params):
    flt = str(params.get("filter") or "").strip().lower()
    limit = max(1, min(int(params.get("limit", 200)), 5000))
    offset = max(0, int(params.get("offset", 0)))

    def _do():
        matched = []
        for fea in idautils.Functions():
            fn = ida_funcs.get_func(fea)
            if not fn:
                continue
            name = ida_funcs.get_func_name(fea) or f"sub_{fea:x}"
            if flt and flt not in name.lower() and flt not in f"0x{fea:x}":
                continue
            matched.append((fea, name, fn.size()))

        total = len(matched)
        page = matched[offset : offset + limit]
        out = []
        for fea, name, size in page:
            out.append(
                {
                    "address": f"0x{fea:x}",
                    "name": name,
                    "size": size,
                    "decompilable": _has_hexrays(),
                }
            )
        return {
            "total": total,
            "offset": offset,
            "limit": limit,
            "functions": out,
        }

    return _run_in_ida(_do, write=False)


def _action_decompile(params):
    target = params.get("target") or params.get("address") or params.get("function")
    if not target:
        raise ValueError("Missing 'target' parameter")

    def _do():
        ea = _resolve_ea(target)
        fn = ida_funcs.get_func(ea)
        fea = fn.start_ea if fn else ea
        fname = ida_funcs.get_func_name(fea) or f"sub_{fea:x}"
        end_ea = fn.end_ea if fn else (fea + 128)

        insns = _disassemble_range(fea, end_ea, max_insns=200)
        disasm_text = "\n".join(
            f"{ins['address']}: {ins['opstr'] or (ins['mnemonic'] + ' ' + ins['operands']).strip()}"
            for ins in insns
        )

        if _has_hexrays() and fn is not None:
            try:
                cfunc = ida_hexrays.decompile(fea)
                if cfunc:
                    return {
                        "functionName": fname,
                        "address": f"0x{fea:x}",
                        "language": "c",
                        "isFallbackDisasm": False,
                        "code": str(cfunc),
                        "disassembly": disasm_text,
                    }
            except Exception as exc:
                return {
                    "functionName": fname,
                    "address": f"0x{fea:x}",
                    "language": "asm",
                    "isFallbackDisasm": True,
                    "code": disasm_text,
                    "disassembly": disasm_text,
                    "warning": f"Hex-Rays decompilation failed, returning disassembly: {exc}",
                }

        return {
            "functionName": fname,
            "address": f"0x{fea:x}",
            "language": "asm",
            "isFallbackDisasm": True,
            "code": disasm_text,
            "disassembly": disasm_text,
            "warning": "Hex-Rays decompiler unavailable; returning disassembly.",
        }

    return _run_in_ida(_do, write=False)


def _action_disassemble(params):
    target = params.get("target") or params.get("address")
    if not target:
        raise ValueError("Missing 'target' parameter")
    count = max(1, min(int(params.get("count", 80)), 1000))

    def _do():
        ea = _resolve_ea(target)
        fn = ida_funcs.get_func(ea)
        fname = ida_funcs.get_func_name(fn.start_ea) if fn else None
        end_ea = fn.end_ea if fn else (ea + count * 16)
        insns = _disassemble_range(ea, end_ea, max_insns=count)
        text = "\n".join(
            f"{ins['address']}: {ins['opstr'] or (ins['mnemonic'] + ' ' + ins['operands']).strip()}"
            for ins in insns
        )
        return {
            "address": f"0x{ea:x}",
            "functionName": fname,
            "instructions": insns,
            "text": text,
        }

    return _run_in_ida(_do, write=False)


def _action_xrefs(params):
    target = params.get("target") or params.get("query") or params.get("address")
    if not target:
        raise ValueError("Missing 'target' parameter")

    def _do():
        ea = _resolve_ea(target)
        xrefs = []

        for xref in idautils.XrefsTo(ea):
            frm_fn = ida_funcs.get_func(xref.frm)
            to_fn = ida_funcs.get_func(xref.to)
            xrefs.append(
                {
                    "direction": "to",
                    "fromAddress": f"0x{xref.frm:x}",
                    "toAddress": f"0x{xref.to:x}",
                    "fromFunction": (
                        ida_funcs.get_func_name(frm_fn.start_ea) if frm_fn else None
                    ),
                    "toFunction": (
                        ida_funcs.get_func_name(to_fn.start_ea) if to_fn else None
                    ),
                    "type": str(xref.type),
                    "context": ida_lines.tag_remove(
                        idc.generate_disasm_line(xref.frm, 0) or ""
                    ),
                }
            )

        for xref in idautils.XrefsFrom(ea):
            frm_fn = ida_funcs.get_func(xref.frm)
            to_fn = ida_funcs.get_func(xref.to)
            xrefs.append(
                {
                    "direction": "from",
                    "fromAddress": f"0x{xref.frm:x}",
                    "toAddress": f"0x{xref.to:x}",
                    "fromFunction": (
                        ida_funcs.get_func_name(frm_fn.start_ea) if frm_fn else None
                    ),
                    "toFunction": (
                        ida_funcs.get_func_name(to_fn.start_ea) if to_fn else None
                    ),
                    "type": str(xref.type),
                    "context": ida_lines.tag_remove(
                        idc.generate_disasm_line(xref.to, 0) or ""
                    ),
                }
            )

        return {
            "address": f"0x{ea:x}",
            "xrefs": xrefs,
        }

    return _run_in_ida(_do, write=False)


def _action_read_bytes(params):
    target = params.get("address") or params.get("target")
    if not target:
        raise ValueError("Missing 'address' parameter")
    size = max(1, min(int(params.get("size", 64)), 65536))

    def _do():
        ea = _resolve_ea(target)
        raw = ida_bytes.get_bytes(ea, size)
        if raw is None:
            raise ValueError(f"Cannot read {size} bytes at 0x{ea:x}")
        byte_list = list(raw)
        ascii_str = "".join(chr(b) if 32 <= b < 127 else "." for b in byte_list)
        return {
            "address": f"0x{ea:x}",
            "size": len(byte_list),
            "hex": raw.hex(),
            "ascii": ascii_str,
            "bytes": byte_list,
            "base64": base64.b64encode(raw).decode("ascii"),
        }

    return _run_in_ida(_do, write=False)


def _action_annotate(params):
    target = params.get("address") or params.get("target")
    if not target:
        raise ValueError("Missing 'address' parameter")
    new_name = params.get("newName") or params.get("new_name")
    comment = params.get("comment")
    repeatable = bool(params.get("repeatable", False))

    if not new_name and comment is None:
        raise ValueError("Provide at least 'newName' or 'comment'")

    def _do():
        ea = _resolve_ea(target)
        renamed = False
        commented = False
        if new_name:
            renamed = bool(
                ida_name.set_name(ea, str(new_name), ida_name.SN_NOWARN | ida_name.SN_CHECK)
            )
        if comment is not None:
            commented = bool(idc.set_cmt(ea, str(comment), 1 if repeatable else 0))

        action = (
            "both"
            if (new_name and comment is not None)
            else ("rename" if new_name else "comment")
        )
        return {
            "address": f"0x{ea:x}",
            "action": action,
            "success": bool(
                (not new_name or renamed) and (comment is None or commented)
            ),
            "newName": new_name,
            "comment": comment,
        }

    return _run_in_ida(_do, write=True)


_HANDLERS = {
    "ping": _action_info,
    "info": _action_info,
    "list_functions": _action_list_functions,
    "decompile": _action_decompile,
    "disassemble": _action_disassemble,
    "xrefs": _action_xrefs,
    "read_bytes": _action_read_bytes,
    "annotate": _action_annotate,
}


class _MaaRpcHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Suppress noisy stdout logging inside IDA's Output window
        return

    def _send_json(self, status_code: int, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/ping", "/health"):
            try:
                info = _action_info({})
                self._send_json(200, info)
            except Exception as exc:
                self._send_json(500, {"status": "error", "error": str(exc)})
            return
        self._send_json(404, {"error": "Not found"})

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            req = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            self._send_json(400, {"error": f"Invalid JSON request: {exc}"})
            return

        req_id = req.get("id")
        method = req.get("method") or req.get("action")
        params = req.get("params") or {}
        is_jsonrpc = "jsonrpc" in req

        handler = _HANDLERS.get(method)
        if handler is None:
            err_obj = {"code": -32601, "message": f"Unknown method: {method}"}
            if is_jsonrpc:
                self._send_json(404, {"jsonrpc": "2.0", "id": req_id, "error": err_obj})
            else:
                self._send_json(404, {"ok": False, "error": err_obj["message"]})
            return

        try:
            result = handler(params)
            if is_jsonrpc:
                self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": result})
            else:
                self._send_json(200, {"ok": True, "result": result})
        except Exception as exc:
            err_obj = {"code": -32000, "message": str(exc)}
            if is_jsonrpc:
                self._send_json(500, {"jsonrpc": "2.0", "id": req_id, "error": err_obj})
            else:
                self._send_json(500, {"ok": False, "error": str(exc)})


def start_maa_server(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT):
    global _SERVER_INSTANCE, _SERVER_THREAD
    if _SERVER_INSTANCE is not None:
        return _SERVER_INSTANCE

    server = ThreadingHTTPServer((host, port), _MaaRpcHandler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, name="MAA-IDA-Live", daemon=True)
    thread.start()
    _SERVER_INSTANCE = server
    _SERVER_THREAD = thread
    ida_kernwin.msg(f"[MAA] Live JSON-RPC bridge listening on http://{host}:{port}\n")
    return server


def stop_maa_server():
    global _SERVER_INSTANCE, _SERVER_THREAD
    if _SERVER_INSTANCE is not None:
        try:
            _SERVER_INSTANCE.shutdown()
            _SERVER_INSTANCE.server_close()
        except Exception:
            pass
        _SERVER_INSTANCE = None
        _SERVER_THREAD = None


class MaaIdaLivePlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_KEEP
    comment = "Malware Analysis Anything (MAA) Live JSON-RPC Bridge"
    help = "Exposes loopback-only RE JSON-RPC server for MAA"
    wanted_name = "MAA Live Bridge"
    wanted_hotkey = ""

    def init(self):
        try:
            start_maa_server()
            return ida_idaapi.PLUGIN_KEEP
        except OSError as exc:
            ida_kernwin.msg(f"[MAA] Could not bind 127.0.0.1:{DEFAULT_PORT}: {exc}\n")
            return ida_idaapi.PLUGIN_SKIP

    def run(self, arg):
        start_maa_server()

    def term(self):
        stop_maa_server()


def PLUGIN_ENTRY():
    return MaaIdaLivePlugin()


if __name__ == "__main__":
    start_maa_server()
