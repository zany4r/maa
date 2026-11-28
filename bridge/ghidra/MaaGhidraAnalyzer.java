// Malware Analysis Anything (MAA) Ghidra Headless Analyzer (zero external dependencies)
// Exports imports, suspicious API xrefs, defined strings, and C pseudocode for malware triage.
// @category MalwareAnalysisAnything

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

import java.io.FileWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public class MaaGhidraAnalyzer extends GhidraScript {

    private static final String[] SUSPICIOUS_APIS = new String[] {
        "VirtualAlloc", "VirtualProtect", "WriteProcessMemory", "ReadProcessMemory",
        "CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC", "NtUnmapViewOfSection",
        "SetWindowsHookEx", "OpenProcess", "GetProcAddress", "LoadLibrary",
        "WinExec", "ShellExecute", "CreateProcess", "CryptEncrypt", "CryptDecrypt",
        "BCryptEncrypt", "BCryptDecrypt", "WinHttpOpen", "InternetOpen",
        "InternetConnect", "HttpSendRequest", "URLDownloadToFile", "WSAStartup",
        "RegSetValue", "RegCreateKey", "CreateService", "StartService",
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
        "OutputDebugString", "GetTickCount", "QueryPerformanceCounter",
        "AmsiScanBuffer", "EtwEventWrite", "CreateMutex", "MiniDumpWriteDump",
        "CredEnumerate", "CryptUnprotectData"
    };

    private static boolean isSuspiciousApi(String name) {
        if (name == null) return false;
        String lower = name.toLowerCase(Locale.ROOT);
        for (String kw : SUSPICIOUS_APIS) {
            if (lower.contains(kw.toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    private static String jsonEscape(String s) {
        if (s == null) return "null";
        StringBuilder sb = new StringBuilder(s.length() + 16);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    private long getFileOffset(Address addr) {
        MemoryBlock block = currentProgram.getMemory().getBlock(addr);
        if (block == null) return -1;
        for (MemoryBlockSourceInfo info : block.getSourceInfos()) {
            if (info.contains(addr)) {
                long fileOffset = info.getFileBytesOffset(addr);
                if (fileOffset >= 0) {
                    return fileOffset;
                }
            }
        }
        return -1;
    }

    private Address resolveTargetAddress(String target) {
        if (target == null || target.trim().isEmpty()) return null;
        String t = target.trim();
        try {
            String hex = t.startsWith("0x") || t.startsWith("0X") ? t.substring(2) : t;
            if (hex.matches("[0-9a-fA-F]+")) {
                Address addr = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(hex);
                if (addr != null) return addr;
            }
        } catch (Exception ignored) {
        }
        SymbolIterator syms = currentProgram.getSymbolTable().getSymbols(t);
        if (syms.hasNext()) {
            return syms.next().getAddress();
        }
        FunctionManager fm = currentProgram.getFunctionManager();
        FunctionIterator funcs = fm.getFunctions(true);
        String lower = t.toLowerCase(Locale.ROOT);
        while (funcs.hasNext()) {
            Function fn = funcs.next();
            if (fn.getName().toLowerCase(Locale.ROOT).equals(lower)
                    || fn.getName().toLowerCase(Locale.ROOT).contains(lower)) {
                return fn.getEntryPoint();
            }
        }
        return null;
    }

    private Function resolveFunction(String target) {
        if (target == null || target.trim().isEmpty()) return null;
        Address addr = resolveTargetAddress(target);
        if (addr != null) {
            Function fn = currentProgram.getFunctionManager().getFunctionContaining(addr);
            if (fn != null) return fn;
        }
        String lower = target.trim().toLowerCase(Locale.ROOT);
        FunctionIterator funcs = currentProgram.getFunctionManager().getFunctions(true);
        while (funcs.hasNext()) {
            Function fn = funcs.next();
            if (fn.getName().toLowerCase(Locale.ROOT).contains(lower)) {
                return fn;
            }
        }
        return null;
    }

    private void runInteractiveAction(String action, String outPath) throws Exception {
        String target = System.getenv("MAA_GHIDRA_TARGET");
        String filter = System.getenv("MAA_GHIDRA_FILTER");
        int limit = parseIntEnv("MAA_GHIDRA_LIMIT", 200);
        int offset = parseIntEnv("MAA_GHIDRA_OFFSET", 0);
        int count = parseIntEnv("MAA_GHIDRA_COUNT", 80);
        int size = parseIntEnv("MAA_GHIDRA_SIZE", 64);

        FunctionManager fm = currentProgram.getFunctionManager();
        StringBuilder sb = new StringBuilder(16384);

        if ("list_functions".equals(action)) {
            String flt = filter != null ? filter.trim().toLowerCase(Locale.ROOT) : "";
            List<Function> matched = new ArrayList<>();
            FunctionIterator it = fm.getFunctions(true);
            while (it.hasNext()) {
                Function fn = it.next();
                String entryHex = "0x" + fn.getEntryPoint().toString();
                if (flt.isEmpty()
                        || fn.getName().toLowerCase(Locale.ROOT).contains(flt)
                        || entryHex.toLowerCase(Locale.ROOT).contains(flt)) {
                    matched.add(fn);
                }
            }
            int total = matched.size();
            int end = Math.min(total, offset + limit);
            sb.append("{\n");
            sb.append("  \"total\": ").append(total).append(",\n");
            sb.append("  \"offset\": ").append(offset).append(",\n");
            sb.append("  \"limit\": ").append(limit).append(",\n");
            sb.append("  \"functions\": [\n");
            boolean first = true;
            for (int i = offset; i < end; i++) {
                Function fn = matched.get(i);
                if (!first) sb.append(",\n");
                first = false;
                sb.append("    {\n");
                sb.append("      \"address\": ").append(jsonEscape("0x" + fn.getEntryPoint().toString())).append(",\n");
                sb.append("      \"name\": ").append(jsonEscape(fn.getName())).append(",\n");
                sb.append("      \"size\": ").append(fn.getBody().getNumAddresses()).append(",\n");
                sb.append("      \"decompilable\": true\n");
                sb.append("    }");
            }
            sb.append("\n  ]\n}\n");
        } else if ("decompile".equals(action)) {
            Function fn = resolveFunction(target);
            if (fn == null) {
                throw new IllegalArgumentException("Function not found: " + target);
            }
            DecompInterface ifc = new DecompInterface();
            ifc.openProgram(currentProgram);
            DecompileResults res = ifc.decompileFunction(fn, 60, monitor);
            String cCode = (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null)
                    ? res.getDecompiledFunction().getC()
                    : "";
            ifc.dispose();

            StringBuilder disasm = new StringBuilder();
            InstructionIterator insns = currentProgram.getListing().getInstructions(fn.getBody(), true);
            int n = 0;
            while (insns.hasNext() && n < 200) {
                Instruction ins = insns.next();
                disasm.append("0x").append(ins.getAddress().toString()).append(": ").append(ins.toString()).append("\n");
                n++;
            }

            boolean fallback = cCode.isEmpty();
            sb.append("{\n");
            sb.append("  \"functionName\": ").append(jsonEscape(fn.getName())).append(",\n");
            sb.append("  \"address\": ").append(jsonEscape("0x" + fn.getEntryPoint().toString())).append(",\n");
            sb.append("  \"language\": ").append(jsonEscape(fallback ? "asm" : "c")).append(",\n");
            sb.append("  \"isFallbackDisasm\": ").append(fallback).append(",\n");
            sb.append("  \"code\": ").append(jsonEscape(fallback ? disasm.toString() : cCode)).append(",\n");
            sb.append("  \"disassembly\": ").append(jsonEscape(disasm.toString())).append("\n");
            sb.append("}\n");
        } else if ("disassemble".equals(action)) {
            Address addr = resolveTargetAddress(target);
            if (addr == null) {
                throw new IllegalArgumentException("Address or symbol not found: " + target);
            }
            Function fn = fm.getFunctionContaining(addr);
            sb.append("{\n");
            sb.append("  \"address\": ").append(jsonEscape("0x" + addr.toString())).append(",\n");
            sb.append("  \"functionName\": ").append(jsonEscape(fn != null ? fn.getName() : null)).append(",\n");
            sb.append("  \"instructions\": [\n");
            StringBuilder text = new StringBuilder();
            InstructionIterator insns = currentProgram.getListing().getInstructions(addr, true);
            int n = 0;
            boolean first = true;
            while (insns.hasNext() && n < count) {
                Instruction ins = insns.next();
                if (fn != null && !fn.getBody().contains(ins.getAddress())) break;
                byte[] bytes = ins.getBytes();
                StringBuilder hex = new StringBuilder();
                for (byte b : bytes) hex.append(String.format("%02x", b & 0xff));
                String opstr = ins.toString();
                String mnem = ins.getMnemonicString();
                String ops = opstr.length() > mnem.length() ? opstr.substring(mnem.length()).trim() : "";

                if (!first) sb.append(",\n");
                first = false;
                sb.append("    {\n");
                sb.append("      \"address\": ").append(jsonEscape("0x" + ins.getAddress().toString())).append(",\n");
                sb.append("      \"bytes\": ").append(jsonEscape(hex.toString())).append(",\n");
                sb.append("      \"mnemonic\": ").append(jsonEscape(mnem)).append(",\n");
                sb.append("      \"operands\": ").append(jsonEscape(ops)).append(",\n");
                sb.append("      \"opstr\": ").append(jsonEscape(opstr)).append("\n");
                sb.append("    }");
                text.append("0x").append(ins.getAddress().toString()).append(": ").append(opstr).append("\n");
                n++;
            }
            sb.append("\n  ],\n");
            sb.append("  \"text\": ").append(jsonEscape(text.toString())).append("\n");
            sb.append("}\n");
        } else if ("xrefs".equals(action)) {
            List<Address> targets = new ArrayList<>();
            Address direct = resolveTargetAddress(target);
            if (direct != null) {
                targets.add(direct);
            } else if (target != null && !target.trim().isEmpty()) {
                String lower = target.trim().toLowerCase(Locale.ROOT);
                SymbolIterator extSyms = currentProgram.getSymbolTable().getExternalSymbols();
                while (extSyms.hasNext()) {
                    Symbol sym = extSyms.next();
                    if (sym.getName().toLowerCase(Locale.ROOT).contains(lower)) {
                        targets.add(sym.getAddress());
                    }
                }
            }
            sb.append("{\n");
            sb.append("  \"address\": ").append(jsonEscape(direct != null ? "0x" + direct.toString() : null)).append(",\n");
            sb.append("  \"xrefs\": [\n");
            boolean first = true;
            for (Address addr : targets) {
                ReferenceIterator refsTo = currentProgram.getReferenceManager().getReferencesTo(addr);
                while (refsTo.hasNext()) {
                    Reference ref = refsTo.next();
                    Function fromFn = fm.getFunctionContaining(ref.getFromAddress());
                    Function toFn = fm.getFunctionContaining(ref.getToAddress());
                    if (!first) sb.append(",\n");
                    first = false;
                    sb.append("    {\n");
                    sb.append("      \"direction\": \"to\",\n");
                    sb.append("      \"fromAddress\": ").append(jsonEscape("0x" + ref.getFromAddress().toString())).append(",\n");
                    sb.append("      \"toAddress\": ").append(jsonEscape("0x" + ref.getToAddress().toString())).append(",\n");
                    sb.append("      \"fromFunction\": ").append(jsonEscape(fromFn != null ? fromFn.getName() : null)).append(",\n");
                    sb.append("      \"toFunction\": ").append(jsonEscape(toFn != null ? toFn.getName() : null)).append(",\n");
                    sb.append("      \"type\": ").append(jsonEscape(ref.getReferenceType().getName())).append("\n");
                    sb.append("    }");
                }
                Reference[] refsFrom = currentProgram.getReferenceManager().getReferencesFrom(addr);
                for (Reference ref : refsFrom) {
                    Function fromFn = fm.getFunctionContaining(ref.getFromAddress());
                    Function toFn = fm.getFunctionContaining(ref.getToAddress());
                    if (!first) sb.append(",\n");
                    first = false;
                    sb.append("    {\n");
                    sb.append("      \"direction\": \"from\",\n");
                    sb.append("      \"fromAddress\": ").append(jsonEscape("0x" + ref.getFromAddress().toString())).append(",\n");
                    sb.append("      \"toAddress\": ").append(jsonEscape("0x" + ref.getToAddress().toString())).append(",\n");
                    sb.append("      \"fromFunction\": ").append(jsonEscape(fromFn != null ? fromFn.getName() : null)).append(",\n");
                    sb.append("      \"toFunction\": ").append(jsonEscape(toFn != null ? toFn.getName() : null)).append(",\n");
                    sb.append("      \"type\": ").append(jsonEscape(ref.getReferenceType().getName())).append("\n");
                    sb.append("    }");
                }
            }
            sb.append("\n  ]\n}\n");
        } else if ("read_bytes".equals(action)) {
            Address addr = resolveTargetAddress(target);
            if (addr == null) {
                throw new IllegalArgumentException("Address not found: " + target);
            }
            int capped = Math.max(1, Math.min(size, 65536));
            byte[] buf = new byte[capped];
            int read = currentProgram.getMemory().getBytes(addr, buf);
            byte[] actual = new byte[read];
            System.arraycopy(buf, 0, actual, 0, read);
            StringBuilder hex = new StringBuilder();
            StringBuilder ascii = new StringBuilder();
            StringBuilder arr = new StringBuilder("[");
            for (int i = 0; i < actual.length; i++) {
                int v = actual[i] & 0xff;
                hex.append(String.format("%02x", v));
                ascii.append(v >= 32 && v < 127 ? (char) v : '.');
                if (i > 0) arr.append(", ");
                arr.append(v);
            }
            arr.append("]");
            sb.append("{\n");
            sb.append("  \"address\": ").append(jsonEscape("0x" + addr.toString())).append(",\n");
            sb.append("  \"size\": ").append(actual.length).append(",\n");
            sb.append("  \"hex\": ").append(jsonEscape(hex.toString())).append(",\n");
            sb.append("  \"ascii\": ").append(jsonEscape(ascii.toString())).append(",\n");
            sb.append("  \"bytes\": ").append(arr.toString()).append(",\n");
            sb.append("  \"base64\": ").append(jsonEscape(Base64.getEncoder().encodeToString(actual))).append("\n");
            sb.append("}\n");
        } else {
            throw new IllegalArgumentException("Unsupported MAA_GHIDRA_ACTION: " + action);
        }

        try (Writer writer = new FileWriter(outPath, StandardCharsets.UTF_8)) {
            writer.write(sb.toString());
        }
    }

    private static int parseIntEnv(String name, int defaultVal) {
        String val = System.getenv(name);
        if (val == null || val.trim().isEmpty()) return defaultVal;
        try {
            return Integer.parseInt(val.trim());
        } catch (NumberFormatException e) {
            return defaultVal;
        }
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            throw new IllegalArgumentException("Expected output JSON path as first script argument.");
        }
        String outPath = args[0];
        String action = System.getenv("MAA_GHIDRA_ACTION");
        if (action != null && !action.trim().isEmpty()) {
            runInteractiveAction(action.trim(), outPath);
            return;
        }
        boolean includeDecompile = args.length < 2 || !"false".equalsIgnoreCase(args[1]);
        int maxDecompile = args.length >= 3 ? Integer.parseInt(args[2]) : 30;
        int maxStrings = args.length >= 4 ? Integer.parseInt(args[3]) : 500;

        FunctionManager fm = currentProgram.getFunctionManager();
        Map<Function, Set<String>> funcsToDecompile = new LinkedHashMap<>();

        StringBuilder sb = new StringBuilder(32768);
        sb.append("{\n");
        sb.append("  \"engine\": \"ghidra\",\n");
        sb.append("  \"programName\": ").append(jsonEscape(currentProgram.getName())).append(",\n");
        sb.append("  \"executableFormat\": ").append(jsonEscape(currentProgram.getExecutableFormat())).append(",\n");
        sb.append("  \"languageId\": ").append(jsonEscape(currentProgram.getLanguageID().getIdAsString())).append(",\n");
        sb.append("  \"compilerSpec\": ").append(jsonEscape(currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString())).append(",\n");
        sb.append("  \"imageBase\": ").append(jsonEscape(currentProgram.getImageBase().toString())).append(",\n");
        sb.append("  \"functionCount\": ").append(fm.getFunctionCount()).append(",\n");

        // 1. External symbols & suspicious API xrefs
        List<String> xrefJsonEntries = new ArrayList<>();
        sb.append("  \"imports\": [\n");
        boolean firstImp = true;
        SymbolIterator extSyms = currentProgram.getSymbolTable().getExternalSymbols();
        while (extSyms.hasNext()) {
            Symbol sym = extSyms.next();
            String symName = sym.getName();
            String parentName = sym.getParentNamespace() != null ? sym.getParentNamespace().getName() : "external";
            boolean suspicious = isSuspiciousApi(symName);

            if (!firstImp) sb.append(",\n");
            firstImp = false;
            sb.append("    {\n");
            sb.append("      \"library\": ").append(jsonEscape(parentName)).append(",\n");
            sb.append("      \"name\": ").append(jsonEscape(symName)).append(",\n");
            sb.append("      \"address\": ").append(jsonEscape("0x" + sym.getAddress().toString())).append(",\n");
            sb.append("      \"suspicious\": ").append(suspicious).append("\n");
            sb.append("    }");

            if (suspicious) {
                ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(sym.getAddress());
                while (refs.hasNext()) {
                    Reference ref = refs.next();
                    Function caller = fm.getFunctionContaining(ref.getFromAddress());
                    String callerName = caller != null ? caller.getName() : null;
                    String callerEntry = caller != null ? "0x" + caller.getEntryPoint().toString() : null;

                    StringBuilder xj = new StringBuilder();
                    xj.append("    {\n");
                    xj.append("      \"api\": ").append(jsonEscape(parentName + "!" + symName)).append(",\n");
                    xj.append("      \"callSite\": ").append(jsonEscape("0x" + ref.getFromAddress().toString())).append(",\n");
                    xj.append("      \"callerFunction\": ").append(jsonEscape(callerName)).append(",\n");
                    xj.append("      \"callerEntry\": ").append(jsonEscape(callerEntry)).append("\n");
                    xj.append("    }");
                    xrefJsonEntries.add(xj.toString());

                    if (caller != null && funcsToDecompile.size() < maxDecompile) {
                        funcsToDecompile.computeIfAbsent(caller, k -> new LinkedHashSet<>()).add(symName);
                    }
                }
            }
        }
        sb.append("\n  ],\n");

        sb.append("  \"suspiciousApiXrefs\": [\n");
        for (int i = 0; i < xrefJsonEntries.size(); i++) {
            if (i > 0) sb.append(",\n");
            sb.append(xrefJsonEntries.get(i));
        }
        sb.append("\n  ],\n");

        // 2. Defined strings
        sb.append("  \"strings\": [\n");
        int count = 0;
        boolean firstStr = true;
        for (Data data : currentProgram.getListing().getDefinedData(true)) {
            if (count >= maxStrings) break;
            if (!data.hasStringValue()) continue;
            Object val = data.getValue();
            if (val == null) continue;
            String text = val.toString();
            if (text.trim().length() < 3) continue;

            Address addr = data.getAddress();
            long fileOffset = getFileOffset(addr);
            int byteLen = data.getLength();

            List<String> xrefs = new ArrayList<>();
            ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(addr);
            while (refs.hasNext()) {
                Reference ref = refs.next();
                Function fn = fm.getFunctionContaining(ref.getFromAddress());
                if (fn != null) {
                    String sig = fn.getName() + "@" + fn.getEntryPoint().toString();
                    if (!xrefs.contains(sig)) {
                        xrefs.add(sig);
                    }
                    if (includeDecompile && funcsToDecompile.size() < maxDecompile) {
                        funcsToDecompile.computeIfAbsent(fn, k -> new LinkedHashSet<>());
                    }
                }
            }

            if (!firstStr) sb.append(",\n");
            firstStr = false;
            sb.append("    {\n");
            sb.append("      \"id\": ").append(jsonEscape("gh_" + addr.toString())).append(",\n");
            sb.append("      \"text\": ").append(jsonEscape(text)).append(",\n");
            sb.append("      \"virtualAddress\": ").append(jsonEscape("0x" + addr.toString())).append(",\n");
            sb.append("      \"fileOffset\": ").append(fileOffset).append(",\n");
            sb.append("      \"byteLength\": ").append(byteLen).append(",\n");
            sb.append("      \"dataType\": ").append(jsonEscape(data.getDataType().getName())).append(",\n");
            sb.append("      \"xrefFunctions\": [");
            for (int i = 0; i < xrefs.size(); i++) {
                if (i > 0) sb.append(", ");
                sb.append(jsonEscape(xrefs.get(i)));
            }
            sb.append("]\n");
            sb.append("    }");
            count++;
        }
        sb.append("\n  ],\n");

        // 3. Decompiled pseudocode for suspicious & string-referencing functions
        sb.append("  \"decompiledFunctions\": [\n");
        if (includeDecompile && !funcsToDecompile.isEmpty()) {
            DecompInterface ifc = new DecompInterface();
            ifc.openProgram(currentProgram);
            boolean firstFn = true;
            for (Map.Entry<Function, Set<String>> entry : funcsToDecompile.entrySet()) {
                Function fn = entry.getKey();
                DecompileResults res = ifc.decompileFunction(fn, 30, monitor);
                if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                    if (!firstFn) sb.append(",\n");
                    firstFn = false;
                    sb.append("    {\n");
                    sb.append("      \"name\": ").append(jsonEscape(fn.getName())).append(",\n");
                    sb.append("      \"entry\": ").append(jsonEscape("0x" + fn.getEntryPoint().toString())).append(",\n");
                    sb.append("      \"cCode\": ").append(jsonEscape(res.getDecompiledFunction().getC())).append(",\n");
                    sb.append("      \"suspiciousApis\": [");
                    int idx = 0;
                    for (String api : entry.getValue()) {
                        if (idx++ > 0) sb.append(", ");
                        sb.append(jsonEscape(api));
                    }
                    sb.append("]\n");
                    sb.append("    }");
                }
            }
            ifc.dispose();
        }
        sb.append("\n  ]\n");
        sb.append("}\n");

        try (Writer writer = new FileWriter(outPath, StandardCharsets.UTF_8)) {
            writer.write(sb.toString());
        }
    }
}
