// Malware Analysis Anything (MAA) Ghidra Headless Analyzer (zero external dependencies)
// Exports imports, suspicious API xrefs, defined strings, and C pseudocode for malware triage.
// @category MalwareAnalysisAnything

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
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

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            throw new IllegalArgumentException("Expected output JSON path as first script argument.");
        }
        String outPath = args[0];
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
