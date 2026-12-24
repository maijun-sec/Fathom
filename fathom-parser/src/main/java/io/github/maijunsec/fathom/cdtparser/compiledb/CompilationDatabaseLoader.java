/*
 * Copyright (c) 2026 maijun
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
package io.github.maijunsec.fathom.cdtparser.compiledb;

import com.google.gson.Gson;
import com.google.gson.JsonSyntaxException;

import org.eclipse.cdt.core.parser.ExtendedScannerInfo;
import org.eclipse.cdt.core.parser.IScannerInfo;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Loads a clang <em>compile_commands.json</em> and turns each
 * {@link CompilationDatabase.Entry} into a CDT-friendly
 * {@link IScannerInfo}.
 *
 * <h2>What the compile_commands.json alone provides</h2>
 * <ul>
 *   <li>{@code Map<String,String> definedSymbols} —from {@code -D...} flags in the
 *       compile arguments.</li>
 *   <li>{@code String[] includePaths} —concatenated {@code -I}, {@code -iquote},
 *       {@code -isystem}, {@code -idirafter}, {@code -iframework}, {@code -F}
 *       directories (and the same paths prefixed by {@code --sysroot}/{@code -isysroot}
 *       if relative).</li>
 *   <li>Forced includes ({@code -include}/{@code -imacros}) —we surface these via
 *       {@link ExtendedScannerInfo#getIncludeFiles()} so the preprocessor sees them
 *       first.</li>
 *   <li>{@code -std=c++XX} →translated to {@code __cplusplus=YYYYYYL} unless an
 *       explicit {@code -D__cplusplus=...} is present.</li>
 * </ul>
 *
 * <h2>What is NOT supplied —you must supply it yourself</h2>
 * <ol>
 *   <li><strong>Clang's builtin predefined macros</strong> ({@code __GNUC__},
 *       {@code __GNUG__}, {@code __clang_major__}, {@code __STDC_HOSTED__},
 *       target architecture macros such as {@code __x86_64__}/{@code __linux__},
 *       feature-test macros like {@code __cpp_structured_bindings}, ...).
 *       The robust path is to invoke the user's compiler once:
 *       <pre>clang++ -std=c++17 -dM -E -x c++ /dev/null</pre>
 *       parse the output, and pass the resulting {@code Map<String,String>} via
 *       {@link #toScannerInfo(CompilationDatabase.Entry, Map)} as
 *       {@code builtinExtra}. CDT's bundled
 *       {@code GPPScannerExtensionConfiguration#getAdditionalGNUMacros()} fills in
 *       a small fixed subset but does <em>not</em> know the actual installed
 *       clang version.</li>
 *   <li><strong>Clang's resource-directory builtin headers</strong> ({@code stddef.h},
 *       {@code stdarg.h}, ...). Compute it once with
 *       <pre>clang++ -print-resource-dir</pre>
 *       and append {@code "/include"} to your include paths.</li>
 *   <li><strong>The system C++ library headers</strong> (libc++/libstdc++). The
 *       usual path is to invoke the compiler with no source:
 *       <pre>echo | clang++ -E -x c++ -v - 2>&amp;1 | grep -E '^ #include'</pre>
 *       then append the listed directories to your include paths. Many
 *       compile_commands.json already include the {@code -isystem} flags for the
 *       sysroot, in which case this is a non-issue.</li>
 *   <li><strong>An {@code IIndex} (PDOM) for cross-file binding resolution.</strong>
 *       Pass {@code null} to accept that {@code IASTName.resolveBinding()} only
 *       resolves bindings declared within the same translation unit. Building a
 *       PDOM requires parsing every translation unit into
 *       {@code IIndexFileLocation}/{@code IIndexer} and is well beyond the scope of
 *       a single-TU loader.</li>
 * </ol>
 *
 * <h2>Filesystem-backed include resolution</h2>
 *
 * <p>This loader does NOT subclass
 * {@link org.eclipse.cdt.core.parser.IncludeFileContentProvider}. That class is
 * flagged {@code @noextend This class is not intended to be subclassed by
 * clients.} in the CDT source. Instead, the recommended approach for driving a
 * full filesystem-backed parse is to use
 * {@link IncludeFileContentProvider#getSavedFilesProvider()},
 * which delegates to {@code FileContent.createForExternalFileLocation(path)} on
 * any path that is not in an Eclipse workspace. See
 * {@code org.eclipse.cdt.internal.core.parser.SavedFilesProvider} (CDT source)
 * for the exact behaviour.</p>
 *
 * @see <a href="https://clang.llvm.org/docs/JSONCompilationDatabase.html">clang JSON Compilation Database</a>
 * @see <a href="https://clang.llvm.org/docs/ClangCommandLineReference.html">clang Command Line Reference</a>
 */
public final class CompilationDatabaseLoader {

    private CompilationDatabaseLoader() {}

    private static final Gson GSON = new Gson();

    // ---- top-level database loaders --------------------------------------------

    /**
     * Load and parse a compile_commands.json file from disk.
     *
     * @param compileCommandsJson path to the JSON file
     * @return the list of entries in declaration order
     */
    public static List<CompilationDatabase.Entry> loadFromFile(Path compileCommandsJson) throws IOException {
        String text = Files.readString(compileCommandsJson, StandardCharsets.UTF_8);
        return loadFromJsonString(text);
    }

    /**
     * Parse a JSON string of the schema
     * <pre>[
     *  {"directory":"...","file":"...","arguments":["..."]},
     *  ...
     * ]</pre>
     * into a list of entries. Each entry's {@link CompilationDatabase.Entry#arguments}
     * is normalized into a token list, and its
     * {@link CompilationDatabase.Entry#absoluteFile} is resolved against
     * {@link CompilationDatabase.Entry#directory} when relative.
     */
    public static List<CompilationDatabase.Entry> loadFromJsonString(String json) throws JsonSyntaxException {
        CompilationDatabase.Entry[] arr;
        try {
            arr = GSON.fromJson(json, CompilationDatabase.Entry[].class);
        } catch (JsonSyntaxException ex) {
            throw new JsonSyntaxException("compile_commands.json is not a valid JSON array: " + ex.getMessage(), ex);
        }
        if (arr == null) {
            return Collections.emptyList();
        }
        List<CompilationDatabase.Entry> out = new ArrayList<>(arr.length);
        for (CompilationDatabase.Entry e : arr) {
            normalize(e);
            out.add(e);
        }
        return out;
    }

    // ---- per-entry normalization -----------------------------------------------

    /**
     * Combine the {@code arguments}/{@code command} representations into a single
     * token list, and resolve {@code file} against {@code directory} when
     * relative.
     */
    private static void normalize(CompilationDatabase.Entry e) {
        if (e.arguments == null || e.arguments.isEmpty()) {
            if (e.command == null || e.command.isBlank()) {
                throw new IllegalArgumentException(
                    "compile_commands entry must have either 'arguments' or 'command' (file=" + e.file + ")");
            }
            e.arguments = tokenizeCommand(e.command);
        }
        if (e.file == null) {
            throw new IllegalArgumentException("compile_commands entry is missing the 'file' field");
        }
        if (e.directory != null && !Path.of(e.file).isAbsolute()) {
            e.absoluteFile = Path.of(e.directory, e.file).normalize().toString();
        } else {
            e.absoluteFile = e.file;
        }
    }

    /**
     * Naive shell-style tokenization. Handles single/double quotes and
     * backslash escapes — broadly the rules clang's own
     * compilation-database readers obey, with one correction that
     * matters on Windows: a backslash only escapes whitespace, a quote
     * or another backslash.  Anything else keeps the backslash, so a
     * Windows path ({@code C:\src\main.c}) survives the round trip.
     * Treating every backslash as an escape — the strict POSIX rule —
     * turns {@code D:\work\src} into {@code D:worksrc}, which then
     * names a file that does not exist.
     *
     * <p>Intentionally not a full POSIX shell reimplementation; sufficiently
     * generous for typical compile_commands.json outputs.</p>
     */
    static List<String> tokenizeCommand(String cmd) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean inSingle = false, inDouble = false;
        for (int i = 0; i < cmd.length(); i++) {
            char c = cmd.charAt(i);
            if (!inSingle && c == '\\' && i + 1 < cmd.length()) {
                char next = cmd.charAt(i + 1);
                // Inside double quotes only `"`, `\`, `$` and a
                // backtick keep the escape meaning (POSIX); outside,
                // whitespace and the quote characters do.
                boolean escape = inDouble
                        ? (next == '"' || next == '\\' || next == '$' || next == '`')
                        : (Character.isWhitespace(next) || next == '"'
                                || next == '\'' || next == '\\');
                if (escape) {
                    cur.append(cmd.charAt(++i));
                    continue;
                }
                cur.append(c);
                continue;
            }
            if (c == '\'' && !inDouble) { inSingle = !inSingle; continue; }
            if (c == '"'  && !inSingle) { inDouble = !inDouble; continue; }
            if (Character.isWhitespace(c) && !inSingle && !inDouble) {
                if (cur.length() > 0) { out.add(cur.toString()); cur.setLength(0); }
                continue;
            }
            cur.append(c);
        }
        if (cur.length() > 0) out.add(cur.toString());
        return out;
    }

    // ---- entry -> ScannerInfo -------------------------------------------------

    /**
     * Convert one compile_commands entry into a CDT {@link IScannerInfo}.
     *
     * <p>This <em>does</em> read these flags from the entry's arguments:
     * <ul>
     *   <li>Macro definitions / undefinitions: {@code -D}, {@code -U},
     *       {@code -Wp,-D}, {@code -Wp,-U}</li>
     *   <li>Include paths: {@code -I}, {@code -iquote}, {@code -isystem},
     *       {@code -idirafter}, {@code -iframework}, {@code -F},
     *       {@code -isysroot}/{@code --sysroot}</li>
     *   <li>Forced includes: {@code -include}, {@code -imacros}</li>
     *   <li>Language standard: {@code -std=c++XX} →{@code __cplusplus}</li>
     * </ul>
     * This <em>does not</em> read flags whose effect requires running the
     * compiler: {@code -nostdinc}, {@code -nobuiltininc}, {@code -D__GNUC__=...}
     * etc. Those are caller responsibilities —feed them in via
     * {@code builtinExtra}.</p>
     *
     * @param entry        one entry from compile_commands.json
     * @param builtinExtra extra predefined symbols (typically the output of
     *                     {@code clang -dM -E -x c++ /dev/null -std=c++17});
     *                     may be {@code null}
     */
    public static IScannerInfo toScannerInfo(CompilationDatabase.Entry entry,
                                              Map<String, String> builtinExtra) {
        Map<String, String> defines = new HashMap<>();
        if (builtinExtra != null) {
            // User-supplied builtins win if they conflict with -D flags.
            defines.putAll(builtinExtra);
        }

        // Search-path buckets, kept in declaration order so CDT scans them in
        // the order a human would expect.
        LinkedHashSet<String> userPaths  = new LinkedHashSet<>();
        LinkedHashSet<String> systemPaths = new LinkedHashSet<>();
        LinkedHashSet<String> afterPaths = new LinkedHashSet<>();
        LinkedHashSet<String> frameworkPaths = new LinkedHashSet<>();
        LinkedHashSet<String> quotePaths = new LinkedHashSet<>();
        List<String> includeFiles = new ArrayList<>();

        String stdFlag = null;
        String sysroot = null;

        List<String> args = entry.arguments;
        for (int i = 0; i < args.size(); i++) {
            String arg = args.get(i);

            // -- macro define / undefine -----------------------------------------
            if (arg.equals("-D")) {
                if (i + 1 < args.size()) applyDefine(defines, args.get(++i), false);
                continue;
            }
            if (arg.equals("-U")) {
                if (i + 1 < args.size()) defines.remove(extractMacroName(args.get(++i)));
                continue;
            }
            if (arg.startsWith("-D"))   { applyDefine(defines, arg.substring(2), true);          continue; }
            if (arg.startsWith("-U"))   { defines.remove(extractMacroName(arg.substring(2)));    continue; }
            if (arg.startsWith("-Wp,")) {
                String inner = arg.substring("-Wp,".length());
                if (inner.startsWith("-D"))      applyDefine(defines, inner.substring(2), true);
                else if (inner.startsWith("-U")) defines.remove(extractMacroName(inner.substring(2)));
                continue;
            }

            // -- include paths --------------------------------------------------
            if (arg.equals("-I"))         { if (i + 1 < args.size()) userPaths.add(args.get(++i));       continue; }
            if (arg.startsWith("-I"))     { userPaths.add(arg.substring(2));                           continue; }
            if (arg.equals("-iquote"))    { if (i + 1 < args.size()) quotePaths.add(args.get(++i));    continue; }
            if (arg.startsWith("-iquote")){ quotePaths.add(arg.substring("-iquote".length()));         continue; }
            if (arg.equals("-isystem"))   { if (i + 1 < args.size()) systemPaths.add(args.get(++i));   continue; }
            if (arg.startsWith("-isystem")){ systemPaths.add(arg.substring("-isystem".length()));      continue; }
            if (arg.equals("-idirafter")) { if (i + 1 < args.size()) afterPaths.add(args.get(++i));    continue; }
            if (arg.startsWith("-idirafter")){ afterPaths.add(arg.substring("-idirafter".length()));   continue; }
            if (arg.equals("-iframework") || arg.equals("-F")) {
                if (i + 1 < args.size()) frameworkPaths.add(args.get(++i));
                continue;
            }
            if (arg.startsWith("-iframework")) { frameworkPaths.add(arg.substring("-iframework".length())); continue; }
            if (arg.startsWith("-F"))           { frameworkPaths.add(arg.substring(2));                     continue; }
            if (arg.startsWith("-isysroot"))    {
                sysroot = "-isysroot".length() == arg.length()
                        ? nextArgOrEmpty(args, ++i)
                        : arg.substring("-isysroot".length());
                continue;
            }
            if (arg.startsWith("--sysroot="))  { sysroot = arg.substring("--sysroot=".length()); continue; }
            if (arg.equals("--sysroot"))       { sysroot = nextArgOrEmpty(args, ++i);          continue; }

            // -- forced includes ------------------------------------------------
            if (arg.equals("-include"))  { if (i + 1 < args.size()) includeFiles.add(args.get(++i)); continue; }
            if (arg.startsWith("-include")){ includeFiles.add(arg.substring("-include".length()));     continue; }
            // -imacros: same as -include but only the macros are imported; CDT
            // treats it like an include for now (good enough for AST parsing).
            if (arg.equals("-imacros"))    { if (i + 1 < args.size()) includeFiles.add(args.get(++i)); continue; }

            // -- language standard ----------------------------------------------
            if (arg.startsWith("-std=")) {
                stdFlag = arg.substring("-std=".length());
                continue;
            }
        }

        // Translate -std=c++XX to __cplusplus unless the user gave an explicit -D.
        if (!defines.containsKey("__cplusplus")) {
            String cplusplus = translateStdToCplusplus(stdFlag);
            if (cplusplus != null) defines.put("__cplusplus", cplusplus);
        }

        // Resolve sysroot: relative include paths are joined to the sysroot.
        if (sysroot != null && sysroot.length() > 0) {
            applySysroot(userPaths,      sysroot);
            applySysroot(systemPaths,    sysroot);
            applySysroot(afterPaths,     sysroot);
            applySysroot(frameworkPaths, sysroot);
            applySysroot(quotePaths,     sysroot);
        }

        // Build the final ordered include list. CDT's scanner does not
        // differentiate user/system for search purposes (only for warnings),
        // but it uses ExtendedScannerInfo's split view when available.
        List<String> allOrdered = new ArrayList<>();
        // CDT's preprocessor resolves #include "..." in the TU's directory first
        // (handled outside the provider), then quote-paths, then user-paths,
        // then system-paths, then -idirafter paths.
        allOrdered.addAll(quotePaths);
        allOrdered.addAll(userPaths);
        allOrdered.addAll(systemPaths);
        allOrdered.addAll(afterPaths);
        allOrdered.addAll(frameworkPaths);
        String[] allArr = allOrdered.toArray(new String[0]);

        // Use IExtendedScannerInfo so callers that need finer control over
        // forced includes / system include paths (MBS, build-system integrators)
        // see them. The simple ScannerInfo + flat include-paths list still
        // works for the parser framework because IExtendedScannerInfo extends
        // IScannerInfo and getIncludePaths() carries the union.
        return new ExtendedScannerInfo(
            /* definedSymbols */ defines,
            /* includePaths   */ allArr,
            /* includeFiles   */ includeFiles.toArray(new String[0]),
            /* macroFiles     */ new String[0],
            /* localIncludePath */ new String[0]);
    }

    // ---- helpers ---------------------------------------------------------------

    private static String nextArgOrEmpty(List<String> args, int idx) {
        return (idx < args.size()) ? args.get(idx) : "";
    }

    private static void applyDefine(Map<String, String> defines, String def, boolean fromArg) {
        int eq = def.indexOf('=');
        if (eq < 0) {
            defines.put(def, "1");
        } else {
            defines.put(def.substring(0, eq), def.substring(eq + 1));
        }
        // 'fromArg' is unused now but reserved for future validation
        // (e.g. dropping bare '-D' that arrived at end of argv without a value).
        if (!fromArg && (def == null || def.isEmpty())) {
            // no-op
        }
    }

    private static String extractMacroName(String def) {
        int eq = def.indexOf('=');
        return (eq < 0) ? def : def.substring(0, eq);
    }

    /**
     * Translate {@code -std=c++XX} (and gnu/clang variants) into the canonical
     * {@code __cplusplus} long value. Returns null if the flag is absent or
     * unrecognised.
     */
    static String translateStdToCplusplus(String std) {
        if (std == null) return null;
        String s = std.toLowerCase(Locale.ROOT);
        switch (s) {
            case "c++98": case "c++03":
            case "gnu++98": case "gnu++03":
                return "199711L";
            case "c++11": case "c++0x":
            case "gnu++11": case "gnu++0x":
                return "201103L";
            case "c++14": case "c++1y":
            case "gnu++14": case "gnu++1y":
                return "201402L";
            case "c++17": case "c++1z":
            case "gnu++17": case "gnu++1z":
                return "201703L";
            case "c++20": case "c++2a":
            case "gnu++20": case "gnu++2a":
                return "202002L";
            case "c++23": case "c++2b":
            case "gnu++23": case "gnu++2b":
                return "202302L";
            case "c++26": case "c++2c":
            case "gnu++26": case "gnu++2c":
                return "202302L"; // C++26 not finalised; CDT doesn't know about 202602L yet
            default:
                return null;
        }
    }

    /** When a path is relative, prefix {@code sysroot}. Absolute paths stay. */
    private static void applySysroot(LinkedHashSet<String> paths, String sysroot) {
        if (sysroot == null || sysroot.isEmpty()) return;
        List<String> snapshot = new ArrayList<>(paths);
        paths.clear();
        for (String p : snapshot) {
            if (Path.of(p).isAbsolute()) {
                paths.add(p);
            } else {
                paths.add(Path.of(sysroot, p).normalize().toString());
            }
        }
    }
}
