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
package io.github.maijunsec.fathom.cdtparser.project;

import io.github.maijunsec.fathom.cdtparser.compiledb.BuiltinMacros;
import io.github.maijunsec.fathom.cdtparser.compiledb.CompilationDatabase;
import io.github.maijunsec.fathom.cdtparser.compiledb.CompilationDatabaseLoader;
import io.github.maijunsec.fathom.cdtparser.preprocess.MacroTextualExpander;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ForkJoinPool;
import java.util.concurrent.atomic.AtomicInteger;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.gnu.cpp.GPPLanguage;
import org.eclipse.cdt.core.model.ILanguage;
import org.eclipse.cdt.core.parser.DefaultLogService;
import org.eclipse.cdt.core.parser.ExtendedScannerInfo;
import org.eclipse.cdt.core.parser.FileContent;
import org.eclipse.cdt.core.parser.IncludeFileContentProvider;
import org.eclipse.cdt.core.parser.IScannerInfo;

/**
 * Unified, project-level C/C++ parser entry point for {@code cdt-parser-demo}.
 *
 * <p>Two operating modes, automatically selected from the input:</p>
 * <ul>
 *   <li><b>Folder mode</b> &mdash; {@link #parseFolder(Path, ParseOptions)}.
 *       Walks the directory, builds include paths from the header layout,
 *       force-includes the modeled system headers, then parses every
 *       discovered source file.</li>
 *   <li><b>Compile-database mode</b> &mdash;
 *       {@link #parseCompileDb(Path, ParseOptions)}. Loads the JSON, reads
 *       per-entry flags, and parses each entry the same way
 *       {@code compiledb.CompileDbParserExample} does, additionally
 *       force-including the modeled system headers.</li>
 * </ul>
 *
 * <p>The dispatch is in {@link #parse(Path, ParseOptions)} which decides
 * the mode from the input path: a directory →folder mode; a file with
 * basename {@code compile_commands.json} →compile-database mode.</p>
 *
 * <h2>Threading</h2>
 * When {@link ParseOptions#parallel()} is enabled, translation units are
 * parsed concurrently on a {@link ForkJoinPool} sized to
 * {@code Runtime.availableProcessors()}. Diagnostics are still
 * collected on a per-TU basis; the {@link ParseOptions.ProgressSink} is
 * thread-safe.
 *
 * <h2>Exception isolation</h2>
 * A failure in one TU (I/O, OOM, parser crash) never aborts the rest of
 * the run. The exception is captured in the corresponding
 * {@link ParseResult#exception} field; the overall summary still
 * reports counts and timings.
 *
 * <p>See <code>cdt-parser-demo/docs/project-parser-design.md</code> for
 * the full design rationale.</p>
 */
public final class CdtProjectParser {

    private CdtProjectParser() {}

    /**
     * R618: the {@code __cplusplus} value that CDT's own GNU C++ parser
     * reports.
     *
     * <p>Measured, not guessed: a probe that feeds the parser a chain of
     * {@code #if __cplusplus >= ...} / {@code #elif} branches and reads
     * back which declaration survived lands on the C++11 branch, so
     * CDT 9's legacy scanner sees {@code __cplusplus} as 201103L.  The
     * modelled headers and the textual preprocessor that merges them
     * into the translation unit have to use the same language, otherwise
     * the preprocessor picks the C-only branch of the model (which uses
     * the C keywords {@code _Atomic} / {@code _Complex}) and the GNU C++
     * parser rejects it.</p>
     */
    private static final String CDT_DEFAULT_CPLUSPLUS = "201103L";

    // ------------------------------------------------------------------
    // Auto-dispatch entry point
    // ------------------------------------------------------------------

    /**
     * Auto-detect mode from the input path and parse the project.
     *
     * <p>Decision table:</p>
     * <ul>
     *   <li>{@code null} or non-existent path →folder mode at
     *       {@code user.dir};</li>
     *   <li>Existing directory →folder mode at that directory;</li>
     *   <li>File whose name is {@code compile_commands.json}
     *       →compile-database mode;</li>
     *   <li>Otherwise →IllegalArgumentException.</li>
     * </ul>
     */
    public static ProjectSummary parse(Path input) throws IOException {
        return parse(input, ParseOptions.defaults());
    }

    public static ProjectSummary parse(Path input, ParseOptions options) throws IOException {
        Path resolved = resolveInput(input);
        if (Files.isDirectory(resolved)) {
            return parseFolder(resolved, options);
        }
        String name = resolved.getFileName().toString();
        if (name.equals("compile_commands.json") || name.equals("compile_commands.json.gz")) {
            return parseCompileDb(resolved, options);
        }
        throw new IllegalArgumentException(
            "Cannot auto-detect mode for input " + resolved
                + ". Expected a directory or a compile_commands.json file.");
    }

    private static Path resolveInput(Path input) {
        if (input == null) return Paths.get(System.getProperty("user.dir"));
        return input;
    }

    // ------------------------------------------------------------------
    // Folder mode
    // ------------------------------------------------------------------

    /** Folder mode with default options. */
    public static ProjectSummary parseFolder(Path folder) throws IOException {
        return parseFolder(folder, ParseOptions.defaults());
    }

    public static ProjectSummary parseFolder(Path folder, ParseOptions options) throws IOException {
        if (folder == null || !Files.isDirectory(folder)) {
            throw new IllegalArgumentException("parseFolder() requires a directory: " + folder);
        }
        Instant started = Instant.now();

        // 1. Discover source / header files on disk.
        FolderScanner.SourceFiles discovered = FolderScanner.scan(folder, options);

        // 2. Auto-discover include paths from the header layout.
        List<String> includePaths = HeaderSearchBuilder.buildIncludePaths(folder, discovered.headers);

        // 3. Extract build-system configuration (CMake + Makefile) if enabled.
        //    This adds include_directories() / add_definitions() / set(CMAKE_CXX_STANDARD)
        //    to the per-TU scanner info so user code can resolve headers correctly
        //    without a compile_commands.json.
        BuildConfig buildConfig = BuildConfigExtractor.extract(folder, options);
        includePaths = HeaderSearchBuilder.appendUserPaths(includePaths, buildConfig.flatIncludePaths());

        // 4. Layer user-supplied extras last (highest priority).
        includePaths = HeaderSearchBuilder.appendUserPaths(includePaths, options.extraIncludePaths());

        ParseOptions.ProgressSink sink = options.progressSink();
        sink.onProgress(0, discovered.sources.size(), "<scanning complete>");

        List<ParseResult> results = parseAllSources(
            discovered.sources, includePaths, options, buildConfig);

        return summarise(folder, ProjectSummary.Mode.FOLDER,
            discovered.sources.size(), results, started);
    }

    // ------------------------------------------------------------------
    // Compile-database mode
    // ------------------------------------------------------------------

    public static ProjectSummary parseCompileDb(Path compileDb) throws IOException {
        return parseCompileDb(compileDb, ParseOptions.defaults());
    }

    public static ProjectSummary parseCompileDb(Path compileDb, ParseOptions options)
            throws IOException {
        if (compileDb == null || !Files.isRegularFile(compileDb)) {
            throw new IllegalArgumentException(
                "parseCompileDb() requires an existing compile_commands.json: " + compileDb);
        }
        Instant started = Instant.now();

        List<CompilationDatabase.Entry> entries = CompilationDatabaseLoader.loadFromFile(compileDb);
        List<ParseResult> results = new ArrayList<>(entries.size());

        ParseOptions.ProgressSink sink = options.progressSink();
        AtomicInteger counter = new AtomicInteger();

        for (CompilationDatabase.Entry entry : entries) {
            results.add(parseEntry(entry, options));
            sink.onProgress(counter.incrementAndGet(), entries.size(),
                String.valueOf(entry.absoluteFile));
        }

        return summarise(compileDb, ProjectSummary.Mode.COMPILE_DB,
            entries.size(), results, started);
    }

    // ------------------------------------------------------------------
    // Per-TU parse plumbing (folder mode)
    // ------------------------------------------------------------------

    private static List<ParseResult> parseAllSources(List<Path> sources,
                                                     List<String> includePaths,
                                                     ParseOptions options,
                                                     BuildConfig buildConfig) {
        if (sources.isEmpty()) return Collections.emptyList();
        ParseOptions.ProgressSink sink = options.progressSink();
        int total = sources.size();
        if (!options.parallel() || total < 2) {
            List<ParseResult> out = new ArrayList<>(total);
            AtomicInteger counter = new AtomicInteger();
            for (Path src : sources) {
                out.add(parseOneSource(src, includePaths, options, buildConfig));
                sink.onProgress(counter.incrementAndGet(), total, src.toString());
            }
            return out;
        }
        // Parallel: ForkJoinPool.
        ForkJoinPool pool = new ForkJoinPool(
            Math.max(1, Runtime.getRuntime().availableProcessors()));
        ConcurrentLinkedQueue<ParseResult> out = new ConcurrentLinkedQueue<>();
        AtomicInteger counter = new AtomicInteger();
        try {
            pool.submit(() -> sources.parallelStream().forEach(src -> {
                ParseResult r = parseOneSource(src, includePaths, options, buildConfig);
                out.add(r);
                sink.onProgress(counter.incrementAndGet(), total, src.toString());
            })).get();
        } catch (Exception ex) {
            // Worst-case fallback: record one EXCEPTION result and let caller see it.
            out.add(new ParseResult(
                Paths.get("<parallel-pool>"),
                ParseResult.Status.EXCEPTION,
                null, Collections.emptyList(), ex, 0L));
        } finally {
            pool.shutdown();
        }
        List<ParseResult> sorted = new ArrayList<>(out);
        // Preserve input order for stable output.
        sorted.sort((a, b) -> a.sourceFile.compareTo(b.sourceFile));
        return sorted;
    }

    /** Parse a single source file with the prebuilt include path list. */
    private static ParseResult parseOneSource(Path source,
                                              List<String> includePaths,
                                              ParseOptions options,
                                              BuildConfig buildConfig) {
        long t0 = System.nanoTime();
        try {
            String srcText = stripUtf8Bom(Files.readString(source));
            String withHeaders = maybePrependModeledHeaders(srcText, options);
            // R87C: optionally resolve top-level #include lines
            // textually before macro expansion. When enabled, project
            // headers (relative to the source file's directory) and
            // any include-path-listed header is inlined. Angle
            // includes that don't resolve fall back to the
            // SystemHeadersModel stub. Default OFF — the R86 flow
            // (force-include SystemHeadersModel only) is preserved.
            if (options.useTextualIncludeExpansion()) {
                String stdlibStub = SystemHeadersModel.generate(options.languageStandard());
                withHeaders = new HeaderInclusionExpander(
                        includePaths, stdlibStub).expand(withHeaders, source.getParent());
            }
            IScannerInfo scannerInfo = buildScannerInfo(
                includePaths, options, buildConfig, /* entry */ null);
            // R86: pre-expand macros from the source's #define lines
            // AND from the scannerInfo's defined-symbols map. CDT's
            // in-memory preprocessor is unreliable for function-like
            // macros, so we expand them ourselves before CDT sees the
            // source. This avoids the SQR(5) -> "unparsed identifier"
            // problem that was reported in R85.
            String preExpanded = new MacroTextualExpander()
                    .expand(withHeaders, scannerInfo.getDefinedSymbols())
                    .source();
            char[] body = preExpanded.toCharArray();
            FileContent code = FileContent.create(source.toString(), body);

            IncludeFileContentProvider includeProvider =
                IncludeFileContentProvider.getEmptyFilesProvider();

            IASTTranslationUnit tu = GPPLanguage.getDefault().getASTTranslationUnit(
                code, scannerInfo, includeProvider,
                /* index   */ null,
                /* options */ ILanguage.OPTION_IS_SOURCE_UNIT,
                /* log     */ new DefaultLogService());

            long nanos = System.nanoTime() - t0;
            List<ParseResult.Diagnostic> diags = ParseResult.collect(tu);
            ParseResult.Status status = classify(tu, diags);
            return new ParseResult(source, status, tu, diags, null, nanos);
        } catch (Throwable ex) {
            long nanos = System.nanoTime() - t0;
            return new ParseResult(source, ParseResult.Status.EXCEPTION,
                null, Collections.emptyList(), ex, nanos);
        }
    }

    /** Parse one compile-commands entry. */
    private static ParseResult parseEntry(CompilationDatabase.Entry entry,
                                          ParseOptions options) {
        long t0 = System.nanoTime();
        try {
            if (entry.absoluteFile == null || !Files.exists(Paths.get(entry.absoluteFile))) {
                throw new IOException("Entry source file does not exist: " + entry.absoluteFile);
            }
            Path file = Paths.get(entry.absoluteFile);
            String srcText = stripUtf8Bom(Files.readString(file));
            String withHeaders = maybePrependModeledHeaders(srcText, options);

            // Start with the entry's own scanner info (defines + -I paths),
            // then layer modeled-system-headers and extra options on top.
            IScannerInfo baseInfo = CompilationDatabaseLoader.toScannerInfo(
                entry, BuiltinMacros.forClang(16, 0, "c++17"));
            IScannerInfo scannerInfo = augmentScannerInfo(baseInfo, options, /*buildConfig*/ null);
            // R86: pre-expand macros from the source's #define lines
            // AND from the scannerInfo's defined-symbols map. CDT's
            // in-memory preprocessor is unreliable for function-like
            // macros, so we expand them ourselves first.
            String preExpanded = new MacroTextualExpander()
                    .expand(withHeaders, scannerInfo.getDefinedSymbols())
                    .source();
            char[] body = preExpanded.toCharArray();
            FileContent code = FileContent.create(file.toString(), body);

            IncludeFileContentProvider includeProvider =
                IncludeFileContentProvider.getEmptyFilesProvider();

            IASTTranslationUnit tu = GPPLanguage.getDefault().getASTTranslationUnit(
                code, scannerInfo, includeProvider,
                /* index   */ null,
                /* options */ ILanguage.OPTION_IS_SOURCE_UNIT,
                /* log     */ new DefaultLogService());

            long nanos = System.nanoTime() - t0;
            List<ParseResult.Diagnostic> diags = ParseResult.collect(tu);
            ParseResult.Status status = classify(tu, diags);
            return new ParseResult(file, status, tu, diags, null, nanos);
        } catch (Throwable ex) {
            long nanos = System.nanoTime() - t0;
            Path src = entry.absoluteFile != null
                ? Paths.get(entry.absoluteFile) : Paths.get("<unknown-entry>");
            return new ParseResult(src, ParseResult.Status.EXCEPTION,
                null, Collections.emptyList(), ex, nanos);
        }
    }

    /**
     * Strip a UTF-8 byte-order-mark from the start of a string, if present.
     * CDT's scanner chokes on the BOM with "Bad character sequence
     * encountered: ?" —annoying because some editors (notably the
     * Windows shell's {@code Out-File -Encoding utf8}) emit one by default.
     */
    private static String stripUtf8Bom(String s) {
        if (s != null && !s.isEmpty() && s.charAt(0) == '\uFEFF') {
            return s.substring(1);
        }
        return s;
    }

    /**
     * Prepend the modeled system headers content to the user's source so
     * that all stdlib / POSIX / Win32 symbols are in scope <em>before</em>
     * the TU's first preprocessor directive.
     *
     * <p>This is a workaround for the
     * {@link IncludeFileContentProvider#getSavedFilesProvider()} workspace
     * crash that would otherwise prevent force-include via
     * {@code ExtendedScannerInfo.getIncludeFiles()} from working in a
     * standalone (no-OSGi) environment. The trade-offs are:</p>
     * <ul>
     *   <li>✓All modeled symbols ({@code std::cout}, {@code size_t},
     *       {@code FILE}, ...) are in scope;</li>
     *   <li>✓User's own headers (resolved via the {@code -I} search
     *       paths by {@code findInclusion}) continue to work;</li>
     *   <li>✓Standard includes ({@code <stdio.h>}, {@code <vector>}, ...)
     *       produce an "Unresolved inclusion" diagnostic but no exception;</li>
     *   <li>⚕The source file's reported line numbers are off by
     *       {@code modeledHeadersLineCount}; callers using the AST for
     *       line-based findings should subtract that offset.</li>
     * </ul>
     */
    private static String maybePrependModeledHeaders(String source, ParseOptions options) {
        if (!options.useModeledSystemHeaders()) return source;
        String headers = SystemHeadersModel.generate(options.languageStandard());
        return headers + "\n" + source;
    }

    // (No custom ICodeReaderFactory —see project-parser-design.md §3.5.
    //  CDT 8.4's IncludeFileContentProvider.adapt(...) requires an
    //  internal AbstractCodeReaderFactory subclass, so we instead bypass
    //  the force-include hook entirely and prepend the modeled headers.)

    // ------------------------------------------------------------------
    // ScannerInfo construction
    // ------------------------------------------------------------------

    /**
     * Build an {@link ExtendedScannerInfo} combining:
     * <ol>
     *   <li>Built-in macros from {@link BuiltinMacros#forClang(int, int, String)};</li>
     *   <li>User-supplied extra defines;</li>
     *   <li>Build-config defines (from CMake / Makefile extraction) when
     *       {@code buildConfig != null};</li>
     *   <li>The {@code __cplusplus} long value implied by
     *       {@code options.languageStandard()} <em>or</em> the language
     *       standard declared in the build config (whichever wins).</li>
     *   <li>The pre-discovered include paths (folder mode) or the entry's
     *       own paths (compile-db mode);</li>
     *   <li>The modeled-system-headers temp file, force-included, when
     *       {@link ParseOptions#useModeledSystemHeaders()} is true.</li>
     * </ol>
     */
    private static IScannerInfo buildScannerInfo(List<String> includePaths,
                                                 ParseOptions options,
                                                 BuildConfig buildConfig,
                                                 CompilationDatabase.Entry entry) {
        Map<String, String> defines = new HashMap<>(
            BuiltinMacros.forClang(16, 0, options.languageStandard()));
        defines.putAll(options.extraDefines());
        // R613: CDT 9's legacy scanner is the GNU C++ parser — it has no
        // language id and parses every file as C++, so `wchar_t` is a
        // keyword there even for a .c file.  The modelled system headers
        // would then typedef a keyword, which is a syntax error, and every
        // CDT parse of every C file was reported as SYNTAX_ERROR.  Telling
        // the model to leave `wchar_t` alone fixes it: in C++ the
        // built-in type is exactly what the code wants.
        defines.put("FATHOM_MODELLED_SKIP_WCHAR_T", "1");

        // Merge build-config defines on top so they win over BuiltinMacros
        // when both define the same symbol (rare but possible).
        String effectiveLanguageStandard = options.languageStandard();
        if (buildConfig != null) {
            defines.putAll(buildConfig.defines());
            if (buildConfig.languageStandard() != null) {
                effectiveLanguageStandard = buildConfig.languageStandard();
            }
        }

        // Map languageStandard →__cplusplus unless the user explicitly defined it.
        if (!defines.containsKey("__cplusplus")) {
            if (effectiveLanguageStandard != null && !effectiveLanguageStandard.isEmpty()) {
                String cpp = translateStdToCplusplus(effectiveLanguageStandard);
                if (cpp != null) defines.put("__cplusplus", cpp);
            }
        }
        // R618: CDT 9's legacy scanner is the GNU C++ parser — it parses
        // every translation unit as C++, whatever its extension, and it
        // reports __cplusplus == 201103L (measured: a probe that asks the
        // parser which branch of a `#if __cplusplus >= ...` chain it
        // takes lands on the C++11 one).
        //
        // The textual preprocessor that merges the modelled headers into
        // the translation unit has to agree with the parser.  While
        // __cplusplus was undefined it selected the *C-only* branch of the
        // model, and that branch uses the C keywords `_Atomic` and
        // `_Complex` — which the GNU C++ parser rejects, so every CDT
        // parse of every file was reported as SYNTAX_ERROR.
        if (!defines.containsKey("__cplusplus")) {
            defines.put("__cplusplus", CDT_DEFAULT_CPLUSPLUS);
        }
        // R618: the model expresses its C++ standard-level gates as the
        // PRESENCE of FATHOM_MODELLED_CXX11/14/17/20, because the textual
        // preprocessor understands neither macro values nor relational
        // operators.  CDT's legacy parser cannot parse constexpr /
        // decltype / noexcept / variadic templates, so the model has to
        // stay on its C++98 subset - measuring the merged text with the
        // C++11 sections included produced 50 "Missing ;" errors.
        defines.put("FATHOM_MODELLED_CAPS_EXPLICIT", "1");

        String[] includeFiles;
        if (options.useModeledSystemHeaders()) {
            try {
                Path modelled = SystemHeadersModel.materialize(options.languageStandard());
                includeFiles = new String[] { modelled.toString() };
            } catch (IOException ex) {
                throw new RuntimeException(
                    "Failed to materialize modeled system headers", ex);
            }
        } else {
            includeFiles = new String[0];
        }

        return new ExtendedScannerInfo(
            defines,
            includePaths.toArray(new String[0]),
            includeFiles,
            /* macroFiles       */ new String[0],
            /* localIncludePath */ new String[0]);
    }

    /**
     * Take an existing scanner info (typically the one returned by
     * {@link CompilationDatabaseLoader#toScannerInfo}) and layer the
     * modeled-system-headers / extra defines / extra -I paths on top.
     */
    private static IScannerInfo augmentScannerInfo(IScannerInfo base,
                                                  ParseOptions options,
                                                  BuildConfig buildConfig) {
        Map<String, String> defines = new HashMap<>(base.getDefinedSymbols());
        defines.putAll(options.extraDefines());
        if (buildConfig != null) defines.putAll(buildConfig.defines());
        // R618: same as buildScannerInfo — the model has to stay on the
        // C++98 subset because CDT's legacy parser cannot parse C++11.
        defines.put("FATHOM_MODELLED_CAPS_EXPLICIT", "1");
        if (!defines.containsKey("__cplusplus")) {
            defines.put("__cplusplus", CDT_DEFAULT_CPLUSPLUS);
        }

        List<String> paths = new ArrayList<>();
        for (String p : base.getIncludePaths()) paths.add(p);
        paths = HeaderSearchBuilder.appendUserPaths(paths, options.extraIncludePaths());
        if (buildConfig != null) {
            paths = HeaderSearchBuilder.appendUserPaths(paths, buildConfig.flatIncludePaths());
        }

        String[] includeFiles;
        if (options.useModeledSystemHeaders()) {
            try {
                Path modelled = SystemHeadersModel.materialize(options.languageStandard());
                includeFiles = new String[] { modelled.toString() };
            } catch (IOException ex) {
                throw new RuntimeException(
                    "Failed to materialize modeled system headers", ex);
            }
        } else {
            includeFiles = new String[0];
        }

        return new ExtendedScannerInfo(
            defines,
            paths.toArray(new String[0]),
            includeFiles,
            /* macroFiles       */ new String[0],
            /* localIncludePath */ new String[0]);
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static ParseResult.Status classify(IASTTranslationUnit tu,
                                               List<ParseResult.Diagnostic> diagnostics) {
        boolean anyPreproc = false;
        boolean anyNode = false;
        for (ParseResult.Diagnostic d : diagnostics) {
            if (d.kind == ParseResult.Diagnostic.Kind.PREPROCESSOR) anyPreproc = true;
            if (d.kind == ParseResult.Diagnostic.Kind.NODE)         anyNode    = true;
        }
        if (anyNode) return ParseResult.Status.SYNTAX_ERROR;
        if (anyPreproc) return ParseResult.Status.UNRESOLVED_INCLUDES;
        return ParseResult.Status.OK;
    }

    private static ProjectSummary summarise(Path root,
                                             ProjectSummary.Mode mode,
                                             int totalFiles,
                                             List<ParseResult> results,
                                             Instant started) {
        Map<ParseResult.Status, Integer> byStatus = new EnumMap<>(ParseResult.Status.class);
        Map<ParseResult.Diagnostic.Kind, Integer> byKind = new EnumMap<>(ParseResult.Diagnostic.Kind.class);
        int totalDiags = 0;
        for (ParseResult r : results) {
            byStatus.merge(r.status, 1, Integer::sum);
            for (ParseResult.Diagnostic d : r.diagnostics) {
                byKind.merge(d.kind, 1, Integer::sum);
                totalDiags++;
            }
        }
        return new ProjectSummary(
            root, mode, totalFiles, byStatus, totalDiags, byKind,
            Duration.between(started, Instant.now()), results);
    }

    /**
     * Local copy of {@code CompilationDatabaseLoader.translateStdToCplusplus}
     * (which is package-private). Translates {@code c++XX} / {@code gnu++XX}
     * flags into the canonical {@code __cplusplus} long value.
     */
    private static String translateStdToCplusplus(String std) {
        if (std == null) return null;
        String s = std.toLowerCase(java.util.Locale.ROOT);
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
            default:
                return null;
        }
    }
}