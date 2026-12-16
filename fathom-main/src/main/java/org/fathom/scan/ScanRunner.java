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
package org.fathom.scan;

import java.io.PrintStream;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import org.fathom.cdtparser.project.CdtProjectParser;
import org.fathom.cdtparser.project.ParseOptions;
import org.fathom.cdtparser.project.ParseResult;
import org.fathom.cdtparser.project.ProjectSummary;
import org.fathom.dfa.analyze.AnalysisEngine;
import org.fathom.dfa.analyze.Checker;
import org.fathom.dfa.analyze.CheckerContext;
import org.fathom.dfa.analyze.CheckerRegistry;
import org.fathom.dfa.cg.AllocationDispatchResolver;
import org.fathom.dfa.cg.ChaCallTargetResolver;
import org.fathom.dfa.cg.ClassHierarchyIndex;
import org.fathom.dfa.cg.GlobalCallGraph;
import org.fathom.dfa.cg.GlobalCallGraphBuilder;
import org.fathom.dfa.rule.RuleDef;
import org.fathom.dfa.rule.RuleId;
import org.fathom.dfa.rule.RuleRegistry;
import org.fathom.dfa.solver.SymbolicInterpreter;
import org.fathom.dfa.store.DiskBackedGlobalTACStore;
import org.fathom.dfa.store.GlobalTACStore;
import org.fathom.dfa.store.InMemoryGlobalTACStore;
import org.fathom.dfa.store.TUCatalogEntry;
import org.fathom.scan.cache.TacCache;
import org.fathom.scan.output.NdjsonEmitter;
import org.fathom.scan.output.OutputBackend;
import org.fathom.scan.output.SarifEmitter;
import org.fathom.tac.ir.TacProgram;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.translate.TacBuilder;

/**
 * Top-level orchestrator. Drives a full scan from
 * {@link ScanConfig} to NDJSON / aggregate-JSON output.
 *
 * <h2>Pipeline stages</h2>
 * <ol>
 *   <li><b>Parse</b> &mdash; {@link CdtProjectParser} parses
 *       every translation unit in the input. The
 *       parser itself is already parallel
 *       ({@code ParseOptions.parallel()}).</li>
 *   <li><b>TAC build + cache</b> &mdash; for every
 *       translation unit, either look up the cached TAC
 *       program (by source-hash) or build it fresh. The
 *       per-TU build runs in parallel on a worker pool.</li>
 *   <li><b>DFA analysis</b> &mdash; instantiate the
 *       enabled checkers, build the cross-TU call graph,
 *       run the {@link AnalysisEngine} on the assembled
 *       {@link GlobalTACStore}.</li>
 *   <li><b>Emit</b> &mdash; stream findings through the
 *       {@link NdjsonEmitter} as they emerge.</li>
 * </ol>
 *
 * <h2>Parallelism</h2>
 * <p>Three knobs:</p>
 * <ul>
 *   <li>{@link ParseOptions#parallel()} &mdash; AST parse
 *       concurrency (ForkJoinPool sized to
 *       {@code availableProcessors}).</li>
 *   <li>{@link ScanConfig#parallelism()} &mdash; TAC build
 *       and per-TU emit concurrency.</li>
 *   <li>The DFA engine itself is currently single-threaded
 *       (it walks functions in RPO order, which is hard
 *       to parallelize without breaking the cross-function
 *       summary model). R113+ would parallelize per-function
 *       check-state / check-declaration.</li>
 * </ul>
 */
public final class ScanRunner {

    private final ScanConfig cfg;
    private final PrintStream log;

    /**
     * R265: what this scan did and did not do.
     *
     * <p>It travels with the report. A report with no findings and no
     * completeness record says "this code is clean", which is only
     * safe when the analysis really did look at everything.</p>
     */
    private final org.fathom.reporter.ScanCompleteness completeness =
            org.fathom.reporter.ScanCompleteness.allComplete();

    public ScanRunner(ScanConfig cfg) { this(cfg, System.out); }
    public ScanRunner(ScanConfig cfg, PrintStream log) {
        this.cfg = Objects.requireNonNull(cfg, "cfg");
        this.log = Objects.requireNonNull(log, "log");
    }

    public int run() throws java.io.IOException {
        long started = System.currentTimeMillis();
        // R307: the rules are resolved before the log, because the log
        // says how many rules run - and "the registry holds N rules"
        // is not the same statement once a standard replaces some of
        // them with others.
        CheckerRegistry baseRegistry = buildCheckerRegistry();
        CheckerRegistry registry = applyStandards(baseRegistry);
        java.util.Set<RuleId> active = activeRuleIds(baseRegistry);
        if (cfg.logProgress()) {
            log.println("[fathom-scan] input  = " + cfg.input().toAbsolutePath());
            log.println("[fathom-scan] rules  = "
                    + (cfg.enabledRuleIds() == null
                            ? active.size() + " (all)"
                            : cfg.enabledRuleIds().size() + " (selected)"));
            log.println("[fathom-scan] cache  = "
                    + (cfg.cacheDir() == null ? "off" : cfg.cacheDir()));
            log.println("[fathom-scan] output = "
                    + (cfg.outputPath() == null ? "<stdout>" : cfg.outputPath()));
            log.println("[fathom-scan] parallelism = " + cfg.parallelism());
        }

        // ───── 1. Parse ─────
        ParseOptions popts = parseOptions();
        // Single-file mode: synthesize a tiny compile_commands.json
        // that points at the file, then delegate to the regular
        // compile-db parser. This keeps the rest of the pipeline
        // (per-TU parallelism, cache, ...) uniform.
        Path parsedInput = cfg.input();
        java.nio.file.Path synthesizedDb = null;
        java.nio.file.Path scratchDir = null;
        if (java.nio.file.Files.isRegularFile(parsedInput)
                && !parsedInput.getFileName().toString().equals("compile_commands.json")) {
            try {
                // Use a known-good basename so CdtProjectParser
                // routes us to compile-db mode. CdtProjectParser
                // also accepts .gz, but plain .json is fine here.
                scratchDir = java.nio.file.Files.createTempDirectory("fathom-scan-");
                synthesizedDb = scratchDir.resolve("compile_commands.json");
                String content = "[\n"
                        + "  {\n"
                        + "    \"directory\": \"" + escapeJson(
                                parsedInput.getParent().toAbsolutePath().toString()) + "\",\n"
                        + "    \"command\": \"cc -c " + escapeJson(
                                parsedInput.getFileName().toString()) + "\",\n"
                        + "    \"file\": \"" + escapeJson(
                                parsedInput.toAbsolutePath().toString()) + "\"\n"
                        + "  }\n"
                        + "]\n";
                java.nio.file.Files.writeString(synthesizedDb, content);
                parsedInput = synthesizedDb;
            } catch (java.io.IOException ex) {
                log.println("[fathom-scan] cannot synthesize compile-db: " + ex);
                return 2;
            }
        }
        // ───── 1b. Backend-specific parse + TAC sources ─────
        //
        // R608: the TAC generation backend is selectable. Both
        // backends end up in the same {@link TacSource} list, so
        // everything downstream (cache, call graph, DFA, reporting)
        // is backend-agnostic.
        java.util.List<TacSource> sources = new java.util.ArrayList<>();
        if (cfg.frontend() == ScanConfig.Frontend.CLANG) {
            List<org.fathom.clang.parse.ClangParseResult> clangResults;
            try {
                // The database has to be in clang's spelling: libclang
                // understands clang options, and the build's compiler
                // does not use them.  The conversion is the capture
                // tool's job -- it has the switch table that knows
                // which options change the meaning of a translation
                // unit -- so the database goes through it before it is
                // read.
                org.fathom.clang.parse.CommandCaptureTool tool =
                        cfg.ccap() == null ? null
                                : org.fathom.clang.parse.CommandCaptureTool.at(cfg.ccap());
                Path clangDb = org.fathom.clang.parse.ClangProjectParser
                        .prepareDatabase(parsedInput, tool, scratchDir);
                org.fathom.clang.parse.ClangParseOptions copts =
                        new org.fathom.clang.parse.ClangParseOptions(
                                cfg.macros(), cfg.includePaths(),
                                cfg.languageStandard(), cfg.parallelism(),
                                cfg.useBuiltinHeaders(), cfg.target());
                clangResults = org.fathom.clang.parse.ClangProjectParser
                        .parse(clangDb, copts);
            } catch (java.io.IOException | RuntimeException ex) {
                log.println("[fathom-scan] clang parse failed: " + ex);
                completeness.note("the clang parse stage failed: " + ex);
                if (synthesizedDb != null) {
                    try { java.nio.file.Files.deleteIfExists(synthesizedDb); }
                    catch (java.io.IOException ignored) {}
                }
                return 2;
            }
            if (cfg.logProgress()) {
                long withAst = clangResults.stream()
                        .filter(r -> r.translationUnit() != null).count();
                log.println("[fathom-scan] clang parsed " + clangResults.size()
                        + " TUs (" + withAst + " with AST)");
            }
            long clangUnparsed = clangResults.stream()
                    .filter(r -> r.translationUnit() == null).count();
            if (clangUnparsed > 0) {
                completeness.note("translation units that could not be parsed", clangUnparsed);
            }
            for (org.fathom.clang.parse.ClangParseResult r : clangResults) {
                if (r.translationUnit() != null) {
                    sources.add(new ClangTacSource(r));
                }
            }
            if (cfg.changedSince() != null) {
                sources = filterChangedSources(sources, cfg.changedSince());
            }
        } else {
            ProjectSummary summary;
            try {
                summary = CdtProjectParser.parse(parsedInput, popts);
            } catch (RuntimeException ex) {
                log.println("[fathom-scan] parse failed: " + ex);
                if (synthesizedDb != null) {
                    try { java.nio.file.Files.deleteIfExists(synthesizedDb); }
                    catch (java.io.IOException ignored) {}
                }
                return 2;
            }
            if (cfg.logProgress()) {
                log.println("[fathom-scan] parsed " + summary.results.size()
                        + " TUs ("
                        + summary.results.stream()
                                .filter(r -> r.translationUnit != null).count()
                        + " with AST)");
            }
            // R123: diff filter (--changed-since). Computed here so
            // the rest of the pipeline (TAC stage, DFA) only sees
            // the changed TUs. The summary is rebuilt to preserve
            // the unmodifiable contract.
            if (cfg.changedSince() != null) {
                summary = applyDiffFilter(summary, cfg.changedSince());
            }
            for (ParseResult r : summary.results) {
                if (r.translationUnit != null) {
                    sources.add(new CdtTacSource(r));
                }
            }
            long unparsed = summary.results.stream()
                    .filter(r -> r.translationUnit == null).count();
            if (unparsed > 0) {
                completeness.note("translation units that could not be parsed", unparsed);
            }
        }

        // ───── 2. TAC build (parallel, with cache) ─────
        TacCache cache = cfg.cacheDir() == null
                ? null
                : new TacCache(cfg.cacheDir());
        // We keep the TAC store in memory when no cache
        // dir is given (single-shot run); otherwise a
        // disk-backed store keyed off the cache dir.
        GlobalTACStore store = cache == null
                ? new InMemoryGlobalTACStore()
                : new DiskBackedGlobalTACStore(cache.dir());
        try (store) {
            ExecutorService tacPool = Executors.newFixedThreadPool(
                    cfg.parallelism(),
                    r -> {
                        Thread t = new Thread(r, "fathom-tac");
                        t.setDaemon(true);
                        return t;
                    });
            try {
                runTacStage(sources, cache, store, tacPool);
            } finally {
                tacPool.shutdown();
                try { tacPool.awaitTermination(1, TimeUnit.HOURS); }
                catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                }
            }
            if (cache != null && cfg.logProgress()) {
                log.println("[fathom-scan] tac cache: hits=" + cache.hits()
                        + " misses=" + cache.misses()
                        + " writes=" + cache.writes());
            }
            // R265: the TAC records a construct it could not model as
            // a "degraded:" comment. Those comments were, until now,
            // invisible outside the IR - so a file whose shape the
            // analysis does not model looked exactly like a clean
            // file. Count them and say so.
            collectDegradations(store);

            // ───── 3. Build cross-TU call graph + DFA analysis ─────
            GlobalCallGraphBuilder cgBuilder = new GlobalCallGraphBuilder(store);
            if (cfg.chaDispatch()) {
                // R261: resolve a member call to the definition in
                // the static type of its receiver, keep the overrides
                // below that type as candidates, and let the analysis
                // reach them. Off by default; see
                // docs/R261-CHA-DISPATCH-2026-12-09.md.
                ClassHierarchyIndex hierarchy = ClassHierarchyIndex.of(store);
                cgBuilder.withTargetResolver(new ChaCallTargetResolver(
                                hierarchy,
                                ChaCallTargetResolver.indexMembers(store, hierarchy)))
                        .withCandidateEdges(true);
            } else if (cfg.memberDispatch()) {
                // R262: resolve a member call to the definition in the
                // class its receiver was allocated as - the class the
                // program actually runs - and fall back to the class
                // hierarchy when the allocation says nothing. Off by
                // default; see
                // docs/R262-MEMBER-DISPATCH-2026-12-09.md.
                ClassHierarchyIndex hierarchy = ClassHierarchyIndex.of(store);
                java.util.Map<String, java.util.List<ChaCallTargetResolver.MemberMethod>>
                        members = ChaCallTargetResolver.indexMembers(store, hierarchy);
                cgBuilder.withTargetResolver(new AllocationDispatchResolver(
                                store, hierarchy, members,
                                new ChaCallTargetResolver(hierarchy, members)));
            }
            GlobalCallGraph cg = cgBuilder.build();
            if (cfg.logProgress()) {
                log.println("[fathom-scan] call graph: " + cg.allFunctions().size()
                        + " functions, "
                        + cg.edgeCount() + " edges, "
                        + cg.entryPoints().size() + " entry points");
            }
            org.fathom.reporter.FindingReporter reporter =
                    new org.fathom.reporter.FindingReporter();
            // R171a: pass dfaParallelism to the engine. <= 1 keeps the
            // pre-R171 sequential RPO walk (preserves determinism and
            // all existing test expectations). > 1 enables the
            // Kahn-style worklist over the call graph.
            // R171b: also pass bbParallelism. <= 1 keeps the per-instruction
            // checker dispatch sequential (pre-R171b behaviour). > 1 fans
            // out the per-instruction loops across a shared ForkJoinPool.
            // R171c: also pass solverParallelism. <= 1 keeps the solver
            // post-pass sequential (pre-R171c). > 1 fans out the Z3
            // verification across a dedicated ForkJoinPool. Each worker
            // holds its own Z3 Context via Z3Solver.withContext's
            // ThreadLocal; findings are still emitted in original order.
            // The engine is AutoCloseable; we use try-with-resources to
            // ensure both ForkJoinPools are shut down even on engine crashes.
            try (AnalysisEngine engine = new AnalysisEngine(store, registry,
                    reporter, new SymbolicInterpreter(),
                    org.fathom.dfa.context.AnalysisConfig.builder()
                            .k(cfg.contextK())
                            .build(),
                    cg, cfg.dfaParallelism(), cfg.bbParallelism(),
                    cfg.solverParallelism())) {
                // R172e+1: opt-in for the path-verdict cache. The
                // default is disabled; pass --path-cache on the
                // CLI to enable. Used for big codebases with many
                // recurring (sinkVar, path conditions) patterns
                // (e.g. curl). On small codebases (zlib) the
                // cache adds 30-40% overhead with 0 hits, so the
                // default is off.
                SymbolicInterpreter si = engine.symbolicInterpreterForCacheControl();
                if (si != null) si.setPathVerdictCacheEnabled(cfg.pathVerdictCache());
                if (cfg.logProgress()) {
                    log.println("[fathom-scan] path-verdict cache = "
                            + (cfg.pathVerdictCache() ? "enabled (--path-cache)" : "disabled (default)"));
                }
                // R188a: enable reverse-validate post-pass. Wired
                // here alongside the path-verdict cache so the two
                // path-pruning controls are configured next to each
                // other.
                engine.setReverseValidateEnabled(cfg.reverseValidate());
                if (cfg.logProgress()) {
                    log.println("[fathom-scan] reverse-validate post-pass = "
                            + (cfg.reverseValidate() ? "enabled (--reverse-validate)" : "disabled (default)"));
                }
                // R191: per-function DFA progress log. Off by default.
                engine.setDfaProgressEnabled(cfg.dfaProgress());
                // R203: top-N slowest functions report. Only
                // meaningful when --dfa-progress is on; setting
                // topN alone has no effect.
                engine.setDfaProgressTopN(cfg.dfaProgressTopN());
                if (cfg.logProgress()) {
                    log.println("[fathom-scan] dfa progress log = "
                            + (cfg.dfaProgress() ? "enabled (--dfa-progress)" : "disabled (default)"));
                    if (cfg.dfaProgress() && cfg.dfaProgressTopN() > 0) {
                        log.println("[fathom-scan] dfa top-N slowest report = "
                                + cfg.dfaProgressTopN());
                    }
                }
                if (cfg.logProgress()) {
                    log.println("[fathom-scan] dfa parallelism = " + cfg.dfaParallelism()
                            + (cfg.dfaParallelism() > 1
                                ? " (worklist; sequential fallback for cycles)"
                                : " (sequential RPO walk)"));
                    log.println("[fathom-scan] bb parallelism = " + cfg.bbParallelism()
                            + (cfg.bbParallelism() > 1
                                ? " (ForkJoinPool dispatch across checkers)"
                                : " (sequential per-instruction dispatch)"));
                    log.println("[fathom-scan] solver parallelism = " + cfg.solverParallelism()
                            + (cfg.solverParallelism() > 1
                                ? " (parallel Z3 verification per SuspiciousPath)"
                                : " (sequential Z3 verification)"));
                }

                // ─── 4. Run + emit ───
                // R123: load baseline (if any) for diff / baseline filter.
                BaselineFilter baseline = cfg.baselineFile() == null
                        ? BaselineFilter.empty()
                        : loadBaseline(cfg.baselineFile());
                // R123: changed-since filter (git diff --name-only).
                // Applied in the parse stage above, where the source
                // list is built — the call used to live here too, but
                // it discarded the filtered summary it computed and
                // therefore had no effect.
                try (OutputBackend emitter = newEmitter()) {
                    registerRulesForEmitter(emitter, registry, active);
                    try {
                        engine.run();
                    } catch (Throwable t) {
                        log.println("[fathom-scan] engine crashed: " + t);
                        t.printStackTrace(log);
                    }
                    if (cfg.logProgress()) {
                        log.println("[fathom-scan] analysis: " + reporter.findings().size()
                                + " findings from " + cg.allFunctions().size() + " functions");
                    }
                    int suppressed = 0;
                    for (var f : reporter.findings()) {
                        if (baseline.shouldSuppress(f)) {
                            suppressed++;
                            continue;
                        }
                        var ri = buildIssue(f, registry, store, active);
                        emitter.emit(ri);
                    }
                    if (cfg.logProgress() && cfg.baselineFile() != null) {
                        log.println("[fathom-scan] baseline suppressed " + suppressed
                                + " finding(s) already in " + cfg.baselineFile().getFileName());
                    }
                    // R265: what the scan did and did not do travels
                    // with the report, so a report with no findings is
                    // not read as "the code is clean" when the truth is
                    // that the analysis was cut short.
                    emitter.setCompleteness(completeness);
                }
            }
        }

        if (cfg.logProgress()) {
            log.println("[fathom-scan] done in "
                    + (System.currentTimeMillis() - started) + " ms");
        }
        if (synthesizedDb != null) {
            try { java.nio.file.Files.deleteIfExists(synthesizedDb); }
            catch (java.io.IOException ignored) {}
        }
        return 0;
    }

    private static String escapeJson(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') sb.append('\\');
            sb.append(c);
        }
        return sb.toString();
    }

    private ParseOptions parseOptions() {
        ParseOptions.Builder b = ParseOptions.defaults().toBuilder()
                .parallel(true)
                .useModeledSystemHeaders(cfg.useBuiltinHeaders());
        for (var e : cfg.macros().entrySet()) b.define(e.getKey(), e.getValue());
        for (Path p : cfg.includePaths()) b.extraIncludePaths(
                java.util.List.of(p.toString()));
        if (cfg.languageStandard() != null) {
            b.languageStandard(cfg.languageStandard());
        }
        return b.build();
    }

    private CheckerRegistry buildCheckerRegistry() {
        // Build the registry from the rule config. Each
        // rule's java-class is the implementation; we
        // instantiate them in registration order. A
        // single rule may share a Java class with another
        // (e.g. several TAINT-* rules share the TaintChecker
        // base); the registry then contains N entries that
        // all point to N checkers (or to a single shared
        // checker if the underlying Java class deduplicates
        // by itself — current checkers do not).
        var b = CheckerRegistry.builder();
        // Determine the set of enabled rule ids.
        List<RuleId> enabled = cfg.enabledRuleIds();
        if (enabled == null) {
            // No filter: enable every rule whose def says
            // enabled=true (the default).
            for (RuleDef def : cfg.rules().rules()) {
                if (def.enabled()) b.addClass(resolveClass(def));
            }
        } else {
            for (RuleId rid : enabled) {
                RuleDef def = cfg.rules().byId(rid).orElseThrow(() ->
                        new IllegalStateException("rule not in registry: " + rid));
                // R307: a rule the user named runs even when it is off
                // by default. "Off by default" says "a scan that asks
                // for nothing does not run it"; it does not say "the
                // user cannot ask for it".
                b.addClass(resolveClass(def));
            }
        }
        return b.build();
    }

    /**
     * R307: the standards the scan reports against, applied as
     * profiles over the rules the configuration selected.
     *
     * <p>A profile puts the rules it covers <em>in place of</em> the
     * built-in rules they stand for, so a defect is reported once,
     * under the standard's section, rather than twice - once under the
     * CWE rule and once under the standard's rule.</p>
     *
     * @param base the rules the configuration selected
     * @return the rules that actually run
     */
    private CheckerRegistry applyStandards(CheckerRegistry base) {
        CheckerRegistry out = base;
        for (String standard : cfg.standards()) {
            switch (standard) {
                case org.fathom.dfa.misra.MisraCpp2023FlowRules.STANDARD_ID:
                    out = new org.fathom.dfa.misra.MisraCpp2023FlowRules()
                            .profile(out);
                    break;
                default:
                    throw new IllegalStateException(
                            "unknown standard: " + standard
                                    + " (supported: " + supportedStandards() + ")");
            }
        }
        return out;
    }

    /**
     * The standards a scan can report against.
     */
    public static List<String> supportedStandards() {
        return List.of(org.fathom.dfa.misra.MisraCpp2023FlowRules.STANDARD_ID);
    }

    private static Class<? extends Checker> resolveClass(RuleDef def) {
        try {
            Class<?> c = Class.forName(def.javaClass());
            if (!Checker.class.isAssignableFrom(c)) {
                throw new IllegalStateException(def.javaClass()
                        + " does not implement " + Checker.class.getName());
            }
            return c.asSubclass(Checker.class);
        } catch (ClassNotFoundException e) {
            throw new IllegalStateException(
                    "RuleDef " + def.id() + " java class not found: "
                            + def.javaClass(), e);
        }
    }

    /**
     * R265: count the constructs the TAC could not model and say so
     * in the report.
     *
     * <p>The TAC records a construct it translated only partially as a
     * comment prefixed with {@code "degraded: "}. That comment used
     * to live and die inside the IR: a file whose shape the analysis
     * does not model produced the same report as a file it models
     * perfectly. The two are different statements, and only the second
     * one means "no findings here".</p>
     */
    private void collectDegradations(GlobalTACStore store) {
        java.util.Map<String, Integer> byFile = new java.util.LinkedHashMap<>();
        int total = 0;
        for (var id : store.allFunctionIds()) {
            org.fathom.tac.ir.TacFunction fn = store.function(id).orElse(null);
            if (fn == null) continue;
            for (var block : fn.blocks()) {
                for (var ins : block.instructions()) {
                    if (ins instanceof org.fathom.tac.ir.TacInstruction.Comment cm
                            && cm.text() != null
                            && cm.text().startsWith(
                                    org.fathom.tac.translate.TacBuilderContext.DEGRADED)) {
                        total++;
                        byFile.merge(id.namespace(), 1, Integer::sum);
                    }
                }
            }
        }
        if (total == 0) return;
        completeness.note("constructs the analysis could not model: " + total
                + " in " + byFile.size() + " translation unit(s)");
        if (cfg.logProgress()) {
            log.println("[fathom-scan] degradations: " + total
                    + " construct(s) the analysis could not model, in "
                    + byFile.size() + " translation unit(s)");
        }
    }

    private void runTacStage(java.util.List<TacSource> sources, TacCache cache,
                              GlobalTACStore store, ExecutorService pool) {
        AtomicInteger done = new AtomicInteger();
        AtomicInteger total = new AtomicInteger(sources.size());
        ConcurrentMap<String, Throwable> errors = new ConcurrentHashMap<>();
        java.util.List<Future<?>> futures = new java.util.ArrayList<>();
        for (TacSource source : sources) {
            futures.add(pool.submit(() -> {
                try {
                    String key = cache == null ? null : source.cacheKey();
                    TacProgram prog = (cache == null) ? null
                            : cache.get(key).orElse(null);
                    if (prog == null) {
                        prog = source.buildTac();
                        if (cache != null) cache.put(key, prog);
                    }
                    store.register(prog, source.file().toString());
                } catch (Throwable t) {
                    errors.put(source.file().toString(), t);
                } finally {
                    int n = done.incrementAndGet();
                    if (cfg.logProgress() && n % 25 == 0) {
                        log.println("[fathom-scan] tac " + n + "/" + total.get());
                    }
                }
            }));
        }
        for (Future<?> f : futures) {
            try { f.get(); } catch (Exception ignored) {}
        }
        if (!errors.isEmpty() && cfg.logProgress()) {
            log.println("[fathom-scan] tac-stage errors: " + errors.size()
                    + " (first: " + errors.values().iterator().next() + ")");
            // R172b: print the first error's stack trace so we can see
            // where the CME actually originates (was: silently swallowed).
            errors.values().iterator().next().printStackTrace();
        }
    }

    // ==================================================================
    //  R608: TAC sources — one abstraction over the two backends
    // ==================================================================

    /**
     * One translation unit that can produce a {@link TacProgram}.
     *
     * <p>The backend is chosen by the concrete implementation, so the
     * cache, the call graph, the DFA and the reporters never learn
     * which frontend produced the IR.</p>
     */
    private interface TacSource {
        /** The source file. */
        Path file();

        /** The cache key, or {@code null} when there is no cache. */
        String cacheKey();

        /** Build the TAC. */
        TacProgram buildTac() throws Exception;
    }

    /** A translation unit parsed by the Eclipse CDT backend. */
    private static final class CdtTacSource implements TacSource {
        private final ParseResult result;

        CdtTacSource(ParseResult result) {
            this.result = result;
        }

        @Override public Path file() { return result.sourceFile; }

        @Override public String cacheKey() {
            // The backend and the IR version are part of the key: the two
            // backends produce different IR for the same source, and a
            // lowering change produces different IR again.  Serving an
            // entry of either kind to the other would silently mix two
            // IR versions in one scan.
            return TacCache.keyOf(TacProgram.IR_VERSION + "\ncdt\n"
                    + result.translationUnit.getRawSignature());
        }

        @Override public TacProgram buildTac() {
            return new TacBuilder().build(result.translationUnit);
        }
    }

    /** A translation unit parsed by the Clang backend. */
    private static final class ClangTacSource implements TacSource {
        private final org.fathom.clang.parse.ClangParseResult result;

        ClangTacSource(org.fathom.clang.parse.ClangParseResult result) {
            this.result = result;
        }

        @Override public Path file() { return result.sourceFile(); }

        @Override public String cacheKey() {
            // The backend and the IR version are part of the key: the two
            // backends produce different IR for the same source, and a
            // lowering change produces different IR again.
            String source;
            try {
                source = java.nio.file.Files.readString(file());
            } catch (java.io.IOException ex) {
                source = file().toString();
            }
            return TacCache.keyOf(TacProgram.IR_VERSION + "\nclang\n" + source);
        }

        @Override public TacProgram buildTac() {
            return org.fathom.clang.translate.ClangTranslator.translate(
                    result.translationUnit());
        }
    }

    /**
     * R608: the {@code --changed-since} filter for the Clang backend.
     * Mirrors {@link #applyDiffFilter} but works on the backend-neutral
     * {@link TacSource} list.
     */
    private java.util.List<TacSource> filterChangedSources(
            java.util.List<TacSource> sources, String ref) {
        java.nio.file.Path root = cfg.input().isAbsolute()
                ? cfg.input() : cfg.input().toAbsolutePath();
        if (java.nio.file.Files.isRegularFile(root)) {
            root = root.getParent();
        }
        java.util.Set<Path> changed = DiffHelper.changedFilesSince(ref, root);
        if (changed.isEmpty()) {
            log.println("[fathom-scan] --changed-since " + ref
                    + " produced an empty diff (not a git repo, or no changes);"
                    + " running full scan");
            return sources;
        }
        java.util.List<Path> allFiles = new java.util.ArrayList<>();
        for (TacSource s : sources) {
            allFiles.add(s.file().toAbsolutePath().normalize());
        }
        java.util.List<Path> kept = DiffHelper.filterChanged(allFiles, changed);
        java.util.List<TacSource> keptSources = new java.util.ArrayList<>();
        for (TacSource s : sources) {
            if (kept.contains(s.file().toAbsolutePath().normalize())) {
                keptSources.add(s);
            }
        }
        if (keptSources.isEmpty()) {
            log.println("[fathom-scan] --changed-since " + ref
                    + " matched 0 TUs in this project;"
                    + " double-check that the diff is anchored at the input root");
            return keptSources;
        }
        if (cfg.logProgress()) {
            log.println("[fathom-scan] --changed-since " + ref + ": "
                    + keptSources.size() + " of " + sources.size()
                    + " TUs overlap the diff");
        }
        return keptSources;
    }

    /**
     * R123: filter the project summary down to the TUs that
     * overlap with {@code git diff --name-only <ref>}. Returns
     * a new {@link ProjectSummary} with the same metadata as
     * the input but a smaller {@code results} list.
     *
     * <p>If {@code ref} can't be resolved (e.g. not a git repo,
     * or git exits non-zero), we keep the full summary and log
     * a warning &mdash; the user's intent is to scope the
     * analysis, but a confused diff would silently turn into
     * "scan nothing", which is worse than "scan everything".</p>
     */
    private ProjectSummary applyDiffFilter(ProjectSummary summary, String ref) {
        Path root = summary.root;
        if (root == null) {
            log.println("[fathom-scan] --changed-since requires a directory input;"
                    + " no project root in summary; running full scan");
            return summary;
        }
        java.util.Set<Path> changed = DiffHelper.changedFilesSince(ref, root);
        if (changed.isEmpty()) {
            log.println("[fathom-scan] --changed-since " + ref
                    + " produced an empty diff (not a git repo, or no changes);"
                    + " running full scan");
            return summary;
        }
        // Build a list of absolute paths from the summary so the
        // suffix-based matcher in DiffHelper can compare them.
        java.util.List<Path> allFiles = new java.util.ArrayList<>();
        for (ParseResult r : summary.results) {
            allFiles.add(r.sourceFile.toAbsolutePath().normalize());
        }
        java.util.List<Path> kept = DiffHelper.filterChanged(allFiles, changed);
        // Build a new summary whose results list is the kept TUs.
        // We preserve the per-status counter by re-counting
        // (cheap: summary.results is at most a few thousand).
        java.util.Map<ParseResult.Status, Integer> byStatus =
                new java.util.EnumMap<>(ParseResult.Status.class);
        java.util.List<ParseResult> keptResults = new java.util.ArrayList<>();
        for (ParseResult r : summary.results) {
            if (kept.contains(r.sourceFile.toAbsolutePath().normalize())) {
                keptResults.add(r);
                byStatus.merge(r.status, 1, Integer::sum);
            }
        }
        if (keptResults.isEmpty()) {
            log.println("[fathom-scan] --changed-since " + ref
                    + " matched 0 TUs in this project;"
                    + " double-check that the diff is anchored at the input root");
            // Return the empty summary so the rest of the
            // pipeline runs (call graph is empty, no findings).
            return new ProjectSummary(
                    summary.root, summary.mode,
                    summary.totalFiles, byStatus,
                    summary.totalDiagnostics, summary.byDiagnosticKind,
                    summary.elapsed, keptResults);
        }
        if (cfg.logProgress()) {
            log.println("[fathom-scan] --changed-since " + ref + ": "
                    + keptResults.size() + " of " + summary.results.size()
                    + " TUs overlap the diff");
        }
        return new ProjectSummary(
                summary.root, summary.mode,
                summary.totalFiles, byStatus,
                summary.totalDiagnostics, summary.byDiagnosticKind,
                summary.elapsed, keptResults);
    }

    /**
     * R123: load a SARIF 2.1.0 baseline file for finding
     * suppression. Errors are logged and an empty filter is
     * returned so the run continues (no findings suppressed)
     * rather than aborting on a malformed baseline.
     */
    private BaselineFilter loadBaseline(Path file) {
        try {
            BaselineFilter bf = BaselineFilter.loadFrom(file);
            if (cfg.logProgress()) {
                log.println("[fathom-scan] --baseline " + file.getFileName()
                        + " loaded (fingerprint set size unknown;"
                        + " suppression count logged at emit time)");
            }
            return bf;
        } catch (java.io.IOException ex) {
            log.println("[fathom-scan] --baseline " + file
                    + " could not be loaded: " + ex.getMessage()
                    + "; running without suppression");
            return BaselineFilter.empty();
        }
    }

    private void registerRulesForEmitter(OutputBackend emitter,
                                         CheckerRegistry registry,
                                         java.util.Set<RuleId> active) {
        for (RuleDef def : cfg.rules().rules()) {
            // R307: the report advertises the rules that run. A rule
            // that is off by default, and that the scan did not ask
            // for, is not in the report - the report is a statement
            // about this scan, not a catalogue of the engine.
            if (!active.contains(def.id())) continue;
            // The Checker instance is a per-class object;
            // we look it up by id() in the registry.
            Checker chk = null;
            for (Checker c : registry.checkers()) {
                if (c.id().equalsIgnoreCase(def.id().name())
                        || c.id().equalsIgnoreCase(def.id().name().replace('_', '/'))) {
                    chk = c;
                    break;
                }
            }
            String description = def.description();
            if (description.isEmpty() && chk != null) description = chk.description();
            emitter.registerRule(def.id().uuid().toString(), def.id().name(),
                    description,
                    severityToReporter(def.severity()),
                    org.fathom.reporter.format.IssueType.VULNERABILITY,
                    def.tags().isEmpty() ? def.cwe() : def.tags());
        }
    }

    /**
     * R307: the rules a scan runs, and therefore the rules the report
     * advertises.
     *
     * <p>Without a rule selection the scan runs the rules that are on
     * by default; with one it runs exactly the rules that were named.
     * A standard adds its own rules and takes away the built-in rules
     * it stands for - the profile replaces them, so they do not run and
     * must not be advertised.</p>
     *
     * @param base the rules the configuration selected, before the
     *             standards are applied
     * @return the ids of the rules that run
     */
    private java.util.Set<RuleId> activeRuleIds(CheckerRegistry base) {
        java.util.Set<RuleId> active = new java.util.LinkedHashSet<>();
        List<RuleId> selected = cfg.enabledRuleIds();
        if (selected != null) {
            active.addAll(selected);
        } else {
            for (RuleDef def : cfg.rules().rules()) {
                if (def.enabled()) active.add(def.id());
            }
        }
        for (String standard : cfg.standards()) {
            if (!org.fathom.dfa.misra.MisraCpp2023FlowRules.STANDARD_ID
                    .equals(standard)) {
                continue;
            }
            org.fathom.dfa.misra.MisraCpp2023FlowRules misra =
                    new org.fathom.dfa.misra.MisraCpp2023FlowRules();
            for (RuleDef def : misra.ruleDefs()) active.add(def.id());
            // The built-in rules the profile replaces do not run.
            for (String checkerId : misra.replacedCheckerIds(base)) {
                Checker replaced = base.byId(checkerId);
                if (replaced == null) continue;
                String cls = replaced.getClass().getName();
                for (RuleDef def : cfg.rules().rules()) {
                    if (def.javaClass().equals(cls)) active.remove(def.id());
                }
            }
        }
        return active;
    }

    /**
     * R113: 5-level {@link org.fathom.reporter.Finding.Severity}
     * → 3-level {@link org.fathom.reporter.format.Severity}
     * mapping. CRITICAL and HIGH both collapse to HIGH; INFO
     * collapses to LOW. Defaults to MEDIUM on null / unknown
     * to keep the report usable.
     */
    private static org.fathom.reporter.format.Severity severityToReporter(
            org.fathom.reporter.Finding.Severity s) {
        if (s == null) return org.fathom.reporter.format.Severity.MEDIUM;
        return switch (s) {
            case CRITICAL, HIGH -> org.fathom.reporter.format.Severity.HIGH;
            case MEDIUM         -> org.fathom.reporter.format.Severity.MEDIUM;
            case LOW, INFO      -> org.fathom.reporter.format.Severity.LOW;
        };
    }

    /**
     * R308: the rule whose Java class is {@code className}.
     *
     * <p>The registry holds one rule per class, so this is an exact
     * lookup and not a guess. A user may still declare two rules over
     * one checker; then the finding's own id picks the one, and the
     * UUID breaks a remaining tie - so the answer does not depend on
     * the registry's iteration order.</p>
     */
    private static RuleDef ruleForClass(RuleRegistry rules, String className,
                                         String findingRuleId) {
        RuleDef best = null;
        for (RuleDef d : rules.rules()) {
            if (!d.javaClass().equals(className)) continue;
            if (best == null) {
                best = d;
                continue;
            }
            boolean named = d.id().name().equalsIgnoreCase(findingRuleId);
            boolean bestNamed = best.id().name().equalsIgnoreCase(findingRuleId);
            if (named && !bestNamed) {
                best = d;
            } else if (named == bestNamed
                    && d.id().uuid().toString().compareTo(best.id().uuid().toString()) < 0) {
                best = d;
            }
        }
        return best;
    }

    private org.fathom.reporter.format.ReportIssue buildIssue(
            org.fathom.reporter.Finding f, CheckerRegistry registry,
            GlobalTACStore store, java.util.Set<RuleId> active) {
        // R113: the Finding's ruleId is set by the engine
        // in three ways:
        //  1. The legacy pipeline uses "fathom:CWE-XXX" strings
        //     (see AnalysisEngine.ruleIdFor()).
        //  2. Direct 8-arg Finding ctor calls set the ruleId
        //     from the checker's id() (e.g. "IntegerOverflow").
        //  3. 9-arg Finding ctor calls set the ruleId to a
        //     RuleDef UUID.
        // We need to map all three to the canonical RuleDef
        // UUID + UPPER_SNAKE_CASE name. The legacy CWE form
        // is the most common; we extract the CWE-XXX and
        // match against every RuleDef whose cwe[] / tags[]
        // contains that CWE.
        RuleDef def = null;
        // R308: a finding often carries the id of the checker that
        // produced it ("NullPointerDereferenceNarrow"), because that
        // is what the checker knows. The rule names are UPPER_SNAKE,
        // so the name comparison in the loop below never matches it,
        // and the finding reaches the report without the rule's UUID
        // - the key a baseline file and a suppression file use. The
        // class behind the checker identifies the rule exactly: the
        // registry holds one rule per class.
        String producerClass = null;
        if (f.ruleId() != null) {
            Checker producer = registry.byId(f.ruleId());
            if (producer != null) producerClass = producer.getClass().getName();
        }
        if (f.ruleId() != null) {
            // Extract CWE token if present.
            String cweToken = null;
            if (f.ruleId().startsWith("fathom:CWE-")) {
                cweToken = "cwe-"
                        + f.ruleId().substring("fathom:CWE-".length())
                                .toLowerCase();
            }
            // R229: collect all cweToken-matching RuleDefs
            // and pick the most specific one (instead of
            // first-match-wins). The pre-R229 first-match-wins
            // caused legacy `fathom:CWE-XXX` findings to be
            // attributed to whichever RuleDef was registered
            // first in RuleRegistry (often the legacy checker
            // itself, but sometimes a narrow-whitelist
            // depending on registration order). With
            // specificity-based selection, the RuleDef whose
            // id().name() most closely matches the CWE token
            // wins, which is stable across registration
            // re-orderings.
            //
            // Specificity: the preferred match is the RuleDef
            // that is about this CWE - the narrow-whitelist rule
            // for CWE-190 says so in its definition
            // (RuleDef.primaryCwe). A rule that covers a family
            // (the detailed "INTEGER_OVERFLOW") is a fallback
            // (lower specificity).
            RuleDef cweTokenBest = null;
            int cweTokenBestScore = -1;
            for (RuleDef d : cfg.rules().rules()) {
                if (d.id().uuid().toString().equals(f.ruleId())) {
                    def = d;
                    break;
                }
                if (d.id().name().equalsIgnoreCase(f.ruleId())) {
                    def = d;
                    break;
                }
                // CWE from legacy ruleId (R113: the legacy
                // pipeline uses "fathom:CWE-XXX" as the ruleId;
                // we extract the CWE token and match it
                // against every RuleDef's cwe[]/tags[]).
                //
                // R226: REMOVED the previous "CWE-XXX from
                // message" fallback (was lines 614-630 of
                // pre-R226). That heuristic was the source
                // of the carry-forward #4 UUID-conflict bug
                // — when two RuleDefs share a CWE (e.g. Cwe191
                // and IntegerOverflowChecker both tagged
                // "cwe-191"), the first match in the loop won,
                // causing findings to be mis-attributed. The
                // proper resolution is by checker UUID
                // (line 605) or by checker name (line 609),
                // both of which are set explicitly by modern
                // checkers. Legacy "fathom:CWE-XXX" ruleIds
                // are still handled via cweToken (extracted
                // above, line 599) below.
                if (cweToken != null
                        && (d.cwe().contains(cweToken)
                                || d.tags().contains(cweToken))) {
                    // R307: a finding is attributed to a rule that ran.
                    // The CWE token matches several rules, and the
                    // scan may not have run all of them - a rule that
                    // is off, or that a standard replaced, cannot be
                    // the rule that found this.
                    if (!active.contains(d.id())) continue;
                    // R229: score this RuleDef by how
                    // specifically it matches the CWE.
                    //   +10 if the rule is about this CWE
                    //       (it says so in its definition)
                    //   +0  otherwise (a rule that covers a family)
                    // First RuleDef with the highest score
                    // wins; ties broken by registration order.
                    //
                    // R304: the score used to be read out of the
                    // rule's NAME - "CWE_190_INTEGER_OVERFLOW"
                    // contains "190", so the narrow-whitelist rule
                    // won over the detailed one.  The rules are named
                    // after what they check now, so the number is not
                    // in the name any more; the fact it stood for
                    // lives in the rule definition instead
                    // (RuleDef.primaryCwe).
                    int score = 0;
                    if (d.primaryCwe().map(cweToken::equals).orElse(false)) {
                        score = 10;
                    }
                    // R614: break the tie deterministically. The old
                    // "first match wins" depended on the registry's
                    // iteration order, which the JDK randomises per
                    // JVM run, so the same finding was attributed to
                    // a different rule on every scan. Prefer the
                    // higher score; on a tie prefer the smaller
                    // UUID.
                    //
                    // R304: the tie was broken on the rule's NAME,
                    // and a name is not a stable key - renaming the
                    // rules moves them against each other. The UUID
                    // is the contract (RuleId: "the UUID is the
                    // contract; the name is the alias"), so it is
                    // what the tie is broken on now.
                    String uuid = d.id().uuid().toString();
                    String bestUuid = (cweTokenBest == null) ? null
                            : cweTokenBest.id().uuid().toString();
                    if (score > cweTokenBestScore
                            || (score == cweTokenBestScore
                                && bestUuid != null
                                && uuid.compareTo(bestUuid) < 0)) {
                        cweTokenBest = d;
                        cweTokenBestScore = score;
                    }
                }
            }
            if (def == null && producerClass != null) {
                def = ruleForClass(cfg.rules(), producerClass, f.ruleId());
            }
            if (def == null && cweTokenBest != null) {
                def = cweTokenBest;
            }
        }
        String ruleId = def == null ? (f.ruleId() == null ? "unknown" : f.ruleId())
                : def.id().uuid().toString();
        String ruleName = def == null ? (f.ruleId() == null ? "unknown" : f.ruleId())
                : def.id().name();
        var sev = severityToReporter(f.severity());
        // Resolve the atInstruction to a SourceLocation via
        // the function's TacProgram's SourceMap. The Finding's
        // 6-arg `location` is rarely set by checkers (they
        // pass null); the more reliable anchor is
        // f.atInstruction() + f.function(). The runner is
        // the single place that does this resolution.
        //
        // R173: when f.atInstruction() comes from a callee
        // function (e.g. deflate() called from gzlog_log()),
        // f.function()'s TU's sourceMap doesn't have that
        // instruction's location entry (the entry was recorded
        // by the callee TU's builder, not the caller's). The
        // pre-R173 code would then fall back to a null sloc
        // and the finding lost its file/line, or worse, leak
        // a (caller, callee-line) pair into the report. The
        // fix is a linear scan over every TU's sourceMap;
        // this is O(N) per finding but only happens once at
        // the report stage, and the store is small.
        org.fathom.tac.ir.SourceLocation sloc = f.location();
        if (sloc == null && f.atInstruction() != null) {
            sloc = findInstructionLocation(f.atInstruction(), store);
        }
        // Defensive: some TAC builders produce
        // SourceLocations with bogus end<start (e.g. when
        // the AST node covers a zero-width insertion).
        // The TextRange ctor rejects those; if we see one,
        // fall back to a point range at startLine/startColumn.
        // Also: the SourceMap sometimes returns a sentinel
        // location with line > 1e6 (the CDT "no source"
        // sentinel); we drop those entirely.
        var file = sloc == null ? null : sloc.file();
        org.fathom.reporter.format.TextRange range = null;
        if (sloc != null) {
            int sLine = sloc.startLine();
            int eLine = sloc.endLine();
            int sCol = sloc.startColumn();
            int eCol = sloc.endColumn();
            if (sLine > 0 && sLine < 1_000_000) {
                if (eLine < sLine) eLine = sLine;
                if (eCol < sCol && eLine == sLine) eCol = sCol;
                if (sCol < 1) sCol = 1;
                if (eCol < 1) eCol = sCol;
                if (eLine > 1_000_000) eLine = sLine;
                range = new org.fathom.reporter.format.TextRange(
                        sLine, eLine, sCol, eCol);
            }
        }
        var loc = org.fathom.reporter.format.Location.sink(
                f.message(), file, range);
        // R113: when the checker populated path locations,
        // convert them into a SARIF-style DataFlow entry.
        // Otherwise flows stays empty.
        java.util.List<org.fathom.reporter.format.DataFlow> flows =
                buildFlows(f, store);
        return new org.fathom.reporter.format.ReportIssue(
                ruleId, ruleName, sev,
                org.fathom.reporter.format.IssueType.VULNERABILITY,
                loc, flows);
    }

    /**
     * R113: convert a {@link Finding}'s path locations into
     * a single {@link DataFlow} entry, SourceMap-aware.
     * The SourceMap lookup is the SourceMap from the
     * enclosing {@link TacProgram}; the checker's
     * {@link org.fathom.dfa.analyze.CheckerContext} would
     * normally pass it down, but the engine's path doesn't
     * thread it. We do a best-effort lookup: if the
     * program is available in the store, we resolve the
     * instruction to a {@code SourceLocation} and stuff
     * its line/column into the JSON location.
     */
    private java.util.List<org.fathom.reporter.format.DataFlow> buildFlows(
            org.fathom.reporter.Finding f, GlobalTACStore store) {
        java.util.List<org.fathom.reporter.format.PathLocation> path =
                f.pathLocations();
        if (path == null || path.isEmpty()) {
            return java.util.List.of();
        }
        boolean hasSource = false, hasSink = false;
        for (var p : path) {
            if (p.kind() == org.fathom.reporter.format.PathLocation.Kind.SOURCE) hasSource = true;
            if (p.kind() == org.fathom.reporter.format.PathLocation.Kind.SINK)   hasSink   = true;
        }
        if (!hasSource || !hasSink) return java.util.List.of();
        // Best-effort: try to resolve the program's
        // SourceMap via the store, so the locations carry
        // line numbers. If the lookup fails we still emit
        // a DataFlow (with null line numbers) so consumers
        // can show the path.
        //
        // R173: per-TU sourceMap no longer suffices for
        // cross-function paths. The path's instructions may
        // come from any TU's builder (caller + callee +
        // aliased symbol). We fall back to the new
        // {@link #findInstructionLocation} for each path
        // step so a path that crosses gzlog.c → deflate.c
        // resolves to the actual deflate.c line, not the
        // caller's sourceMap.
        java.util.Map<org.fathom.tac.ir.TacInstruction,
                org.fathom.tac.ir.SourceLocation> srcMap = null;
        if (f.function() != null) {
            org.fathom.tac.ir.TacProgram prog = findProgramFor(f.function(), store);
            if (prog != null && prog.sourceMap() != null) {
                srcMap = prog.sourceMap().instructions();
            }
        }
        java.util.List<org.fathom.reporter.format.Location> locs =
                new java.util.ArrayList<>(path.size());
        for (var p : path) {
            String kind = switch (p.kind()) {
                case SOURCE        -> org.fathom.reporter.format.Location.Type.SOURCE;
                case SINK          -> org.fathom.reporter.format.Location.Type.SINK;
                case PASSTHROUGH   -> org.fathom.reporter.format.Location.Type.PASSTHROUGH;
                case FUNCTION_CALL -> org.fathom.reporter.format.Location.Type.FUNCTION_CALL;
            };
            org.fathom.tac.ir.SourceLocation sl = null;
            if (p.instruction() != null) {
                // R173: try the per-TU map first (fast path for
                // intra-function paths); fall back to the
                // cross-TU scan for cross-function paths.
                if (srcMap != null) {
                    sl = srcMap.get(p.instruction());
                }
                if (sl == null) {
                    sl = findInstructionLocation(p.instruction(), store);
                }
            }
            // Defensive: same fix as buildIssue. The TAC
            // builder sometimes records sentinel
            // SourceLocations (e.g. startLine=1596 for a
            // 17-line file) and the TextRange ctor rejects
            // those.
            String pathFile = null;
            org.fathom.reporter.format.TextRange pathRange = null;
            if (sl != null && sl.startLine() > 0 && sl.startLine() < 1_000_000) {
                pathFile = sl.file();
                int sLine = sl.startLine();
                int eLine = sl.endLine();
                int sCol = Math.max(1, sl.startColumn());
                int eCol = Math.max(sCol, sl.endColumn());
                if (eLine < sLine) eLine = sLine;
                pathRange = new org.fathom.reporter.format.TextRange(
                        sLine, eLine, sCol, eCol);
            } else {
                pathFile = p.function() == null ? null
                        : (p.function().qualifiedName() == null
                                ? p.function().name()
                                : p.function().qualifiedName());
            }
            org.fathom.reporter.format.Location ll = new org.fathom.reporter.format.Location(
                    p.message().isBlank() ? null : p.message(),
                    pathFile, pathRange, kind);
            locs.add(ll);
        }
        return java.util.List.of(
                new org.fathom.reporter.format.DataFlow(locs));
    }

    private OutputBackend newEmitter() {
        // R122: route to the right back-end based on the
        // OutputFormat. AUTO infers from the output file
        // extension; explicit --format wins over file
        // extension.
        ScanConfig.OutputFormat fmt = cfg.outputFormat();
        if (fmt == ScanConfig.OutputFormat.AUTO) {
            fmt = inferFormatFromPath(cfg.outputPath());
        }
        if (fmt == ScanConfig.OutputFormat.SARIF) {
            if (cfg.outputPath() == null) {
                return new SarifEmitter(System.out, cfg.prettyPrint());
            }
            return new SarifEmitter(cfg.outputPath(), cfg.prettyPrint());
        }
        // NDJSON / AGGREGATE_JSON path (R113 baseline).
        if (cfg.outputPath() == null) {
            return new NdjsonEmitter(System.out,
                    cfg.streamNdjson() ? NdjsonEmitter.Mode.NDJSON
                            : NdjsonEmitter.Mode.AGGREGATE_JSON,
                    cfg.prettyPrint());
        }
        return new NdjsonEmitter(cfg.outputPath(),
                cfg.outputPath().toString().endsWith(".ndjson")
                        ? NdjsonEmitter.Mode.NDJSON
                        : NdjsonEmitter.Mode.AGGREGATE_JSON,
                cfg.prettyPrint());
    }

    /** Map a file extension (or stdout when path is null)
     *  to an {@link OutputFormat}. Called when the
     *  user-supplied format is {@code AUTO}. The .ndjson
     *  extension maps to NDJSON; .sarif maps to SARIF;
     *  .json maps to aggregate JSON; anything else falls
     *  through to NDJSON (the R113 default). */
    static ScanConfig.OutputFormat inferFormatFromPath(Path p) {
        if (p == null) {
            return ScanConfig.OutputFormat.NDJSON;
        }
        String name = p.getFileName().toString().toLowerCase();
        if (name.endsWith(".sarif")) return ScanConfig.OutputFormat.SARIF;
        if (name.endsWith(".ndjson")) return ScanConfig.OutputFormat.NDJSON;
        if (name.endsWith(".json")) return ScanConfig.OutputFormat.AGGREGATE_JSON;
        return ScanConfig.OutputFormat.NDJSON;
    }

    /** R113: locate the {@link TacProgram} that owns
     *  the given function, so we can resolve
     *  {@code TacInstruction} to a {@code SourceLocation}
     *  for the report. Linear scan over the store is OK
     *  because the report phase is single-threaded and
     *  the store is small enough to walk. */
    private static TacProgram findProgramFor(TacFunction fn,
                                             GlobalTACStore store) {
        if (fn == null || store == null) return null;
        for (TUCatalogEntry e : store.allTUs()) {
            TacProgram p = e.program();
            if (p == null) continue;
            for (TacFunction candidate : p.functions()) {
                if (candidate == fn) return p;
            }
        }
        return null;
    }

    /**
     * R177 (2026-08-01): per-Store cache of
     * {@code TacInstruction → SourceLocation} built lazily
     * on the first call to {@link #findInstructionLocation}.
     * The R173 helper does a linear scan over all TUs
     * (cross-function findings need this), but for zlib
     * 3407 findings × 47 TUs the cost is 160K iterations
     * per scan (R173 introduced a 1.18x slowdown). R177
     * builds the union map once (one pass over all TU
     * sourceMaps) and the lookup is O(1) thereafter.
     *
     * <p>Keyed by the store instance because the same
     * {@code ScanRunner} may be reused across stores in
     * unit tests; in production the store is unique per
     * scan so the cache hit rate is 100% after the first
     * lookup.</p>
     */
    private static final java.util.Map<GlobalTACStore,
            java.util.Map<org.fathom.tac.ir.TacInstruction,
                          org.fathom.tac.ir.SourceLocation>>
            LOCATION_CACHE = new java.util.concurrent
                    .ConcurrentHashMap<>();

    /**
     * R177: build the per-store instruction→location map.
     * One linear pass over all TUs, unioning every TU's
     * sourceMap into a single map. The sourceMap is keyed
     * by {@link TacInstruction} identity, so duplicate
     * instructions across TUs (none in practice — each
     * instruction is built by exactly one TU) would
     * overwrite, but the IR builder guarantees uniqueness.
     */
    private static java.util.Map<org.fathom.tac.ir.TacInstruction,
                                 org.fathom.tac.ir.SourceLocation>
            buildLocationCache(GlobalTACStore store) {
        java.util.Map<org.fathom.tac.ir.TacInstruction,
                      org.fathom.tac.ir.SourceLocation> map =
                new java.util.HashMap<>();
        for (TUCatalogEntry e : store.allTUs()) {
            TacProgram p = e.program();
            if (p == null || p.sourceMap() == null) continue;
            // SourceMap#instructions() returns the underlying
            // map directly (R170 contract). We defensively
            // copy so a future SourceMap refactor that swaps
            // the backing map doesn't break us.
            map.putAll(p.sourceMap().instructions());
        }
        return map;
    }

    /**
     * R173: locate a {@code TacInstruction}'s source location
     * by scanning <em>every</em> TU's source map. The pre-R173
     * helper only looked in {@code f.function()}'s TU, which
     * returned {@code null} for cross-function findings
     * (the {@code atInstruction} is from a callee TU's builder
     * but the lookup walked the caller's sourceMap). The fix
     * is a linear scan; the report phase is single-threaded and
     * the store is small, so the O(N) cost per finding is fine.
     *
     * <p>R177: wraps the linear scan in a per-store
     * cache. First call builds the union map (O(N_TUs)
     * one-time); subsequent calls are O(1).</p>
     */
    private static org.fathom.tac.ir.SourceLocation findInstructionLocation(
            org.fathom.tac.ir.TacInstruction ins, GlobalTACStore store) {
        if (ins == null || store == null) return null;
        // R177: computeIfAbsent on the per-store cache. The
        // outer ConcurrentHashMap allows concurrent lookups
        // for different stores (unit tests); the inner map
        // is built once per store and read-only thereafter
        // (R177 is single-threaded at the report stage).
        java.util.Map<org.fathom.tac.ir.TacInstruction,
                      org.fathom.tac.ir.SourceLocation> cache =
                LOCATION_CACHE.computeIfAbsent(store,
                        ScanRunner::buildLocationCache);
        return cache.get(ins);
    }
}
