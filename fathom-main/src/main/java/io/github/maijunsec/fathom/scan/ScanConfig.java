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
package io.github.maijunsec.fathom.scan;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Immutable, fully-resolved configuration for a single
 * {@code fathom-scan} run.
 *
 * <h2>Build paths</h2>
 * <ul>
 *   <li>{@link #defaults()} — every field is its documented
 *       default; useful for tests.</li>
 *   <li>{@link Builder} — programmatic; used by the CLI
 *       argument parser.</li>
 *   <li>{@link #loadFromYaml(Path)} then merged with
 *       {@link Builder} overrides — what the CLI does
 *       (CLI wins on conflict).</li>
 * </ul>
 *
 * <h2>Field semantics</h2>
 * <ul>
 *   <li>{@link #input()} &mdash; what to scan. Either a
 *       project root directory (folder mode) or a
 *       {@code compile_commands.json} (compile-db mode);
 *       the parser auto-dispatches.</li>
 *   <li>{@link #outputPath()} &mdash; where to write the
 *       report. {@code .json} for an aggregate document;
 *       {@code .ndjson} (or any other suffix) for a
 *       streaming line-delimited document. {@code null}
 *       means "stdout" (still streamed).</li>
 *   <li>{@link #cacheDir()} &mdash; where to read / write
 *       the TAC cache. {@code null} disables caching.</li>
 *   <li>{@link #rules()} &mdash; the rule registry, built
 *       once and consulted many times.</li>
 *   <li>{@link #enabledRuleIds()} &mdash; if non-null, the
 *       subset of rules to run (looked up in
 *       {@link #rules()} by UUID or name). {@code null}
 *       means "all rules in the registry that are
 *       {@code RuleDef.enabled()}".</li>
 *   <li>{@link #parallelism()} &mdash; 0 means "auto"
 *       ({@code Runtime.availableProcessors()}).</li>
 *   <li>{@link #macros()} &mdash; additional pre-defined
 *       symbols (KEY=VALUE). Used to override e.g.
 *       {@code SIZE_LONG} when scanning a project that
 *       runs on a 32-bit target.</li>
 *   <li>{@link #includePaths()} &mdash; additional
 *       {@code -I} include directories.</li>
 *   <li>{@link #languageStandard()} &mdash; {@code "c++17"},
 *       {@code "c11"}, ... or {@code null} for
 *       auto-detect from file extension.</li>
 *   <li>{@link #useBuiltinHeaders()} &mdash; whether to
 *       force-include the modeled system headers (default
 *       {@code true}).</li>
 * </ul>
 */
public final class ScanConfig {

    /**
     * Output format selector. R122 adds {@link #SARIF} (the
     * OASIS-standard format consumed natively by
     * code-scanning services, issue trackers, and the
     * major IDEs). {@link #AUTO} infers from the output
     * file extension ({@code .sarif} &rarr; SARIF,
     * {@code .ndjson} &rarr; NDJSON, otherwise aggregate
     * JSON).
     */
    public enum OutputFormat {
        AUTO,
        NDJSON,
        AGGREGATE_JSON,
        SARIF
    }

    /**
     * Which TAC generation backend to use.
     *
     * <p>R608 adds the Clang backend next to the original Eclipse CDT
     * one.  {@link #CLANG} is the default: it reads the JSON compilation
     * database directly and needs no Eclipse runtime.  {@link #CDT} is
     * kept for the projects and test corpora that were calibrated
     * against it, and as the escape hatch when libclang is not
     * installed.</p>
     */
    public enum Frontend {
        /** libclang (via the Python sidecar) — the default. */
        CLANG,
        /** Eclipse CDT — the original backend. */
        CDT
    }

    private final Path input;
    private final Path outputPath;
    private final Path cacheDir;
    private final io.github.maijunsec.fathom.dfa.rule.RuleRegistry rules;
    private final List<io.github.maijunsec.fathom.dfa.rule.RuleId> enabledRuleIds;
    /**
     * R307: the coding standards the scan reports against.
     *
     * <p>A standard is a profile: the rules it covers run <em>in place
     * of</em> the built-in rules they stand for, so a defect is
     * reported once, under the standard's section, rather than twice.
     * The only standard today is {@code misra-cpp-2023}.</p>
     *
     * <p>Empty by default: a scan that does not name a standard runs
     * the built-in rules and reports the CWE.</p>
     */
    private final List<String> standards;
    /**
     * R310: run the AST rule set as part of this scan.
     *
     * <p>Off by default. The AST rules are <em>known</em> to the registry
     * (so they can be named and advertised), but a scan that does not ask
     * for them does not run them - the same shape the MISRA data-flow
     * rules have.</p>
     *
     * <p>The AST rules parse the source for themselves, so they work with
     * either TAC backend.</p>
     */
    private final boolean astRules;
    private final int parallelism;
    /** R171a: DFA engine per-function worklist parallelism (1 = sequential).
     *  Distinct from {@link #parallelism} which sizes the TAC build + emit pool.
     *  Default 1 (pre-R171 sequential RPO walk) for determinism; opt in via
     *  {@code --dfa-parallel N} on the CLI or {@code dfaParallelism: N} in YAML. */
    private final int dfaParallelism;
    /** R171b: per-instruction checker dispatch parallelism (1 = sequential).
     *  Fans out the three per-instruction loops (initState / checkState /
     *  exitState) and the per-block checkTerminator loop across N workers
     *  via a shared ForkJoinPool. Independent of {@link #dfaParallelism}
     *  (per-function worklist) and {@link #parallelism} (TAC build pool).
     *  Default 1 (pre-R171b sequential dispatch); opt in via
     *  {@code --bb-parallel N} on the CLI or {@code bbParallelism: N} in YAML. */
    private final int bbParallelism;
    /** R171c: solver post-pass parallelism (1 = sequential).
     *  Independent of {@link #dfaParallelism} (per-function worklist) and
     *  {@link #bbParallelism} (per-instruction checker dispatch). Default
     *  1 (pre-R171c sequential Z3 verification) for determinism; opt in
     *  via {@code --solver-parallel N} on the CLI or {@code solverParallelism: N} in YAML. */
    private final int solverParallelism;
    /**
     * R172e+1 (2026-08-02): when {@code true}, the
     * {@link io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter}'s
     * path-verdict cache is enabled. The cache is
     * <b>disabled by default</b> because it adds 30-40%
     * overhead on small codebases (e.g. zlib, 2702
     * findings, 0 cache hits) while only paying off on
     * large codebases with many recurring
     * (sinkVar, path conditions) patterns (e.g. curl,
     * 19K findings, many NPD-shared guards). Pass
     * {@code --path-cache} on the CLI or
     * {@code pathVerdictCache: true} in YAML to enable
     * it. Default {@code false}.
     */
    private final boolean pathVerdictCache;
    /** R188a: reverse-validate post-pass enabled (default false; pass
     *  --reverse-validate to enable for big codebases with many
     *  taint paths that the forward analysis over-approximated). */
    private final boolean reverseValidate;
    /** R261: class-hierarchy dispatch enabled (default false). When on,
     *  the call graph resolves a member call to the definition in the
     *  static type of the receiver, records the overrides below it as
     *  candidates, and lets the analysis reach them. Off by default
     *  because it changes what the analysis covers; the measurement
     *  that decides the default is in
     *  {@code docs/R261-CHA-DISPATCH-2026-12-09.md}. */
    private final boolean chaDispatch;
    /** R262: allocation-driven member dispatch enabled (default false).
     * When on, a member call is resolved to the definition in the
     * class its receiver was allocated as — the class the program
     * actually runs — instead of to every override the static type
     * allows. Off by default because it narrows what the call graph
     * covers; the measurement that decides the default is in
     * {@code docs/R262-MEMBER-DISPATCH-2026-12-09.md}. */
    private final boolean memberDispatch;
    /** R191: per-function DFA progress log enabled (default false; pass
     *  --dfa-progress to enable on big codebases where the DFA
     *  start time is the bottleneck and you need to know which
     *  function is the slowest). */
    private final boolean dfaProgress;
    /** R203: top-N slowest functions to print at the end of the
     *  DFA run. Default 0 (no report). Set via {@code --dfa-progress-top N};
     *  only consulted when {@link #dfaProgress} is also true. */
    private final int dfaProgressTopN;
    /** R204: context-sensitivity depth (k=0..3). Default 0
     *  (context-insensitive, matches R28 behaviour). Set via
     *  {@code --context-k N} on the CLI or
     *  {@link Builder#contextK(int)} in API mode. Larger k
     *  gives more precision (function instances are
     *  distinguished by last-k-callers) at the cost of
     *  exponentially more memory and time. k<=3 is recommended. */
    private final int contextK;
    private final Map<String, String> macros;
    private final List<Path> includePaths;
    private final String languageStandard;
    /** R608: which TAC generation backend to use. Default {@link Frontend#CLANG}. */
    private final Frontend frontend;
    private final boolean useBuiltinHeaders;
    /** R612: the Clang target triple to force, or {@code null} to derive it
     *  from each compile-database entry's compiler. */
    private final String target;
    /** The compile-command capture tool to use, or {@code null} to use the
     *  discovered one. */
    private final Path ccap;
    private final boolean streamNdjson;
    private final boolean failOnParseError;
    private final boolean logProgress;
    private final boolean prettyPrint;
    private final OutputFormat outputFormat;
    /** R123: git ref to diff against (e.g. "HEAD~1", "main").
     *  Null means "no diff filter, scan everything" (default). */
    private final String changedSince;
    /** R123: baseline file (SARIF 2.1.0). Findings whose
     *  ruleId + file + line already appear in the baseline
     *  are dropped from the report (CI baseline comparison).
     *  Null means "no baseline filter" (default). */
    private final Path baselineFile;

    private ScanConfig(Builder b) {
        this.input = Objects.requireNonNull(b.input, "input");
        this.outputPath = b.outputPath;
        this.cacheDir = b.cacheDir;
        this.rules = withAstRules(withMisraRules(
                Objects.requireNonNullElse(b.rules,
                        io.github.maijunsec.fathom.dfa.rule.RuleRegistry.withBuiltinDefaults())));
        this.enabledRuleIds = b.enabledRuleIds == null
                ? null : List.copyOf(b.enabledRuleIds);
        this.standards = b.standards == null
                ? List.of() : List.copyOf(b.standards);
        this.astRules = b.astRules;
        int p = b.parallelism <= 0
                ? Math.max(1, Runtime.getRuntime().availableProcessors())
                : b.parallelism;
        this.parallelism = p;
        // R171a: dfaParallelism is opt-in. <= 0 means sequential (default 1).
        // Unlike `parallelism` we do NOT auto-default to availableProcessors()
        // — the DFA engine's RPO walk is currently single-threaded and the
        // user must opt in via --dfa-parallel N to enable the worklist.
        this.dfaParallelism = b.dfaParallelism <= 0 ? 1 : b.dfaParallelism;
        // R171b: bbParallelism is opt-in. <= 0 means sequential (default 1).
        // Fans out per-instruction checker dispatch (initState / checkState /
        // exitState / checkTerminator) across N workers via a shared
        // ForkJoinPool. Independent of dfaParallelism (per-function worklist)
        // and parallelism (TAC build + emit pool). Set via --bb-parallel N
        // on the CLI or bbParallelism: N in YAML.
        this.bbParallelism = b.bbParallelism <= 0 ? 1 : b.bbParallelism;
        // R171c: solverParallelism is opt-in. <= 0 means sequential (default 1).
        // Fans out the solver post-pass over N ForkJoinPool workers; each
        // worker holds its own Z3 Context via Z3Solver.withContext's
        // ThreadLocal. Findings are still emitted in original pending
        // order. Set via --solver-parallel N on the CLI or
        // solverParallelism: N in YAML.
        this.solverParallelism = b.solverParallelism <= 0 ? 1 : b.solverParallelism;
        this.pathVerdictCache = b.pathVerdictCache;
        this.reverseValidate = b.reverseValidate;
        this.chaDispatch = b.chaDispatch;
        this.memberDispatch = b.memberDispatch;
        this.dfaProgress = b.dfaProgress;
        this.dfaProgressTopN = b.dfaProgressTopN;
        this.contextK = b.contextK;
        this.macros = b.macros == null
                ? Map.of() : Map.copyOf(b.macros);
        this.includePaths = b.includePaths == null
                ? List.of() : List.copyOf(b.includePaths);
        this.languageStandard = b.languageStandard;
        this.frontend = b.frontend == null ? Frontend.CLANG : b.frontend;
        this.useBuiltinHeaders = b.useBuiltinHeaders;
        this.target = b.target;
        this.ccap = b.ccap;
        this.streamNdjson = b.streamNdjson;
        this.failOnParseError = b.failOnParseError;
        this.logProgress = b.logProgress;
        this.prettyPrint = b.prettyPrint;
        this.outputFormat = b.outputFormat;
        this.changedSince = b.changedSince;
        this.baselineFile = b.baselineFile;
    }

    /**
     * R307: the MISRA C++:2023 data-flow rules are known to the rule
     * registry, so a user can name them ({@code --rule
     * MISRACPP_4_1_3}) and a finding that carries a MISRA section
     * resolves back to a rule with a stable id.
     *
     * <p>They are known but <em>off</em>: a rule that is off by default
     * does not run, and the report does not advertise it. A scan runs
     * them when it names the standard ({@code --standard
     * misra-cpp-2023}) or when it names the rule itself.</p>
     *
     * <p>A rule the user's own configuration already declares wins: the
     * registry refuses a duplicate name, and a user who wrote their own
     * entry for one of these rules meant it.</p>
     */
    private static io.github.maijunsec.fathom.dfa.rule.RuleRegistry withMisraRules(
            io.github.maijunsec.fathom.dfa.rule.RuleRegistry base) {
        io.github.maijunsec.fathom.dfa.rule.RuleRegistry.Builder b =
                io.github.maijunsec.fathom.dfa.rule.RuleRegistry.builder();
        b.addAll(base.rules());
        // The static reader, not the rule set: building a taint rule
        // registers its function-name families in the engine's global
        // sink-family registry, and a configuration that only names
        // the rules must not change that registry.
        for (io.github.maijunsec.fathom.dfa.rule.RuleDef def :
                io.github.maijunsec.fathom.dfa.misra.MisraCpp2023FlowRules.ruleDefsOf(
                        io.github.maijunsec.fathom.dfa.misra.MisraFlowRuleConfig.load())) {
            if (base.byName(def.id().name()).isPresent()) continue;
            b.add(def);
        }
        return b.build();
    }

    /**
     * R310: the AST rules are known to the rule registry, so a user can
     * name them ({@code --rule AST_OCTAL_CONSTANT}, or the content id
     * {@code --rule octal-constant}) and a finding they produce resolves
     * back to a rule with a stable id.
     *
     * <p>They are known but <em>off</em>, for the same reason the MISRA
     * data-flow rules are: a scan that asks for nothing does not run them.
     * A scan runs them when it passes {@code --ast-rules} or when it names
     * one of them.</p>
     *
     * <p>A rule the user's own configuration already declares wins: the
     * registry refuses a duplicate name, and a user who wrote their own
     * entry for one of these rules meant it.</p>
     */
    private static io.github.maijunsec.fathom.dfa.rule.RuleRegistry withAstRules(
            io.github.maijunsec.fathom.dfa.rule.RuleRegistry base) {
        io.github.maijunsec.fathom.dfa.rule.RuleRegistry.Builder b =
                io.github.maijunsec.fathom.dfa.rule.RuleRegistry.builder();
        b.addAll(base.rules());
        for (io.github.maijunsec.fathom.dfa.rule.RuleDef def : AstRules.defs()) {
            if (base.byName(def.id().name()).isPresent()) continue;
            b.add(def);
        }
        return b.build();
    }

    public Path input()                  { return input; }
    public Path outputPath()             { return outputPath; }
    public Path cacheDir()               { return cacheDir; }
    public io.github.maijunsec.fathom.dfa.rule.RuleRegistry rules()  { return rules; }
    public List<io.github.maijunsec.fathom.dfa.rule.RuleId> enabledRuleIds() {
        return enabledRuleIds;
    }
    /** R307: the coding standards the scan reports against. */
    public List<String> standards()      { return standards; }
    /** R310: whether the AST rule set runs as part of this scan. */
    public boolean astRules()            { return astRules; }
    public int parallelism()             { return parallelism; }
    /** R171a: DFA engine per-function worklist parallelism (1 = sequential). */
    public int dfaParallelism()          { return dfaParallelism; }
    /** R171b: per-instruction checker dispatch parallelism (1 = sequential). */
    public int bbParallelism()           { return bbParallelism; }
    /** R171c: solver post-pass parallelism (1 = sequential). */
    public int solverParallelism()       { return solverParallelism; }
    /** R172e+1: path-verdict cache enabled (default true). */
    public boolean pathVerdictCache()    { return pathVerdictCache; }
    /** R188a: reverse-validate post-pass enabled (default false). */
    public boolean reverseValidate()     { return reverseValidate; }
    /** R261: class-hierarchy dispatch enabled (default false). */
    public boolean chaDispatch()         { return chaDispatch; }
    /** R262: allocation-driven member dispatch enabled. */
    public boolean memberDispatch()      { return memberDispatch; }
    /** R191: per-function DFA progress log enabled (default false). */
    public boolean dfaProgress()         { return dfaProgress; }
    /** R203: top-N slowest functions to print at run end. */
    public int dfaProgressTopN()         { return dfaProgressTopN; }
    /** R204: context-sensitivity depth (0..3). */
    public int contextK()                { return contextK; }
    public Map<String, String> macros()  { return macros; }
    public List<Path> includePaths()     { return includePaths; }
    public String languageStandard()     { return languageStandard; }
    /** R608: which TAC generation backend to use. */
    public Frontend frontend()          { return frontend; }
    public boolean useBuiltinHeaders()   { return useBuiltinHeaders; }
    /** R612: the forced Clang target triple, or {@code null}. */
    public String target()                { return target; }
    /** The compile-command capture tool, or {@code null} to discover it. */
    public Path ccap()                    { return ccap; }
    public boolean streamNdjson()        { return streamNdjson; }
    public boolean failOnParseError()    { return failOnParseError; }
    public boolean logProgress()         { return logProgress; }
    public boolean prettyPrint()          { return prettyPrint; }
    public OutputFormat outputFormat()   { return outputFormat; }
    public String changedSince()         { return changedSince; }
    public Path baselineFile()           { return baselineFile; }

    /** Default config: every field is its documented
     *  default. {@code input} is null and must be set by
     *  the caller (or the CLI rejects the run). */
    public static ScanConfig defaults() {
        return new Builder().build();
    }

    /** Load a YAML config file. Missing or unreadable
     *  files yield an empty config (the CLI merges that
     *  with the built-in defaults). */
    public static Builder loadFromYaml(Path yaml) {
        Builder b = new Builder();
        if (yaml == null) return b;
        java.io.Reader r = null;
        try {
            r = java.nio.file.Files.newBufferedReader(yaml);
            Object root = new org.yaml.snakeyaml.Yaml().load(r);
            if (!(root instanceof Map)) return b;
            @SuppressWarnings("unchecked")
            Map<String, Object> map = (Map<String, Object>) root;

            // ── input (top-level; legacy "project" map also accepted) ──
            Object input = map.get("input");
            if (input == null && map.get("project") instanceof Map) {
                input = ((Map<String, Object>) map.get("project")).get("input");
            }
            if (input != null) b.input(asPath(input));

            // ── output ──
            Object output = map.get("output");
            if (output instanceof String) {
                b.outputPath(asPath(output));
            } else if (output instanceof Map) {
                @SuppressWarnings("unchecked")
                Map<String, Object> out = (Map<String, Object>) output;
                Object p = out.get("path");
                if (p != null) b.outputPath(asPath(p));
                Object stream = out.get("stream");
                if (stream instanceof Boolean) b.streamNdjson((Boolean) stream);
                Object pretty = out.get("pretty");
                if (pretty instanceof Boolean) b.prettyPrint((Boolean) pretty);
                Object fmt = out.get("format");
                if (fmt instanceof String) {
                    b.outputFormat(parseFormat((String) fmt));
                }
            }

            // ── R123: diff / baseline ──
            Object diff = map.get("changedSince");
            if (diff instanceof String) {
                b.changedSince((String) diff);
            }
            Object baseline = map.get("baseline");
            if (baseline instanceof String) {
                b.baselineFile(asPath(baseline));
            } else if (baseline instanceof Map) {
                @SuppressWarnings("unchecked")
                Map<String, Object> bm = (Map<String, Object>) baseline;
                Object bp = bm.get("file");
                if (bp != null) b.baselineFile(asPath(bp));
            }

            // ── cache ──
            Object cache = map.get("cache");
            if (cache instanceof Path) {
                b.cacheDir((Path) cache);
            } else if (cache instanceof String) {
                b.cacheDir(asPath(cache));
            } else if (cache instanceof Map) {
                @SuppressWarnings("unchecked")
                Map<String, Object> cm = (Map<String, Object>) cache;
                Object enabled = cm.get("enabled");
                if (Boolean.FALSE.equals(enabled)) b.cacheDir(null);
                Object dir = cm.get("dir");
                if (dir != null && Boolean.TRUE.equals(enabled)) b.cacheDir(asPath(dir));
            }

            // ── parallelism (top-level scalar or "parallel" map) ──
            Object par = map.get("parallelism");
            if (par == null) par = map.get("parallel");
            if (par instanceof Number) {
                b.parallelism(((Number) par).intValue());
            } else if (par instanceof Map) {
                Object p = ((Map<String, Object>) par).get("workers");
                if (p instanceof Number) b.parallelism(((Number) p).intValue());
            }

            // ── R171a: dfaParallelism (DFA engine worklist parallelism) ──
            // Top-level scalar only — different concept from `parallelism`
            // (which sizes the TAC build + emit pool), so it gets its own key.
            Object dpar = map.get("dfaParallelism");
            if (dpar instanceof Number) {
                b.dfaParallelism(((Number) dpar).intValue());
            }

            // ── R171b: bbParallelism (per-instruction checker dispatch) ──
            // Distinct from dfaParallelism (per-function worklist) and
            // parallelism (TAC build pool). Top-level scalar.
            Object bbpar = map.get("bbParallelism");
            if (bbpar instanceof Number) {
                b.bbParallelism(((Number) bbpar).intValue());
            }

            // ── R171c: solverParallelism (solver post-pass) ──
            // Distinct from bbParallelism (per-instruction dispatch) and
            // dfaParallelism (per-function worklist). Top-level scalar.
            Object solpar = map.get("solverParallelism");
            if (solpar instanceof Number) {
                b.solverParallelism(((Number) solpar).intValue());
            }

            // ── language standard / builtin headers (top-level or under parser) ──
            Object std = map.get("languageStandard");
            if (std == null && map.get("parser") instanceof Map) {
                std = ((Map<String, Object>) map.get("parser")).get("languageStandard");
            }
            if (std != null) b.languageStandard((String) std);
            Object useBuiltin = map.get("useBuiltinHeaders");
            if (useBuiltin == null && map.get("parser") instanceof Map) {
                useBuiltin = ((Map<String, Object>) map.get("parser")).get("useBuiltinHeaders");
            }
            if (useBuiltin instanceof Boolean) b.useBuiltinHeaders((Boolean) useBuiltin);
            // ── R612: forced Clang target triple ──
            Object tgt = map.get("target");
            if (tgt == null && map.get("parser") instanceof Map) {
                tgt = ((Map<String, Object>) map.get("parser")).get("target");
            }
            if (tgt instanceof String) b.target((String) tgt);
            // ── the compile-command capture tool ──
            Object ccap = map.get("ccap");
            if (ccap == null && map.get("parser") instanceof Map) {
                ccap = ((Map<String, Object>) map.get("parser")).get("ccap");
            }
            if (ccap instanceof String) b.ccap(Path.of((String) ccap));
            Object fpe = map.get("failOnParseError");
            if (fpe == null && map.get("parser") instanceof Map) {
                fpe = ((Map<String, Object>) map.get("parser")).get("failOnParseError");
            }
            if (fpe instanceof Boolean) b.failOnParseError((Boolean) fpe);

            // ── R608: TAC generation backend (top-level or under parser) ──
            Object fe = map.get("frontend");
            if (fe == null && map.get("parser") instanceof Map) {
                fe = ((Map<String, Object>) map.get("parser")).get("frontend");
            }
            if (fe instanceof String) {
                b.frontend(parseFrontend((String) fe));
            }

            // ── output-options (top-level flat style) ──
            Object oo = map.get("output-options");
            if (oo instanceof Map) {
                @SuppressWarnings("unchecked")
                Map<String, Object> oom = (Map<String, Object>) oo;
                Object n = oom.get("ndjson");
                if (n instanceof Boolean) b.streamNdjson((Boolean) n);
                Object pp = oom.get("pretty");
                if (pp instanceof Boolean) b.prettyPrint((Boolean) pp);
                Object lp = oom.get("logProgress");
                if (lp instanceof Boolean) b.logProgress((Boolean) lp);
            }

            // ── R307: the coding standards the scan reports against ──
            Object stds = map.get("standards");
            if (stds instanceof List) {
                for (Object o : (List<?>) stds) {
                    if (o != null) b.standard(String.valueOf(o));
                }
            } else if (stds instanceof String) {
                b.standard((String) stds);
            }

            // ── R310: the AST rule set ──
            Object ast = map.get("astRules");
            if (ast == null) ast = map.get("ast-rules");
            if (ast instanceof Boolean) b.astRules((Boolean) ast);

            // ── macros ──
            if (map.get("macros") instanceof Map) {
                @SuppressWarnings("unchecked")
                Map<String, Object> macros = (Map<String, Object>) map.get("macros");
                Map<String, String> flat = new LinkedHashMap<>();
                for (var e : macros.entrySet()) {
                    flat.put(e.getKey(), String.valueOf(e.getValue()));
                }
                b.macros(flat);
            }

            // ── include_paths ──
            if (map.get("include_paths") instanceof List) {
                @SuppressWarnings("unchecked")
                List<Object> ips = (List<Object>) map.get("include_paths");
                b.includePaths(ips.stream()
                        .map(ScanConfig::asPath)
                        .toList());
            }

            // ── output (already handled above in flat form) ──
            // ── cache (already handled above) ──
            // ── parallel (already handled above) ──

            // ── macros ──
            if (map.get("macros") instanceof Map) {
                @SuppressWarnings("unchecked")
                Map<String, Object> macros = (Map<String, Object>) map.get("macros");
                Map<String, String> flat = new LinkedHashMap<>();
                for (var e : macros.entrySet()) {
                    flat.put(e.getKey(), String.valueOf(e.getValue()));
                }
                b.macros(flat);
            }

            // ── include_paths (legacy) or includes (top-level) ──
            Object ips = map.get("includes");
            if (ips == null) ips = map.get("include_paths");
            if (ips instanceof List) {
                @SuppressWarnings("unchecked")
                List<Object> ipList = (List<Object>) ips;
                b.includePaths(ipList.stream()
                        .map(ScanConfig::asPath)
                        .toList());
            }

            // ── rules ──
            if (map.get("rules") instanceof List) {
                @SuppressWarnings("unchecked")
                List<Object> rules = (List<Object>) map.get("rules");
                for (Object r0 : rules) {
                    if (!(r0 instanceof Map)) continue;
                    @SuppressWarnings("unchecked")
                    Map<String, Object> r1 = (Map<String, Object>) r0;
                    Object idSpec = r1.get("id");
                    Object name = r1.get("name");
                    Object cls = r1.get("class");
                    Object desc = r1.get("description");
                    Object sev = r1.get("severity");
                    Object cwe = r1.get("cwe");
                    Object tags = r1.get("tags");
                    Object enabled = r1.get("enabled");
                    Object checkerId = r1.get("checker_id");
                    io.github.maijunsec.fathom.dfa.rule.RuleId rid;
                    if (idSpec instanceof String s && s.indexOf(',') > 0) {
                        rid = io.github.maijunsec.fathom.dfa.rule.RuleId.parse(s);
                    } else if (idSpec instanceof String s) {
                        rid = new io.github.maijunsec.fathom.dfa.rule.RuleId(
                                java.util.UUID.fromString(s),
                                (String) name);
                    } else {
                        continue;
                    }
                    io.github.maijunsec.fathom.dfa.rule.RuleDef.Builder rb =
                            io.github.maijunsec.fathom.dfa.rule.RuleDef.builder()
                                    .id(rid)
                                    .javaClass((String) cls)
                                    .description((String) desc)
                                    .severity(sev == null ? null
                                            : io.github.maijunsec.fathom.reporter.Finding.Severity.valueOf(
                                                    ((String) sev).toUpperCase()));
                    if (cwe instanceof List) {
                        rb.cwe(((List<?>) cwe).stream()
                                .map(String::valueOf).toList());
                    }
                    if (tags instanceof List) {
                        rb.tags(((List<?>) tags).stream()
                                .map(String::valueOf).toList());
                    }
                    rb.enabled(enabled == null || (Boolean) enabled);
                    if (checkerId != null) rb.checkerIdOverride((String) checkerId);
                    b.addRule(rb.build());
                }
            }
        } catch (java.io.IOException ex) {
            throw new java.io.UncheckedIOException(ex);
        } finally {
            if (r != null) {
                try { r.close(); } catch (java.io.IOException ignored) {}
            }
        }
        return b;
    }

    private static Path asPath(Object o) {
        if (o instanceof Path p) return p;
        return Path.of(String.valueOf(o));
    }

    /**
     * Parse a backend selector into a {@link Frontend}.
     * Accepts {@code clang} and {@code cdt} (case-insensitive);
     * anything else falls back to {@link Frontend#CLANG}, the default.
     */
    public static Frontend parseFrontend(String s) {
        if (s == null) {
            return Frontend.CLANG;
        }
        return switch (s.trim().toLowerCase(java.util.Locale.ROOT)) {
            case "cdt", "eclipse", "eclipse-cdt" -> Frontend.CDT;
            default -> Frontend.CLANG;
        };
    }

    /** Parse a YAML-supplied format string into an
     *  {@link OutputFormat}. Accepts the same forms as
     *  {@code --format}: {@code auto|ndjson|json|sarif}
     *  (case-insensitive). Unknown values fall through to
     *  {@code AUTO} so the extension-based inference
     *  still applies. */
    private static OutputFormat parseFormat(String s) {
        if (s == null) return OutputFormat.AUTO;
        switch (s.toLowerCase()) {
            case "auto":                return OutputFormat.AUTO;
            case "ndjson":              return OutputFormat.NDJSON;
            case "json":
            case "aggregate-json":
            case "aggregate_json":      return OutputFormat.AGGREGATE_JSON;
            case "sarif":               return OutputFormat.SARIF;
            default:                    return OutputFormat.AUTO;
        }
    }

    public static Builder builder() { return new Builder(); }

    /** Mutable builder. Every setter is a no-op on a
     *  null input so the CLI's partial parses can safely
     *  call any setter. */
    public static final class Builder {
        private Path input;
        private Path outputPath;
        private Path cacheDir = Path.of("./.fathom-cache");
        private io.github.maijunsec.fathom.dfa.rule.RuleRegistry rules;
        private List<io.github.maijunsec.fathom.dfa.rule.RuleId> enabledRuleIds;
        private int parallelism = 0;   // auto
        /** R171a: DFA engine worklist worker count; <= 0 means sequential (default 1). */
        private int dfaParallelism = 0;
        /** R171b: per-instruction checker dispatch worker count; <= 0 means
         *  sequential (default 1). See {@link #bbParallelism()}. */
        private int bbParallelism = 0;
        /** R171c: solver post-pass worker count; <= 0 means sequential
         *  (default 1). See {@link #solverParallelism()}. */
        private int solverParallelism = 0;
        /** R172e+1: path-verdict cache enabled (default false; pass
         *  --path-cache to enable for big codebases). */
        private boolean pathVerdictCache = false;
        /** R188a: reverse-validate post-pass enabled (default false). */
        private boolean reverseValidate = false;
        /** R261: class-hierarchy dispatch enabled (default false). */
        private boolean chaDispatch = false;
        /** R262: allocation-driven member dispatch enabled (default false). */
        private boolean memberDispatch = false;
        /** R191: per-function DFA progress log enabled (default false). */
        private boolean dfaProgress = false;
        /** R203: top-N slowest functions to print at run end. */
        private int dfaProgressTopN = 0;
        /** R204: context-sensitivity depth (k=0..3). Default 0. */
        private int contextK = 0;
        private Map<String, String> macros = new LinkedHashMap<>();
        private List<Path> includePaths = new java.util.ArrayList<>();
        private String languageStandard;
        /** R608: TAC generation backend; default {@link Frontend#CLANG}. */
        private Frontend frontend = Frontend.CLANG;
        private boolean useBuiltinHeaders = true;
        /** R612: forced Clang target triple; {@code null} = derive from the
         *  compile database. */
        private String target;
        /** The compile-command capture tool; {@code null} = discover it. */
        private Path ccap;
        private boolean streamNdjson = true;
        private boolean failOnParseError = false;
        private boolean logProgress = true;
        private boolean prettyPrint = true;
        private OutputFormat outputFormat = OutputFormat.AUTO;
        private String changedSince;
        private Path baselineFile;
        /** R307: the coding standards the scan reports against. */
        private List<String> standards = new java.util.ArrayList<>();
        /** R310: run the AST rule set. Off by default. */
        private boolean astRules = false;

        public Builder input(Path p) { this.input = p; return this; }
        public Builder outputPath(Path p) { this.outputPath = p; return this; }
        public Builder cacheDir(Path p) { this.cacheDir = p; return this; }
        public Builder rules(io.github.maijunsec.fathom.dfa.rule.RuleRegistry r) { this.rules = r; return this; }
        public Builder addRule(io.github.maijunsec.fathom.dfa.rule.RuleDef d) {
            if (this.rules == null) {
                this.rules = io.github.maijunsec.fathom.dfa.rule.RuleRegistry.withBuiltinDefaults();
            }
            this.rules = io.github.maijunsec.fathom.dfa.rule.RuleRegistry.builder()
                    .addAll(this.rules.rules())
                    .add(d)
                    .build();
            return this;
        }
        public Builder enabledRuleIds(List<io.github.maijunsec.fathom.dfa.rule.RuleId> ids) {
            this.enabledRuleIds = ids; return this;
        }
        /** R307: the coding standards the scan reports against. */
        public Builder standards(List<String> ids) {
            this.standards = ids == null
                    ? new java.util.ArrayList<>() : new java.util.ArrayList<>(ids);
            return this;
        }
        /** R307: add one coding standard to the scan. */
        public Builder standard(String id) {
            if (id != null && !id.isBlank()) this.standards.add(id);
            return this;
        }
        /** R310: run the AST rule set as part of the scan. */
        public Builder astRules(boolean b) { this.astRules = b; return this; }
        /** R310: whether the AST rule set runs in this scan. */
        public boolean astRules() { return this.astRules; }
        public Builder parallelism(int n) { this.parallelism = n; return this; }
        /** R171a: DFA engine worklist worker count (1 = sequential). */
        public Builder dfaParallelism(int n) { this.dfaParallelism = n; return this; }
        /** R171b: per-instruction checker dispatch worker count (1 = sequential). */
        public Builder bbParallelism(int n) { this.bbParallelism = n; return this; }
        /** R171c: solver post-pass worker count (1 = sequential). */
        public Builder solverParallelism(int n) { this.solverParallelism = n; return this; }
        /** R172e+1: enable / disable path-verdict cache. */
        public Builder pathVerdictCache(boolean enabled) { this.pathVerdictCache = enabled; return this; }
        /** R188a: enable / disable reverse-validate post-pass. */
        public Builder reverseValidate(boolean enabled) { this.reverseValidate = enabled; return this; }
        /** R261: enable / disable class-hierarchy dispatch. */
        public Builder chaDispatch(boolean enabled) { this.chaDispatch = enabled; return this; }
        /** R262: enable / disable allocation-driven member dispatch. */
        public Builder memberDispatch(boolean enabled) { this.memberDispatch = enabled; return this; }
        /** R191: enable / disable per-function DFA progress log. */
        public Builder dfaProgress(boolean enabled) { this.dfaProgress = enabled; return this; }
        /** R203: how many of the slowest functions to print
         *  at the end of the run (default 0 = no report). */
        public Builder dfaProgressTopN(int n) { this.dfaProgressTopN = Math.max(0, n); return this; }
        /** R204: context-sensitivity depth (k=0..3). Default 0. */
        public Builder contextK(int k) { this.contextK = Math.max(0, k); return this; }
        /** Replace the macro map. (Prefer {@link #addMacro}
         *  for partial updates from the CLI.) */
        public Builder macros(Map<String, String> m) {
            this.macros = new LinkedHashMap<>(m);
            return this;
        }
        /** Add a single macro. Existing entries with the
         *  same key are replaced. */
        public Builder addMacro(String name, String value) {
            this.macros.put(name, value);
            return this;
        }
        public Builder includePaths(List<Path> p) {
            this.includePaths = new java.util.ArrayList<>(p);
            return this;
        }
        public Builder addIncludePath(Path p) {
            this.includePaths.add(p);
            return this;
        }
        public Builder languageStandard(String s) { this.languageStandard = s; return this; }
        /** R608: choose the TAC generation backend. */
        public Builder frontend(Frontend f) { this.frontend = f; return this; }
        /** The TAC generation backend this builder will build with. */
        public Frontend frontend() { return this.frontend; }
        public Builder useBuiltinHeaders(boolean b) { this.useBuiltinHeaders = b; return this; }
        /** R612: force a Clang target triple (e.g. {@code x86_64-unknown-linux-gnu}). */
        public Builder target(String t) { this.target = t; return this; }
        /** The compile-command capture tool to use. */
        public Builder ccap(Path p) { this.ccap = p; return this; }
        public Builder streamNdjson(boolean b) { this.streamNdjson = b; return this; }
        public Builder failOnParseError(boolean b) { this.failOnParseError = b; return this; }
        public Builder logProgress(boolean b) { this.logProgress = b; return this; }
        public Builder prettyPrint(boolean b) { this.prettyPrint = b; return this; }
        public Builder outputFormat(OutputFormat f) { this.outputFormat = f; return this; }
        public Builder changedSince(String ref) { this.changedSince = ref; return this; }
        public Builder baselineFile(Path p) { this.baselineFile = p; return this; }

        public ScanConfig build() { return new ScanConfig(this); }
    }
}
