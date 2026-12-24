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

import java.io.PrintStream;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import io.github.maijunsec.fathom.dfa.rule.RuleId;

/**
 * CLI entry point for {@code fathom-scan}.
 *
 * <h2>Usage</h2>
 * <pre>
 *   fathom-scan [--config fathom.yaml] [--rule NAME_OR_UUID]...
 *               [--input PATH] [--output PATH] [--cache PATH]
 *               [--define KEY=VALUE] [--include PATH]
 *               [--std c++17] [--no-builtin-headers] [--target TRIPLE]
 *               [--ccap PATH]
 *               [--frontend clang|cdt]
 *               [--parallel N] [--dfa-parallel N] [--bb-parallel N] [--solver-parallel N]
 *               [--aggregate-json] [--pretty] [--quiet]
 *               [--help] [--version]
 * </pre>
 *
 * <h2>Argument resolution</h2>
 * <p>Three sources of configuration, applied in this
 * order (later wins):</p>
 * <ol>
 *   <li>Built-in defaults ({@link ScanConfig#defaults()}).</li>
 *   <li>YAML file passed via {@code --config} (or the
 *       implicit {@code ./fathom.yaml}).</li>
 *   <li>CLI flags.</li>
 * </ol>
 *
 * <h2>Exit codes</h2>
 * <ul>
 *   <li>{@code 0} &mdash; at least one TU scanned
 *       successfully (whether findings were produced or
 *       not is a separate axis; use the JSON report's
 *       {@code summary.findings} field).</li>
 *   <li>{@code 1} &mdash; input / output / configuration
 *       problem (parse error, missing path, etc.).</li>
 *   <li>{@code 2} &mdash; per-checker errors so severe the
 *       run was aborted.</li>
 * </ul>
 */
public final class ScanMain {

    private ScanMain() {}

    public static void main(String[] args) throws Exception {
        int code = run(args, System.out, System.err);
        System.exit(code);
    }

    /** Library entry: same as {@link #main(String[])} but
     *  lets the caller route log output and inspect the
     *  exit code without using {@link System#exit}. */
    public static int run(String[] args, PrintStream out, PrintStream err)
            throws java.io.IOException {
        ParsedArgs parsed = parseArgs(args, err);
        if (parsed == null) return 1;
        if (parsed.help) { printUsage(out); return 0; }
        if (parsed.version) {
            out.println("fathom-scan " + version());
            return 0;
        }
        ScanConfig cfg = parsed.config.build();
        return new ScanRunner(cfg, out).run();
    }

    /** Engine version string. Public so output back-ends
     *  (e.g. {@code SarifEmitter}) can stamp it into the
     *  report header. */
    public static String version() { return "1.0.0-SNAPSHOT"; }

    private static ParsedArgs parseArgs(String[] args, PrintStream err) {
        ParsedArgs pa = new ParsedArgs();
        int i = 0;
        while (i < args.length) {
            String a = args[i];
            switch (a) {
                case "-h":
                case "--help":
                    pa.help = true; i++; break;
                case "-V":
                case "--version":
                    pa.version = true; i++; break;
                case "-c":
                case "--config":
                    if (i + 1 >= args.length) { err.println("--config requires a path"); return null; }
                    pa.config = ScanConfig.loadFromYaml(Path.of(args[++i]));
                    i++; break;
                case "-i":
                case "--input":
                    if (i + 1 >= args.length) { err.println("--input requires a path"); return null; }
                    pa.setInput(Path.of(args[++i]));
                    i++; break;
                case "-o":
                case "--output":
                    if (i + 1 >= args.length) { err.println("--output requires a path"); return null; }
                    pa.config.outputPath(Path.of(args[++i]));
                    i++; break;
                case "--cache":
                    if (i + 1 >= args.length) { err.println("--cache requires a path"); return null; }
                    pa.config.cacheDir(Path.of(args[++i]));
                    i++; break;
                case "--no-cache":
                    pa.config.cacheDir(null);
                    i++; break;
                case "-r":
                case "--rule": {
                    if (i + 1 >= args.length) { err.println("--rule requires a name or UUID"); return null; }
                    // Defer the lookup until we have a built config
                    // (so the rule registry is available).
                    if (pa.pendingRuleSpecs == null) pa.pendingRuleSpecs = new ArrayList<>();
                    pa.pendingRuleSpecs.add(args[++i]);
                    i++; break;
                }
                case "--standard": {
                    if (i + 1 >= args.length) { err.println("--standard requires a standard id"); return null; }
                    String std = args[++i];
                    if (!ScanRunner.supportedStandards().contains(std)) {
                        err.println("unknown standard: " + std
                                + " (supported: " + ScanRunner.supportedStandards() + ")");
                        return null;
                    }
                    pa.config.standard(std);
                    i++; break;
                }
                case "--ast-rules": {
                    // R310: run the AST rule set as part of this scan.
                    pa.config.astRules(true);
                    i++; break;
                }
                case "--define": {
                    if (i + 1 >= args.length) { err.println("--define requires KEY=VALUE"); return null; }
                    String dv = args[++i];
                    int eq = dv.indexOf('=');
                    if (eq <= 0) { err.println("--define expects KEY=VALUE, got: " + dv); return null; }
                    pa.config.addMacro(dv.substring(0, eq), dv.substring(eq + 1));
                    i++; break;
                }
                case "--include": {
                    if (i + 1 >= args.length) { err.println("--include requires a path"); return null; }
                    pa.config.addIncludePath(Path.of(args[++i]));
                    i++; break;
                }
                case "--std":
                    if (i + 1 >= args.length) { err.println("--std requires a value"); return null; }
                    pa.config.languageStandard(args[++i]);
                    i++; break;
                case "--frontend": {
                    if (i + 1 >= args.length) { err.println("--frontend requires a value (clang|cdt)"); return null; }
                    String fe = args[++i];
                    if (!fe.equalsIgnoreCase("clang") && !fe.equalsIgnoreCase("cdt")) {
                        err.println("--frontend expects clang|cdt, got: " + fe);
                        return null;
                    }
                    pa.config.frontend(ScanConfig.parseFrontend(fe));
                    i++; break;
                }
                case "--no-builtin-headers":
                    pa.config.useBuiltinHeaders(false);
                    i++; break;
                case "--target":
                    if (i + 1 >= args.length) { err.println("--target requires a value"); return null; }
                    pa.config.target(args[++i]);
                    i++; break;
                case "--ccap":
                    if (i + 1 >= args.length) { err.println("--ccap requires a path"); return null; }
                    pa.config.ccap(Path.of(args[++i]));
                    i++; break;
                case "--changed-since": {
                    if (i + 1 >= args.length) { err.println("--changed-since requires a git ref (e.g. HEAD~1, main, <sha>)"); return null; }
                    pa.config.changedSince(args[++i]);
                    i++; break;
                }
                case "--baseline": {
                    if (i + 1 >= args.length) { err.println("--baseline requires a SARIF file path"); return null; }
                    pa.config.baselineFile(Path.of(args[++i]));
                    i++; break;
                }
                case "-p":
                case "--parallel":
                    if (i + 1 >= args.length) { err.println("--parallel requires N"); return null; }
                    try { pa.config.parallelism(Integer.parseInt(args[++i])); }
                    catch (NumberFormatException ex) { err.println("invalid --parallel: " + args[i-1]); return null; }
                    i++; break;
                case "--dfa-parallel":
                    if (i + 1 >= args.length) { err.println("--dfa-parallel requires N"); return null; }
                    try { pa.config.dfaParallelism(Integer.parseInt(args[++i])); }
                    catch (NumberFormatException ex) { err.println("invalid --dfa-parallel: " + args[i-1]); return null; }
                    i++; break;
                case "--bb-parallel":
                    if (i + 1 >= args.length) { err.println("--bb-parallel requires N"); return null; }
                    try { pa.config.bbParallelism(Integer.parseInt(args[++i])); }
                    catch (NumberFormatException ex) { err.println("invalid --bb-parallel: " + args[i-1]); return null; }
                    i++; break;
                case "--solver-parallel":
                    if (i + 1 >= args.length) { err.println("--solver-parallel requires N"); return null; }
                    try { pa.config.solverParallelism(Integer.parseInt(args[++i])); }
                    catch (NumberFormatException ex) { err.println("invalid --solver-parallel: " + args[i-1]); return null; }
                    i++; break;
                case "--no-path-cache":
                    pa.config.pathVerdictCache(false);
                    i++; break;
                case "--path-cache":
                    pa.config.pathVerdictCache(true);
                    i++; break;
                case "--reverse-validate":
                    pa.config.reverseValidate(true);
                    i++; break;
                case "--cha-dispatch":
                    pa.config.chaDispatch(true);
                    i++; break;
                case "--member-dispatch":
                    pa.config.memberDispatch(true);
                    i++; break;
                case "--dfa-progress":
                    pa.config.dfaProgress(true);
                    i++; break;
                case "--dfa-progress-top":
                    if (i + 1 >= args.length) {
                        err.println("--dfa-progress-top requires an integer argument");
                        return null;
                    }
                    try {
                        pa.config.dfaProgressTopN(Integer.parseInt(args[i + 1]));
                    } catch (NumberFormatException nfe) {
                        err.println("--dfa-progress-top: invalid integer '"
                                + args[i + 1] + "'");
                        return null;
                    }
                    i += 2; break;
                case "--context-k":
                    if (i + 1 >= args.length) {
                        err.println("--context-k requires an integer argument (0..3)");
                        return null;
                    }
                    try {
                        int k = Integer.parseInt(args[i + 1]);
                        if (k < 0 || k > 3) {
                            err.println("--context-k must be 0..3 (got " + k + ")");
                            return null;
                        }
                        pa.config.contextK(k);
                    } catch (NumberFormatException nfe) {
                        err.println("--context-k: invalid integer '"
                                + args[i + 1] + "'");
                        return null;
                    }
                    i += 2; break;
                case "--aggregate-json":
                    pa.config.streamNdjson(false);
                    i++; break;
                case "--format": {
                    if (i + 1 >= args.length) { err.println("--format requires a value"); return null; }
                    String f = args[++i];
                    switch (f.toLowerCase()) {
                        case "auto" -> pa.config.outputFormat(ScanConfig.OutputFormat.AUTO);
                        case "ndjson" -> pa.config.outputFormat(ScanConfig.OutputFormat.NDJSON);
                        case "json", "aggregate-json" ->
                                pa.config.outputFormat(ScanConfig.OutputFormat.AGGREGATE_JSON);
                        case "sarif" -> pa.config.outputFormat(ScanConfig.OutputFormat.SARIF);
                        default -> {
                            err.println("--format expects auto|ndjson|json|sarif, got: " + f);
                            return null;
                        }
                    }
                    i++; break;
                }
                case "--pretty":
                    pa.config.prettyPrint(true);
                    i++; break;
                case "--no-pretty":
                    pa.config.prettyPrint(false);
                    i++; break;
                case "-q":
                case "--quiet":
                    pa.config.logProgress(false);
                    i++; break;
                case "--fail-on-parse-error":
                    pa.config.failOnParseError(true);
                    i++; break;
                default:
                    if (a.startsWith("-")) {
                        err.println("unknown flag: " + a);
                        return null;
                    }
                    // First non-flag is the input.
                    if (!pa.hasInput()) {
                        pa.setInput(Path.of(a));
                    } else {
                        err.println("unexpected positional argument: " + a);
                        return null;
                    }
                    i++; break;
            }
        }
        if (pa.help || pa.version) return pa; // help/version don't need an input
        if (!pa.hasInput()) {
            err.println("missing input (--input PATH or pass a positional argument)");
            return null;
        }
        // Resolve the --rule specs against the now-built registry.
        if (pa.pendingRuleSpecs != null) {
            ScanConfig tmp = pa.config.build();
            for (String spec : pa.pendingRuleSpecs) {
                RuleId rid = resolveRuleId(spec, tmp);
                if (rid == null) {
                    err.println("unknown rule: " + spec
                            + " (use --rule NAME or --rule UUID, or list built-ins)");
                    return null;
                }
                if (pa.enabledIds == null) pa.enabledIds = new ArrayList<>();
                pa.enabledIds.add(rid);
            }
        }
        if (pa.enabledIds != null) pa.config.enabledRuleIds(pa.enabledIds);
        return pa;
    }

    private static RuleId resolveRuleId(String spec, ScanConfig cfg) {
        // Try by name (case-insensitive).
        var byName = cfg.rules().byName(spec.toUpperCase());
        if (byName.isPresent()) return byName.get().id();
        // R310: an AST rule may be named by its content id
        // ("octal-constant"), which is the id the rule itself uses and
        // the one `fathom-ast-scan` prints.
        var byContentId = cfg.rules().byName(
                AstRules.NAME_PREFIX + spec.toUpperCase().replace('-', '_'));
        if (byContentId.isPresent()) return byContentId.get().id();
        // Try as UUID.
        try { return new RuleId(UUID.fromString(spec), spec); }
        catch (IllegalArgumentException ignored) {}
        // Try as "uuid,name".
        try { return RuleId.parse(spec); }
        catch (IllegalArgumentException ignored) {}
        return null;
    }

    private static void printUsage(PrintStream out) {
        out.println("Usage: fathom-scan [options] <input>");
        out.println();
        out.println("Scan a C/C++ project for security issues. Outputs SARIF / JSON / NDJSON.");
        out.println();
        out.println("Arguments:");
        out.println("  <input>              Project root, compile_commands.json, or a single .c/.cpp file.");
        out.println();
        out.println("Configuration:");
        out.println("  -c, --config FILE     Load YAML config (merged with --rule etc).");
        out.println("  -i, --input PATH     Project root / compile_commands.json / file (overrides config).");
        out.println("  -o, --output PATH     Report output (default: stdout). .sarif / .ndjson / .json");
        out.println("                          extension picks the format unless --format is given.");
        out.println("      --cache PATH     TAC cache directory (default: ./.fathom-cache).");
        out.println("      --no-cache       Disable the TAC cache.");
        out.println("      --define KEY=VAL  Add a pre-defined macro (overrides builtins).");
        out.println("      --include PATH   Add an -I include directory.");
        out.println("      --std STD        C/C++ language standard (e.g. c++17, c11).");
        out.println("      --no-builtin-headers  Don't force-include the modeled system headers.");
        out.println("      --target TRIPLE  Clang target triple (e.g. x86_64-unknown-linux-gnu).");
        out.println("                      Default: derived from the compile database's compiler.");
        out.println("      --ccap PATH     The compile-command capture tool to use.");
        out.println("                      It captures the build's compile commands and");
        out.println("                      converts them into a clang-style compilation");
        out.println("                      database. Default: discovered (FATHOM_CCAP).");
        out.println("      --frontend WHAT  TAC generation backend: clang (default) or cdt.");
        out.println("                      clang reads the JSON compilation database through libclang;");
        out.println("                      cdt uses the Eclipse CDT frontend.");
        out.println();
        out.println("Incremental (R123, CI-friendly):");
        out.println("      --changed-since REF  Scan only files changed since REF (git ref, e.g. HEAD~1, main).");
        out.println("                              Runs 'git diff --name-only REF' under the input root.");
        out.println("                              Falls back to a full scan with a warning if not a git repo.");
        out.println("      --baseline FILE      Suppress findings that already appear in FILE (SARIF 2.1.0).");
        out.println("                              Match key: ruleId + filePath + startLine. CI baseline comparison.");
        out.println();
        out.println("Rules:");
        out.println("  -r, --rule NAME_OR_UUID  Enable one rule (repeat for many).");
        out.println("                            Accepts the rule's UPPER_SNAKE_CASE name,");
        out.println("                            its UUID, or the 'uuid,name' combined form.");
        out.println("                            Only the named rules run.");
        out.println("                            By default every built-in rule runs.");
        out.println("      --standard ID       Report against a coding standard (repeat for many).");
        out.println("                            A standard is a profile: its rules run in");
        out.println("                            place of the built-in rules they stand for,");
        out.println("                            so a defect is reported once, under the");
        out.println("                            standard's section.");
        for (String std : ScanRunner.supportedStandards()) {
            out.println("                              " + std);
        }
        out.println("      --ast-rules       Run the AST rule set (the coding-standard");
        out.println("                         rules that read the syntax tree).");
        out.println("                         Off by default. The AST track parses");
        out.println("                         the source as written, so it works");
        out.println("                         with either TAC backend.");
        out.println("                         A single AST rule can be named with");
        out.println("                         --rule, by its content id or by name:");
        out.println("                         --rule octal-constant,");
        out.println("                         --rule AST_OCTAL_CONSTANT.");
        out.println();
        out.println("Execution:");
        out.println("  -p, --parallel N     Worker pool size (default: # CPUs).");
        out.println("      --dfa-parallel N DFA engine per-function worklist parallelism (default: 1,");
        out.println("                          i.e. sequential RPO walk). > 1 enables a Kahn-style");
        out.println("                          worklist over the call graph (callees finish before");
        out.println("                          callers). Safe for acyclic call graphs; cycles fall back");
        out.println("                          to sequential within the SCC.");
        out.println("      --bb-parallel N  Per-instruction checker dispatch parallelism (default: 1,");
        out.println("                          i.e. sequential dispatch). > 1 fans out each per-instruction");
        out.println("                          loop (init/check/exit state) and the per-block checkTerminator");
        out.println("                          across N ForkJoinPool workers. Independent of --dfa-parallel.");
        out.println("      --solver-parallel N Solver post-pass parallelism (default: 1, i.e. sequential Z3");
        out.println("                          verification). > 1 fans out every collected SuspiciousPath across");
        out.println("                          N ForkJoinPool workers, each holding its own Z3 Context. Findings");
        out.println("                          are still emitted in original order. Independent of --bb-parallel.");
        out.println("      --no-path-cache   Disable the path-verdict cache (default: disabled, no flag needed).");
        out.println("      --path-cache      Enable the path-verdict cache (R172e+1). Useful on big codebases");
        out.println("      --dfa-progress    Enable R191 per-function DFA progress log. Emits a line every 100");
        out.println("                          functions with N/M done. Default: off. Opt-in for big codebases");
        out.println("                          where the DFA start time is the bottleneck.");
        out.println("      --dfa-progress-top N  With --dfa-progress, also print a top-N slowest functions");
        out.println("                          report at run end. Default 0 (no report). Example: --dfa-progress");
        out.println("                          --dfa-progress-top 10 prints the 10 slowest functions and their ms.");
        out.println("      --context-k N        Set context-sensitivity depth (0..3, default 0). k=0 is");
        out.println("                          context-insensitive (R28 baseline). k=1 is 1-CFA: each");
        out.println("                          function instance is partitioned by its most recent caller.");
        out.println("                          k=2 / k=3 add more context layers. Larger k gives more");
        out.println("                          precision (drops cross-function FPs) at the cost of exponentially");
        out.println("                          more memory and time. k<=3 is recommended; k=1 is the typical pick.");
        out.println("      --reverse-validate Enable R188a reverse-validate post-pass (default: off). Drops");
        out.println("                          taint paths whose sink argument has no reachable taint source");
        out.println("                          in the caller. Pure-Java CFG walk, no Z3 init; runs between the");
        out.println("                          forward DFA and the Z3 solver post-pass. Typical drop: 20-40%");
        out.println("                          of taint paths on real codebases.");
        out.println("      --cha-dispatch     Enable R261 class-hierarchy dispatch (default: off). A member");
        out.println("                          call is resolved to the definition in the static type of");
        out.println("                          its receiver, the overrides below that type are kept as");
        out.println("                          candidates, and the analysis reaches them too. Widens what");
        out.println("                          the call graph covers; see docs/R261-CHA-DISPATCH-2026-12-09.md.");
        out.println("      --member-dispatch Enable R262 allocation-driven member dispatch (default: off).");
        out.println("                          A member call is resolved to the definition in the class its");
        out.println("                          receiver was allocated as - the class the program actually");
        out.println("                          runs - and falls back to the class hierarchy when the");
        out.println("                          allocation says nothing. Narrows what the call graph covers;");
        out.println("                          see docs/R262-MEMBER-DISPATCH-2026-12-09.md.");
        out.println("                          (curl, etc.) with many recurring (sinkVar, path conditions)");
        out.println("                          patterns. Default: disabled because on small codebases (zlib,");
        out.println("                          2702 findings, 0 cache hits) the cache adds 30-40% overhead.");
        out.println("  -q, --quiet          Suppress progress output on stderr.");
        out.println("      --format FMT     Output format: auto|ndjson|json|sarif (default: auto).");
        out.println("                          'auto' infers from --output's extension; .sarif -> SARIF,");
        out.println("                          .ndjson -> NDJSON, .json -> aggregate JSON, otherwise NDJSON.");
        out.println("      --aggregate-json Emit a single JSON document (alias for --format json).");
        out.println("      --pretty         Pretty-print JSON (default: on for aggregate, off for NDJSON).");
        out.println("      --no-pretty      Force single-line JSON.");
        out.println("      --fail-on-parse-error  Treat a TU parse failure as a fatal error.");
        out.println();
        out.println("Output:");
        out.println("  stdout (no -o)         Streamed NDJSON to console (CI-friendly).");
        out.println("  report.sarif           SARIF 2.1.0 (code-scanning services, issue trackers, IDEs).");
        out.println("  report.json            Aggregate JSON document.");
        out.println("  report.ndjson          One finding per line, plus a rules preamble");
        out.println("                         and a summary postamble.");
        out.println();
        out.println("Other:");
        out.println("  -h, --help            Show this help.");
        out.println("  -V, --version         Print the engine version and exit.");
        out.println();
        out.println("Examples:");
        out.println("  fathom-scan --std c++17 --rule NULL_POINTER_DEREFERENCE -r USE_AFTER_FREE ./src");
        out.println("  fathom-scan -c fathom.yaml -o report.sarif");
        out.println("  fathom-scan compile_commands.json -o build.sarif --format sarif");
        out.println("  # CI: only diff against main, suppress unchanged findings");
        out.println("  fathom-scan --changed-since main --baseline previous.sarif ./src -o diff.sarif");
    }

    /** Per-invocation parse result. We mutate the
     *  {@code config} builder in place and capture the
     *  enabled-id list separately. */
    private static final class ParsedArgs {
        ScanConfig.Builder config = ScanConfig.loadFromYaml(null);
        Path inputExplicit;     // tracks the input even if Builder.input() has no getter
        List<RuleId> enabledIds;
        List<String> pendingRuleSpecs;  // raw --rule args; resolved after build()
        boolean help;
        boolean version;

        void setInput(Path p) {
            inputExplicit = p;
            config.input(p);
        }
        boolean hasInput() { return inputExplicit != null; }
    }
}
