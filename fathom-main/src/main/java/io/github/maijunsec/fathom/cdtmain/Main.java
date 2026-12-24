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
package io.github.maijunsec.fathom.cdtmain;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import io.github.maijunsec.fathom.cdtparser.project.CdtProjectParser;
import io.github.maijunsec.fathom.cdtparser.project.ParseOptions;
import io.github.maijunsec.fathom.cdtparser.project.ParseResult;
import io.github.maijunsec.fathom.cdtparser.project.ProjectSummary;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.printer.TacPrinter;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * End-to-end pipeline entry point: <em>parse &rarr; TAC &rarr; file</em>.
 *
 * <p>This class wires two libraries together:</p>
 * <ol>
 *   <li>{@code cdt-parser}'s {@link CdtProjectParser#parse(Path)} yields a
 *       {@link ProjectSummary} that bundles each TU's {@link ParseResult},
 *       each carrying an
 *       {@link org.eclipse.cdt.core.dom.ast.IASTTranslationUnit};</li>
 *   <li>{@code tac-generator}'s
 *       {@link TacBuilder#build(org.eclipse.cdt.core.dom.ast.IASTTranslationUnit)}
 *       lowers the AST to a {@link TacProgram};</li>
 *   <li>{@link TacPrinter#format(TacProgram)} renders the IR as text, and
 *       this class writes it to disk.</li>
 * </ol>
 *
 * <h2>Usage</h2>
 * <pre>{@code
 *   # Parse a folder, write one .tac file per TU under ./tac-out
 *   mvn -pl cdt-main exec:java -Dexec.args="src ./tac-out"
 *
 *   # Parse via compile_commands.json, write everything to one file
 *   java -jar cdt-main-1.0.0-SNAPSHOT-standalone.jar \
 *        ./compile_commands.json ./build.tac
 *
 *   # Large codebases: disable modeled headers (avoids translator crashes
 *   # on certain phantom declarations) and parse in parallel.
 *   java -jar cdt-main-1.0.0-SNAPSHOT-standalone.jar \
 *        --no-modeled-headers --parallel --std c++17 \
 *        ./big-project ./big-project/tac
 * }</pre>
 *
 * <h2>Output strategy</h2>
 * The output path is interpreted as follows:
 * <ul>
 *   <li>existing regular file, or any path whose name ends in
 *       {@code .tac} &mdash; <b>single file</b>: every TU is appended
 *       under a {@code === <source> ===} separator;</li>
 *   <li>everything else &mdash; <b>directory</b> (created if missing):
 *       one file per translation unit. The directory layout mirrors the
 *       source tree (e.g. {@code src/parser/ParserImpl.cpp} becomes
 *       {@code tac/parser/ParserImpl.cpp.tac}), so two TUs with the
 *       same basename in different directories never collide.</li>
 * </ul>
 */
public final class Main {

    private Main() {}

    public static void main(String[] args) throws Exception {
        ParsedArgs parsed = parseArgs(args);
        if (parsed == null) {
            printUsage(System.err);
            System.exit(2);
        }
        int code = run(parsed.input, parsed.output, parsed.options, System.out);
        System.exit(code);
    }

    /**
     * Parse {@code input}, build TAC for every usable TU, and write the
     * resulting IR to {@code output}. Returns a process exit code
     * ({@code 0} on at least one successful translation, {@code 1} otherwise).
     */
    static int run(Path input, Path output, ParseOptions options, PrintStream log)
            throws IOException {
        log.println("[cdt-main] input  = " + input.toAbsolutePath());
        log.println("[cdt-main] output = " + output.toAbsolutePath());
        log.println("[cdt-main] std    = " + options.languageStandard());
        log.println("[cdt-main] modelled system headers = "
                + options.useModeledSystemHeaders());
        log.println("[cdt-main] parallel parsing        = " + options.parallel());

        // 1. Parse: CdtProjectParser auto-dispatches folder vs compile_commands.json.
        ProjectSummary summary = CdtProjectParser.parse(input, options);
        summary.printReport(log);

        // 2. Pick output strategy.
        boolean singleFile = shouldWriteSingleFile(output);
        if (!singleFile) {
            Files.createDirectories(output);
        }

        // 3. Translate every AST and persist the IR.
        //    A single buggy TU must not abort the rest of the run; failures
        //    are recorded in the per-TU log below and bucketed by exception
        //    type for the summary.
        int translated = 0;
        int skipped = 0;
        int failed = 0;
        List<String> skippedReasons = new ArrayList<>();
        List<String> failedReasons = new ArrayList<>();
        // Bucket failure messages by exception class so the report shows
        // "20x NPE, 5x IAE" rather than a 3,000-line flat list.
        Map<String, Integer> failureBuckets = new LinkedHashMap<>();
        Map<String, String> failureSamples = new LinkedHashMap<>();
        TacBuilder builder = new TacBuilder();
        TacPrinter printer = new TacPrinter();
        for (ParseResult r : summary.results) {
            if (r.translationUnit == null) {
                skipped++;
                skippedReasons.add(r.sourceFile + "  (" + r.status + ")");
                continue;
            }
            try {
                TacProgram program = builder.build(r.translationUnit);
                String formatted = printer.format(program);
                if (singleFile) {
                    appendTuSection(output, r.sourceFile, formatted);
                } else {
                    Path outFile = perTuPath(output, r.sourceFile, summary.root);
                    Files.createDirectories(outFile.getParent());
                    Files.writeString(outFile, formatted, StandardCharsets.UTF_8);
                }
                translated++;
            } catch (RuntimeException ex) {
                failed++;
                String bucket = ex.getClass().getSimpleName()
                        + (ex.getMessage() == null ? "" : ": " + ex.getMessage());
                failureBuckets.merge(bucket, 1, Integer::sum);
                failureSamples.putIfAbsent(bucket, r.sourceFile.toString());
                failedReasons.add(r.sourceFile + "  (" + bucket + ")");
                // In directory mode, also drop a sidecar file so the failure
                // is visible without re-running the pipeline.
                if (!singleFile) {
                    try {
                        Path errFile = errorSidecarPath(output, r.sourceFile, summary.root);
                        Files.createDirectories(errFile.getParent());
                        Files.writeString(errFile, stackTraceToString(ex),
                                StandardCharsets.UTF_8);
                    } catch (IOException ignored) {
                        // best-effort; don't let a sidecar failure mask the original
                    }
                }
            }
        }

        // 4. Persist an aggregated report so the metrics survive the run.
        writeRunReport(output, singleFile, summary, translated, skipped, failed,
                failureBuckets, failureSamples, options);

        log.println();
        log.println("=== cdt-main summary ===");
        log.printf ("  Total TUs      : %d%n", summary.results.size());
        log.printf ("  Translated     : %d (%.1f%%)%n",
                translated, percent(translated, summary.results.size()));
        log.printf ("  Skipped (no AST): %d%n", skipped);
        log.printf ("  Failed (translator threw): %d%n", failed);
        if (!failureBuckets.isEmpty()) {
            log.println("  Failure breakdown (top 10):");
            failureBuckets.entrySet().stream()
                    .sorted((a, b) -> Integer.compare(b.getValue(), a.getValue()))
                    .limit(10)
                    .forEach(e -> log.printf("    %5d  %s%n",
                            e.getValue(), e.getKey()));
        }
        if (singleFile) {
            log.println("  Output file    : " + output.toAbsolutePath());
        } else {
            log.println("  Output dir     : " + output.toAbsolutePath());
            log.println("  TAC files      : " + translated);
            if (failed > 0) {
                log.println("  Error sidecars : " + failed
                        + " (*.tac.error.txt next to each TU's .tac)");
            }
        }
        log.println("  Run report     : "
                + output.resolve("cdt-main-report.txt").toAbsolutePath());
        log.println("========================");
        return translated > 0 ? 0 : 1;
    }

    /** Decide single-file vs per-TU-directory based on the output path. */
    private static boolean shouldWriteSingleFile(Path output) {
        if (Files.isRegularFile(output)) return true;
        String name = output.getFileName().toString();
        return name.toLowerCase().endsWith(".tac");
    }

    /** Append one TU's IR to the single-file output under a clear separator. */
    private static void appendTuSection(Path file, Path source, String body)
            throws IOException {
        Path parent = file.getParent();
        if (parent != null) Files.createDirectories(parent);
        try (var out = Files.newBufferedWriter(
                file, StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
            out.write("=== ");
            out.write(source.toString());
            out.write(" ===");
            out.newLine();
            out.write(body);
            if (!body.endsWith(System.lineSeparator())) out.newLine();
        }
    }

    /**
     * Resolve the per-TU file path under an output directory.
     *
     * <p>Mirrors the source file's path under {@code inputRoot} (e.g.
     * {@code src/parser/ParserImpl.cpp} becomes
     * {@code tac/parser/ParserImpl.cpp.tac}) so that two TUs with the
     * same basename in different directories don't silently overwrite each
     * other. If {@code sourceFile} is not under {@code inputRoot} (rare —     * only in compile-commands mode where the source lives outside the JSON
     * root), we fall back to the bare basename.</p>
     */
    private static Path perTuPath(Path outDir, Path sourceFile, Path inputRoot) {
        Path rel;
        try {
            rel = inputRoot.toAbsolutePath().relativize(sourceFile.toAbsolutePath());
        } catch (IllegalArgumentException ex) {
            rel = Paths.get(sourceFile.getFileName().toString());
        }
        return outDir.resolve(rel.toString() + ".tac");
    }

    /** Sidecar path used to dump translator stack traces in directory mode. */
    private static Path errorSidecarPath(Path outDir, Path sourceFile, Path inputRoot) {
        Path tac = perTuPath(outDir, sourceFile, inputRoot);
        return tac.resolveSibling(tac.getFileName().toString() + ".error.txt");
    }

    /** Render a throwable to a multi-line stack trace string. */
    private static String stackTraceToString(Throwable t) {
        java.io.StringWriter sw = new java.io.StringWriter();
        try (java.io.PrintWriter pw = new java.io.PrintWriter(sw)) {
            t.printStackTrace(pw);
        }
        return sw.toString();
    }

    /**
     * Persist a plain-text run report next to the TAC output. In single-file
     * mode the report goes in the same directory as the output file.
     */
    private static void writeRunReport(Path output,
                                       boolean singleFile,
                                       ProjectSummary summary,
                                       int translated,
                                       int skipped,
                                       int failed,
                                       Map<String, Integer> failureBuckets,
                                       Map<String, String> failureSamples,
                                       ParseOptions options) {
        try {
            Path reportDir = singleFile
                    ? (output.getParent() == null ? Paths.get(".") : output.getParent())
                    : output;
            Files.createDirectories(reportDir);
            Path report = reportDir.resolve("cdt-main-report.txt");
            int total = summary.results.size();
            StringBuilder sb = new StringBuilder();
            sb.append("cdt-main run report\n");
            sb.append("====================\n\n");
            sb.append("Generated    : ").append(java.time.Instant.now()).append('\n');
            sb.append("Input root   : ").append(summary.root.toAbsolutePath()).append('\n');
            sb.append("Parse mode   : ").append(summary.mode).append('\n');
            sb.append("Parse std    : ").append(options.languageStandard()).append('\n');
            sb.append("Modeled hdrs : ").append(options.useModeledSystemHeaders()).append('\n');
            sb.append("Parallel     : ").append(options.parallel()).append("\n\n");
            sb.append("Counts\n");
            sb.append("------\n");
            sb.append("  Total TUs       : ").append(total).append('\n');
            sb.append("  Translated      : ").append(translated)
              .append(" (").append(String.format("%.2f", percent(translated, total))).append("%)\n");
            sb.append("  Skipped (no AST): ").append(skipped).append('\n');
            sb.append("  Failed          : ").append(failed).append("\n\n");
            if (!failureBuckets.isEmpty()) {
                sb.append("Failure buckets (count, kind, sample file)\n");
                sb.append("------------------------------------------\n");
                failureBuckets.entrySet().stream()
                        .sorted((a, b) -> Integer.compare(b.getValue(), a.getValue()))
                        .forEach(e -> sb.append("  ")
                                .append(String.format("%5d", e.getValue()))
                                .append("  ").append(e.getKey())
                                .append("    e.g. ")
                                .append(failureSamples.get(e.getKey()))
                                .append('\n'));
                sb.append('\n');
            }
            sb.append("Parse diagnostics\n");
            sb.append("-----------------\n");
            summary.byStatus.forEach((k, v) -> sb.append("  ")
                    .append(String.format("%-22s %d%n", k, v)));
            sb.append('\n');
            summary.byDiagnosticKind.forEach((k, v) -> sb.append("  ")
                    .append(String.format("%-15s %d%n", k, v)));
            sb.append('\n');
            sb.append("Elapsed (parse): ").append(summary.elapsed.toMillis()).append(" ms\n");
            Files.writeString(report, sb.toString(), StandardCharsets.UTF_8);
        } catch (IOException ignored) {
            // best-effort; report is informational.
        }
    }

    private static double percent(int n, int d) {
        return d == 0 ? 0.0 : (n * 100.0 / d);
    }

    // ------------------------------------------------------------------
    // CLI parsing —minimal hand-rolled, no external dependencies.
    // ------------------------------------------------------------------

    /** Parsed positional arguments + a fully-configured {@link ParseOptions}. */
    private static final class ParsedArgs {
        final Path input;
        final Path output;
        final ParseOptions options;
        ParsedArgs(Path input, Path output, ParseOptions options) {
            this.input = input;
            this.output = output;
            this.options = options;
        }
    }

    private static ParsedArgs parseArgs(String[] args) {
        ParseOptions.Builder b = ParseOptions.defaults().toBuilder();
        Path input = null;
        Path output = null;
        int i = 0;
        while (i < args.length) {
            String a = args[i];
            switch (a) {
                case "-h":
                case "--help":
                    return null;
                case "--no-modeled-headers":
                    b.useModeledSystemHeaders(false);
                    i++;
                    break;
                case "--modeled-headers":
                    b.useModeledSystemHeaders(true);
                    i++;
                    break;
                case "--parallel":
                    b.parallel(true);
                    i++;
                    break;
                case "--no-build-config":
                    b.useBuildConfig(false);
                    i++;
                    break;
                case "--std":
                    if (i + 1 >= args.length) {
                        System.err.println("[cdt-main] --std requires a value");
                        return null;
                    }
                    b.languageStandard(args[++i]);
                    i++;
                    break;
                case "--define":
                    if (i + 1 >= args.length) {
                        System.err.println("[cdt-main] --define requires KEY=VALUE");
                        return null;
                    }
                    String dv = args[++i];
                    int eq = dv.indexOf('=');
                    if (eq <= 0) {
                        System.err.println("[cdt-main] --define expects KEY=VALUE, got: " + dv);
                        return null;
                    }
                    b.define(dv.substring(0, eq), dv.substring(eq + 1));
                    i++;
                    break;
                default:
                    if (a.startsWith("-")) {
                        System.err.println("[cdt-main] unknown flag: " + a);
                        return null;
                    }
                    if (input == null) {
                        input = Paths.get(a);
                    } else if (output == null) {
                        output = Paths.get(a);
                    } else {
                        System.err.println("[cdt-main] unexpected positional argument: " + a);
                        return null;
                    }
                    i++;
                    break;
            }
        }
        if (input == null || output == null) return null;
        return new ParsedArgs(input, output, b.build());
    }

    private static void printUsage(PrintStream out) {
        out.println("Usage: cdt-main [flags] <input> <output>");
        out.println();
        out.println("Arguments:");
        out.println("  <input>   Project root directory OR compile_commands.json file.");
        out.println("            Mode is auto-dispatched by CdtProjectParser.parse(...).");
        out.println("  <output>  Where to write the TAC IR.");
        out.println("              *.tac (or an existing regular file)  -> single file");
        out.println("              anything else                          -> directory");
        out.println();
        out.println("Flags:");
        out.println("  --std <c++NN|cNN>       Set language standard (default: auto from ext)");
        out.println("  --no-modeled-headers    Disable modeled system headers (recommended");
        out.println("                          for large codebases that lack real stdlib).");
        out.println("  --modeled-headers       Force-enable modeled system headers.");
        out.println("  --parallel              Parse TUs concurrently on a ForkJoinPool.");
        out.println("  --no-build-config       Skip CMake/Makefile config extraction.");
        out.println("  --define KEY=VALUE      Add an extra pre-defined macro.");
        out.println("  -h, --help              Show this help.");
        out.println();
        out.println("Examples:");
        out.println("  cdt-main --parallel --no-modeled-headers ./big-project ./big-project/tac");
        out.println("  cdt-main ./compile_commands.json ./build.tac");
    }
}