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

import java.io.PrintStream;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Aggregated summary of a project parse. Holds every {@link ParseResult} and
 * aggregate counters, and can pretty-print a human-readable report to a
 * {@link PrintStream}.
 */
public final class ProjectSummary {

    /** Mode that produced this summary. */
    public enum Mode {
        /** Input is a folder; sources are discovered by {@link FolderScanner}. */
        FOLDER,
        /** Input is a compile_commands.json. */
        COMPILE_DB
    }

    public final Path root;
    public final Mode mode;
    public final int totalFiles;
    public final Map<ParseResult.Status, Integer> byStatus;
    public final int totalDiagnostics;
    public final Map<ParseResult.Diagnostic.Kind, Integer> byDiagnosticKind;
    public final Duration elapsed;
    public final List<ParseResult> results;

    public ProjectSummary(Path root,
                          Mode mode,
                          int totalFiles,
                          Map<ParseResult.Status, Integer> byStatus,
                          int totalDiagnostics,
                          Map<ParseResult.Diagnostic.Kind, Integer> byDiagnosticKind,
                          Duration elapsed,
                          List<ParseResult> results) {
        this.root = root;
        this.mode = mode;
        this.totalFiles = totalFiles;
        this.byStatus = byStatus == null
            ? Collections.emptyMap()
            : Collections.unmodifiableMap(new EnumMap<>(byStatus));
        this.totalDiagnostics = totalDiagnostics;
        this.byDiagnosticKind = byDiagnosticKind == null
            ? Collections.emptyMap()
            : Collections.unmodifiableMap(new EnumMap<>(byDiagnosticKind));
        this.elapsed = elapsed == null ? Duration.ZERO : elapsed;
        this.results = results == null
            ? Collections.emptyList()
            : Collections.unmodifiableList(results);
    }

    /** Number of TUs that parsed without any issue. */
    public int okCount() {
        return byStatus.getOrDefault(ParseResult.Status.OK, 0);
    }

    /** Number of TUs whose parse threw an exception. */
    public int exceptionCount() {
        return byStatus.getOrDefault(ParseResult.Status.EXCEPTION, 0);
    }

    /** Average per-file parse time (ms). */
    public double avgParseMillis() {
        if (results.isEmpty()) return 0.0;
        long total = 0;
        for (ParseResult r : results) total += r.parseMillis();
        return total / (double) results.size();
    }

    /** Prints a compact multi-section report to {@code out}. */
    public void printReport(PrintStream out) {
        out.println();
        out.println("=== Project Summary ===");
        out.println("  Mode            : " + mode);
        out.println("  Root            : " + root);
        out.println("  Total files     : " + totalFiles);
        out.println("  Total diagnostics: " + totalDiagnostics);
        out.println("  Elapsed         : " + elapsed.toMillis() + " ms");
        if (!results.isEmpty()) {
            out.printf("  Avg parse time : %.1f ms / file%n", avgParseMillis());
        }
        out.println("  Per-status      :");
        for (Map.Entry<ParseResult.Status, Integer> e : byStatus.entrySet()) {
            out.printf("    %-22s %d%n", e.getKey(), e.getValue());
        }
        out.println("  Per-kind diag   :");
        for (Map.Entry<ParseResult.Diagnostic.Kind, Integer> e : byDiagnosticKind.entrySet()) {
            out.printf("    %-15s %d%n", e.getKey(), e.getValue());
        }
        // Top-10 noisiest files (by diagnostic count).
        out.println();
        out.println("  Top-10 noisiest files:");
        results.stream()
            .sorted((a, b) -> Integer.compare(b.diagnosticCount(), a.diagnosticCount()))
            .limit(10)
            .filter(r -> r.diagnosticCount() > 0)
            .forEach(r -> out.printf("    %4d  %s%n", r.diagnosticCount(), r.sourceFile));
        out.println("========================");
        out.println();
    }
}
