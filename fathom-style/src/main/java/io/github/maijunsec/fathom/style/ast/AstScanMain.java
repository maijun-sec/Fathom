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
package io.github.maijunsec.fathom.style.ast;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;

/**
 * The AST rule scan: the command-line entry point of the AST style module.
 *
 * <p>It walks a directory (or a single file) of C/C++ sources, parses each
 * one with {@link AstParser}, runs the whole AST rule set over it in a
 * <em>single</em> tree walk, and writes the findings as newline-delimited
 * JSON.</p>
 *
 * <p>This is a separate entry point from {@code fathom-scan} on purpose: the
 * data-flow engine and the AST rules measure different things, and keeping
 * them apart means a change to either one does not move the other's
 * numbers.</p>
 *
 * <h2>Usage</h2>
 * <pre>
 *   fathom-ast-scan &lt;input&gt; [options]
 *
 *   &lt;input&gt;              a source file or a directory to walk
 *   -o, --output FILE        write the findings here (default: stdout)
 *   --include DIR            add an include directory (repeatable)
 *   --rule PATTERN           run only the rules whose class name matches
 *                            (repeatable, regular expression)
 *   --category NAME          run only the rules of one category
 *                            (repeatable)
 *   -p, --parallel N         number of worker threads
 * </pre>
 */
public final class AstScanMain {

    private AstScanMain() {}

    public static void main(String[] args) throws Exception {
        Path input = null;
        Path output = null;
        List<String> includes = new ArrayList<>();
        List<String> rulePatterns = new ArrayList<>();
        List<String> categories = new ArrayList<>();
        int threads = Math.max(1, Runtime.getRuntime().availableProcessors());

        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            switch (a) {
                case "-o": case "--output":
                    output = Path.of(args[++i]);
                    break;
                case "--include":
                    includes.add(args[++i]);
                    break;
                case "--rule":
                    rulePatterns.add(args[++i]);
                    break;
                case "--category":
                    categories.add(args[++i]);
                    break;
                case "-p": case "--parallel":
                    threads = Math.max(1, Integer.parseInt(args[++i]));
                    break;
                case "-h": case "--help":
                    printUsage(System.out);
                    return;
                default:
                    if (a.startsWith("-")) {
                        System.err.println("unknown option: " + a);
                        printUsage(System.err);
                        System.exit(2);
                    }
                    input = Path.of(a);
            }
        }
        if (input == null) {
            printUsage(System.err);
            System.exit(2);
        }

        AstCheckerRegistry registry = new AstCheckerRegistry().builtins();
        if (!rulePatterns.isEmpty()) {
            registry = new AstCheckerRegistry();
            for (String p : rulePatterns) {
                registry.load(Pattern.compile(p).pattern());
            }
        } else if (!categories.isEmpty()) {
            registry = new AstCheckerRegistry().byCategory(
                    categories.toArray(new String[0]));
        }
        AstRuleSet ruleSet = new AstRuleSet(registry);

        List<Path> files = collect(input);
        long started = System.currentTimeMillis();
        long[] counts = new long[3]; // files, findings, parse failures

        java.util.concurrent.ExecutorService pool =
                java.util.concurrent.Executors.newFixedThreadPool(threads);
        java.util.concurrent.ConcurrentLinkedQueue<String> lines =
                new java.util.concurrent.ConcurrentLinkedQueue<>();
        try {
            for (Path f : files) {
                pool.submit(() -> {
                    try {
                        String text = java.nio.file.Files.readString(f,
                                java.nio.charset.StandardCharsets.UTF_8);
                        boolean cpp = !f.getFileName().toString().endsWith(".c");
                        IASTTranslationUnit tu = AstParser.parse(text, cpp, includes,
                                f.toAbsolutePath().toString());
                        FindingReporter reporter = new FindingReporter();
                        ruleSet.run(tu, f.toAbsolutePath().toString(), text, reporter);
                        for (Finding finding : reporter.findings()) {
                            lines.add(toJson(finding));
                        }
                        synchronized (counts) {
                            counts[0]++;
                            counts[1] += reporter.findings().size();
                        }
                    } catch (IOException | RuntimeException ex) {
                        synchronized (counts) {
                            counts[2]++;
                        }
                    }
                });
            }
        } finally {
            pool.shutdown();
            while (!pool.isTerminated()) {
                try {
                    pool.awaitTermination(1, java.util.concurrent.TimeUnit.SECONDS);
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }

        List<String> sorted = new ArrayList<>(lines);
        sorted.sort(String::compareTo);
        if (output == null) {
            PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
            for (String line : sorted) out.println(line);
            out.flush();
        } else {
            Files.write(output, sorted, StandardCharsets.UTF_8);
        }
        System.err.printf(Locale.ROOT,
                "[fathom-ast-scan] %d file(s), %d finding(s), %d parse failure(s), %d ms%n",
                counts[0], counts[1], counts[2],
                System.currentTimeMillis() - started);
    }

    /** The source files under an input path. */
    static List<Path> collect(Path input) throws IOException {
        List<Path> out = new ArrayList<>();
        if (Files.isRegularFile(input)) {
            out.add(input);
            return out;
        }
        try (Stream<Path> walk = Files.walk(input)) {
            walk.filter(Files::isRegularFile)
                    .filter(AstScanMain::isSource)
                    .forEach(out::add);
        }
        out.sort(Path::compareTo);
        return out;
    }

    private static boolean isSource(Path p) {
        String n = p.getFileName().toString();
        return n.endsWith(".c") || n.endsWith(".cpp") || n.endsWith(".cc")
                || n.endsWith(".cxx") || n.endsWith(".h") || n.endsWith(".hpp")
                || n.endsWith(".hh") || n.endsWith(".hxx");
    }

    /** One finding as a newline-delimited JSON object. */
    static String toJson(Finding f) {
        StringBuilder sb = new StringBuilder("{");
        sb.append("\"rule\":").append(quote(f.ruleId()));
        sb.append(",\"severity\":").append(quote(f.severity().name()));
        sb.append(",\"message\":").append(quote(f.message()));
        if (f.location() != null) {
            sb.append(",\"file\":").append(quote(f.location().file()));
            sb.append(",\"line\":").append(f.location().startLine());
            sb.append(",\"column\":").append(f.location().startColumn());
        }
        List<String> standards = f.standards();
        if (standards != null && !standards.isEmpty()) {
            sb.append(",\"standards\":[");
            for (int i = 0; i < standards.size(); i++) {
                if (i > 0) sb.append(',');
                sb.append(quote(standards.get(i)));
            }
            sb.append(']');
        }
        sb.append('}');
        return sb.toString();
    }

    private static String quote(String s) {
        if (s == null) return "\"\"";
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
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
        return sb.append('"').toString();
    }

    private static void printUsage(PrintStream out) {
        out.println("usage: fathom-ast-scan <input> [options]");
        out.println("  -o, --output FILE    write the findings here (default: stdout)");
        out.println("  --include DIR        add an include directory (repeatable)");
        out.println("  --rule PATTERN       run only the rules whose class name matches");
        out.println("  --category NAME      run only the rules of one category");
        out.println("  -p, --parallel N     number of worker threads");
    }
}
