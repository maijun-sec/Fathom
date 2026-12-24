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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

/**
 * The AST rule baseline over the Juliet C/C++ v1.3 corpus.
 *
 * <p>The corpus carries its own ground truth in the file names: a file whose
 * name ends in {@code _bad} contains the defect, a file whose name ends in
 * {@code _good} is the repaired version of the same code, and a file named
 * {@code _NN} is a variant without a paired good version. A rule that is
 * linked to a CWE family can therefore be scored against the family:</p>
 *
 * <ul>
 *   <li><b>TP</b> - a {@code _bad} file of the family where the rule fired;</li>
 *   <li><b>FN</b> - a {@code _bad} file of the family where it did not;</li>
 *   <li><b>FP</b> - a {@code _good} file of the family where it fired;</li>
 *   <li><b>TN</b> - a {@code _good} file of the family where it did not.</li>
 * </ul>
 *
 * <p>A rule with no CWE family has no ground truth in this corpus; for those
 * the tool reports the activity (how many files the rule fired in) and the
 * number of files it fired in that are not part of any family, which is the
 * number that would have to be reviewed by hand.</p>
 *
 * <p>Usage:</p>
 * <pre>
 *   java -cp ... io.github.maijunsec.fathom.style.ast.AstCorpusBaseline \
 *        D:\work\tools\testcase\Juliet_Test_Suite_v1.3_for_C_Cpp-master\C\testcases \
 *        [threads] [report-file]
 * </pre>
 */
public final class AstCorpusBaseline {

    /** The corpus root, used when no path is given on the command line. */
    public static final String DEFAULT_CORPUS =
            "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master\\C\\testcases";

    private AstCorpusBaseline() {}

    /** The per-rule measurement. */
    public static final class RuleScore {
        /** The rule id. */
        public final String ruleId;
        /** The CWE family the rule is scored against, or {@code ""}. */
        public final String family;
        /** Files of the family where the rule fired. */
        public final AtomicLong bad = new AtomicLong();
        /** Files of the family where the rule fired but should not have. */
        public final AtomicLong good = new AtomicLong();
        /** Bad files of the family where the rule did not fire. */
        public final AtomicLong badMissed = new AtomicLong();
        /** Good files of the family where the rule did not fire. */
        public final AtomicLong goodClean = new AtomicLong();
        /** Files outside any family where the rule fired. */
        public final AtomicLong other = new AtomicLong();
        /** Every file where the rule fired. */
        public final AtomicLong fired = new AtomicLong();

        RuleScore(String ruleId, String family) {
            this.ruleId = ruleId;
            this.family = family;
        }
    }

    /** The whole measurement. */
    public static final class Baseline {
        /**
         * The score of every rule.
         *
         * <p>This map is written by every worker thread, so it has to be a
         * concurrent map. A plain {@code TreeMap} is not safe here: the
         * workers insert into it while they score their files, and a
         * concurrent structural modification corrupts the tree - at best an
         * entry is lost, at worst the insertion throws and the file that
         * triggered it is dropped from the measurement altogether. Either way
         * the per-rule counts stop being a function of the corpus and start
         * being a function of the thread schedule, which makes two runs of the
         * same corpus disagree. The report sorts the rule ids, so the map
         * itself does not have to keep them in order.</p>
         */
        public final Map<String, RuleScore> scores = new ConcurrentHashMap<>();

        /** The files whose scoring was aborted, with the reason. */
        public final Map<String, String> failures = new ConcurrentHashMap<>();

        public long files;
        public long parsed;
        public long failedToParse;
        public long errors;
        public long badFiles;
        public long goodFiles;
        public long neutralFiles;
        public long totalFindings;
    }

    /**
     * The CWE family a file belongs to, or {@code ""}.
     *
     * <p>The family is the directory the file sits in: Juliet names it
     * {@code CWE563_Unused_Variable}. Only the {@code CWE<number>} prefix is
     * the family - the rest of the directory name is the description, and
     * the rule side of the mapping carries the number alone, so the two have
     * to be compared on the prefix or they never match.</p>
     */
    public static String familyOf(Path file) {
        Path parent = file.getParent();
        if (parent == null) return "";
        String name = parent.getFileName().toString();
        if (!name.startsWith("CWE")) return "";
        int end = name.indexOf('_');
        return end < 0 ? name : name.substring(0, end);
    }

    /**
     * The verdict a file carries, from its name.
     *
     * @return {@code "bad"}, {@code "good"} or {@code ""}
     */
    public static String verdictOf(Path file) {
        String name = file.getFileName().toString();
        if (name.endsWith("_bad.c") || name.endsWith("_bad.cpp")) return "bad";
        if (name.contains("_good")) return "good";
        return "";
    }

    /**
     * Run the whole rule set over a corpus directory.
     *
     * @param root         the directory holding the corpus families
     * @param includePaths the directories to resolve {@code #include} against
     * @param threads      the number of worker threads
     */
    public static Baseline run(Path root, List<String> includePaths, int threads)
            throws IOException {
        AstRuleSet ruleSet = new AstRuleSet();
        Baseline baseline = new Baseline();

        // Which CWE family does each rule claim to cover?
        Map<String, String> familyOfRule = new LinkedHashMap<>();
        for (Map.Entry<String, List<String>> e : ruleSet.mapping().entrySet()) {
            for (String std : e.getValue()) {
                if (std.startsWith("juliet-c-cpp-v1.3:")) {
                    String cwe = std.substring(std.indexOf(':') + 1);
                    familyOfRule.put(e.getKey(), "CWE" + cwe);
                    break;
                }
            }
        }

        // Each worker thread gets its own rule set. The dispatcher caches the
        // match list per node class, and a rule may keep the state of the
        // translation unit it is working on, so one rule set cannot be shared
        // by two threads: the counts would depend on how the threads
        // interleaved.
        ThreadLocal<AstRuleSet> rules = ThreadLocal.withInitial(AstRuleSet::new);

        List<Path> files = new ArrayList<>();
        try (Stream<Path> walk = Files.walk(root)) {
            walk.filter(Files::isRegularFile)
                    .filter(p -> {
                        String n = p.getFileName().toString();
                        return n.endsWith(".c") || n.endsWith(".cpp");
                    })
                    .forEach(files::add);
        }
        baseline.files = files.size();

        java.util.concurrent.ExecutorService pool =
                java.util.concurrent.Executors.newFixedThreadPool(
                        Math.max(1, threads));
        try {
            for (Path f : files) {
                pool.submit(() -> {
                    try {
                        measureFile(f, includePaths, rules.get(), baseline, familyOfRule);
                    } catch (RuntimeException ex) {
                        // A file that cannot be scored is counted, not fatal.
                        // The reason is kept as well: a count without a reason
                        // is a number nobody can act on, and a file that drops
                        // out of the measurement shifts every rule's count.
                        synchronized (baseline) {
                            baseline.errors++;
                            baseline.failures.put(f.toString(),
                                    ex.getClass().getSimpleName() + ": "
                                            + String.valueOf(ex.getMessage()));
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
        return baseline;
    }

    private static void measureFile(Path file,
                                    List<String> includePaths,
                                    AstRuleSet ruleSet,
                                    Baseline baseline,
                                    Map<String, String> familyOfRule) {
        String verdict = verdictOf(file);
        String family = familyOf(file);
        IASTTranslationUnitHolder holder = parse(file, includePaths);
        if (holder == null) {
            synchronized (baseline) {
                baseline.failedToParse++;
            }
            return;
        }
        io.github.maijunsec.fathom.reporter.FindingReporter reporter =
                new io.github.maijunsec.fathom.reporter.FindingReporter();
        Set<String> fired = new HashSet<>();
        try {
            ruleSet.run(holder.unit, file.toAbsolutePath().toString(), holder.source, reporter);
            for (io.github.maijunsec.fathom.reporter.Finding f : reporter.findings()) {
                if (f.ruleId() != null) fired.add(f.ruleId());
            }
        } catch (RuntimeException ex) {
            synchronized (baseline) {
                baseline.failedToParse++;
            }
            return;
        }
        synchronized (baseline) {
            baseline.parsed++;
            baseline.totalFindings += fired.size();
            if ("bad".equals(verdict)) baseline.badFiles++;
            else if ("good".equals(verdict)) baseline.goodFiles++;
            else baseline.neutralFiles++;
        }

        // Every rule that claims a family is scored on this file, whether it
        // fired or not: the misses are what turn the counters into a real
        // TP / FN / FP / TN measurement.
        for (Map.Entry<String, String> e : familyOfRule.entrySet()) {
            String ruleId = e.getKey();
            String ruleFamily = e.getValue();
            RuleScore score = baseline.scores.computeIfAbsent(ruleId,
                    id -> new RuleScore(id, ruleFamily));
            boolean inFamily = family.equals(ruleFamily);
            if (fired.contains(ruleId)) {
                score.fired.incrementAndGet();
                if (!inFamily) {
                    score.other.incrementAndGet();
                } else if ("bad".equals(verdict)) {
                    score.bad.incrementAndGet();
                } else if ("good".equals(verdict)) {
                    score.good.incrementAndGet();
                }
            } else if (inFamily) {
                if ("bad".equals(verdict)) score.badMissed.incrementAndGet();
                else if ("good".equals(verdict)) score.goodClean.incrementAndGet();
            }
        }

        // Rules without a family have no ground truth here: only the
        // activity and the out-of-family count are meaningful.
        for (String ruleId : fired) {
            if (familyOfRule.containsKey(ruleId)) continue;
            RuleScore score = baseline.scores.computeIfAbsent(ruleId,
                    id -> new RuleScore(id, ""));
            score.fired.incrementAndGet();
            score.other.incrementAndGet();
        }
    }

    /** Holder so the parse result can be returned from a helper. */
    private static final class IASTTranslationUnitHolder {
        final org.eclipse.cdt.core.dom.ast.IASTTranslationUnit unit;
        final String source;

        IASTTranslationUnitHolder(org.eclipse.cdt.core.dom.ast.IASTTranslationUnit unit,
                                 String source) {
            this.unit = unit;
            this.source = source;
        }
    }

    private static IASTTranslationUnitHolder parse(Path file, List<String> includePaths) {
        try {
            String text = java.nio.file.Files.readString(file,
                    java.nio.charset.StandardCharsets.UTF_8);
            boolean cpp = !file.getFileName().toString().endsWith(".c");
            return new IASTTranslationUnitHolder(
                    AstParser.parse(text, cpp, includePaths, file.toAbsolutePath().toString()),
                    text);
        } catch (IOException | RuntimeException ex) {
            return null;
        }
    }

    /**
     * The report: one line per rule, then the totals.
     */
    public static String report(Baseline b) {
        StringBuilder sb = new StringBuilder();
        sb.append("files=").append(b.files)
          .append(" parsed=").append(b.parsed)
          .append(" parseFailed=").append(b.failedToParse)
          .append(" errors=").append(b.errors)
          .append(" bad=").append(b.badFiles)
          .append(" good=").append(b.goodFiles)
          .append(" neutral=").append(b.neutralFiles)
          .append(" findings=").append(b.totalFindings)
          .append('\n');
        sb.append(String.format("%-42s %-10s %6s %6s %6s %6s %8s%n",
                "rule", "family", "TP", "FN", "FP", "TN", "other"));
        // The score map is concurrent, so the rule ids are sorted here rather
        // than by the map: two runs of the same corpus have to print the same
        // table in the same order.
        for (String ruleId : new java.util.TreeSet<>(b.scores.keySet())) {
            RuleScore s = b.scores.get(ruleId);
            long tp = s.bad.get();
            long fp = s.good.get();
            long fn = s.badMissed.get();
            long tn = s.goodClean.get();
            sb.append(String.format("%-42s %-10s %6d %6d %6d %6d %8d%n",
                    s.ruleId, s.family.isEmpty() ? "-" : s.family,
                    tp, fn, fp, tn, s.other.get()));
        }
        if (!b.failures.isEmpty()) {
            sb.append("--- files that could not be scored ---\n");
            for (Map.Entry<String, String> e : new java.util.TreeMap<>(b.failures).entrySet()) {
                sb.append(e.getKey()).append("  ").append(e.getValue()).append('\n');
            }
        }
        return sb.toString();
    }

    /** Write the report to a file, UTF-8. */
    public static void write(Baseline b, Path out) throws IOException {
        Files.writeString(out, report(b), StandardCharsets.UTF_8);
    }

    public static void main(String[] args) throws Exception {
        Path root = Path.of(args.length > 0 ? args[0] : DEFAULT_CORPUS);
        int threads = args.length > 1
                ? Integer.parseInt(args[1])
                : Math.max(1, Runtime.getRuntime().availableProcessors());
        List<String> includes = new ArrayList<>();
        if (args.length > 3) {
            for (String a : args[3].split(";")) {
                if (!a.isBlank()) includes.add(a);
            }
        }
        long start = System.currentTimeMillis();
        Baseline b = run(root, includes, threads);
        long ms = System.currentTimeMillis() - start;
        String text = report(b);
        System.out.println(text);
        System.out.printf(Locale.ROOT, "elapsed: %d ms%n", ms);
        if (args.length > 2) {
            write(b, Path.of(args[2]));
        }
    }
}
