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
package io.github.maijunsec.fathom.dfa.checkers.juliet;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * Which function does the engine actually report on inside one Juliet
 * family bucket?
 *
 * <p>The runner's attribution is <em>bucket-level</em>, not file-level:
 * all the files of a family bucket share one {@code FindingReporter},
 * and {@link AbstractJulietTestRunner#countFile} matches a finding
 * against the bucket's bad / good name expansion by the function name
 * the finding carries.  One finding on a bad-named function therefore
 * turns <em>every</em> file of the bucket into a true positive, and one
 * finding on a good-named function turns the whole bucket into a false
 * positive.</p>
 *
 * <p>That makes the raw TP number of a bucket larger than the number of
 * detections the engine made in it: a Juliet bucket of the C++ class
 * flows carries four spellings ({@code 83a}, {@code 83_bad},
 * {@code 83_goodB2G}, {@code 83_goodG2B}) and all four are scored as
 * true positives once the bad class's destructor fires.</p>
 *
 * <p>This probe replays the runner's family run - one store, one call
 * graph, one reporter, every file of the bucket - and classifies every
 * finding by the function it landed on:</p>
 *
 * <ul>
 *   <li><b>BAD</b> - the name is in the bucket's bad expansion;</li>
 *   <li><b>GOOD</b> - the name is in the bucket's good expansion
 *       (a false positive by the runner's own definition);</li>
 *   <li><b>OTHER</b> - anything else.</li>
 * </ul>
 *
 * <p>Usage:</p>
 *
 * <pre>
 *   java -cp &lt;test-classes&gt;:&lt;classes&gt;:&lt;deps&gt; \
 *        io.github.maijunsec.fathom.dfa.checkers.juliet.JulietBucketVerdictProbe \
 *        &lt;family directory&gt; [flow ...]
 * </pre>
 *
 * <p>With no flow argument every bucket of the family is scanned.  The
 * probe uses the taint-only registry, so it is meant for the taint
 * families (CWE-134 and friends).</p>
 */
public final class JulietBucketVerdictProbe {

    /** The runner's own bucket key (AbstractJulietTestRunner.familyPattern). */
    private static final Pattern BUCKET =
            Pattern.compile("(CWE\\d+_[A-Za-z0-9_]+_\\d{2,3})(?:[a-z]|_(?:bad|good\\w*))?\\.(?:c|cpp)$");

    private static String classify(String fn, Set<String> badNames, Set<String> goodNames) {
        if (badNames.contains(fn)) return "BAD";
        if (goodNames.contains(fn)) return "GOOD";
        return "OTHER:" + fn;
    }

    private static boolean wanted(String stem, List<String> flows) {
        if (flows.isEmpty()) return true;
        for (String f : flows) {
            if (stem.endsWith("_" + f)) return true;
        }
        return false;
    }

    public static void main(String[] args) throws IOException {
        Path root = Paths.get(args[0]);
        List<String> flows = new ArrayList<>();
        for (int i = 1; i < args.length; i++) flows.add(args[i]);

        Map<String, List<Path>> buckets = new TreeMap<>();
        try (Stream<Path> s = Files.walk(root)) {
            s.filter(Files::isRegularFile)
             .filter(p -> {
                 String l = p.getFileName().toString().toLowerCase();
                 return l.endsWith(".c") || l.endsWith(".cpp");
             })
             .sorted(Comparator.comparing(p -> p.getFileName().toString()))
             .forEach(p -> {
                 Matcher m = BUCKET.matcher(p.getFileName().toString());
                 if (!m.matches()) return;
                 String stem = m.group(1);
                 if (!wanted(stem, flows)) return;
                 buckets.computeIfAbsent(stem, k -> new ArrayList<>()).add(p);
             });
        }

        System.out.println("buckets: " + buckets.size());

        Map<String, Integer> verdictByClass = new LinkedHashMap<>();
        List<String> anomalies = new ArrayList<>();

        for (Map.Entry<String, List<Path>> e : buckets.entrySet()) {
            String stem = e.getKey();
            Set<String> badNames = AbstractJulietTestRunner.expandFamilyNames(stem + "_bad");
            Set<String> goodNames = new java.util.LinkedHashSet<>();
            for (String g : new String[]{stem + "_goodG2B", stem + "_goodB2G", stem + "_good"}) {
                goodNames.addAll(AbstractJulietTestRunner.expandFamilyNames(g));
            }

            InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
            for (Path p : e.getValue()) {
                String name = p.getFileName().toString();
                try {
                    String src = JulietSupport.withHeader(Files.readString(p), name);
                    TacBuilder.setPreserveMemberCallNameForTU(null);
                    TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
                    store.register(prog, p.toAbsolutePath().toString());
                } catch (Throwable t) {
                    anomalies.add(stem + " : parse failed " + name + " : "
                            + t.getClass().getSimpleName() + " : " + t.getMessage());
                }
            }

            FindingReporter rep = new FindingReporter();
            GlobalCallGraphBuilder builder = new GlobalCallGraphBuilder(store);
            AnalysisEngine engine = new AnalysisEngine(store,
                    DefaultCheckerRegistry.taintOnly(), rep,
                    new SymbolicInterpreter(), builder.build());
            engine.run();

            List<String> bads = new ArrayList<>();
            List<String> goods = new ArrayList<>();
            List<String> others = new ArrayList<>();
            for (Finding f : rep.findings()) {
                String fn = f.function() == null ? "?" : f.function().name();
                String c = classify(fn, badNames, goodNames);
                if (c.equals("BAD")) bads.add(fn);
                else if (c.equals("GOOD")) goods.add(fn);
                else others.add(c);
            }

            String verdict;
            if (!goods.isEmpty()) verdict = "HAS_GOOD_FINDING";
            else if (!bads.isEmpty()) verdict = "BAD_ONLY";
            else if (!others.isEmpty()) verdict = "OTHER_ONLY";
            else verdict = "SILENT";
            verdictByClass.merge(verdict, 1, Integer::sum);

            if (!goods.isEmpty() || !others.isEmpty() || bads.size() > 1) {
                anomalies.add(stem + " : bad=" + bads + " good=" + goods + " other=" + others);
            }
        }

        System.out.println("verdicts: " + verdictByClass);
        System.out.println("anomalies: " + anomalies.size());
        for (String a : anomalies) System.out.println("  ANOM " + a);
    }
}
