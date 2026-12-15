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
package org.fathom.dfa.checkers.juliet;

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

import org.fathom.dfa.analyze.AnalysisEngine;
import org.fathom.dfa.checkers.DefaultCheckerRegistry;
import org.fathom.dfa.cg.GlobalCallGraphBuilder;
import org.fathom.dfa.solver.SymbolicInterpreter;
import org.fathom.dfa.store.InMemoryGlobalTACStore;
import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;
import org.fathom.tac.TacDemo;
import org.fathom.tac.ir.TacProgram;
import org.fathom.tac.translate.TacBuilder;

/**
 * How many findings does the engine actually make in one Juliet bucket?
 *
 * <p>The runner's attribution is bucket-level: the whole family shares
 * one {@code FindingReporter}, and {@code countFile} matches a finding
 * against the bucket's bad / good name expansion by the function name
 * the finding carries.  One finding on a bad-named function therefore
 * turns every file of that bucket into a true positive.</p>
 *
 * <p>This probe replays the family run for the free-non-heap
 * registry and reports, per bucket, how many findings the engine made
 * and on which functions - so a TP number can be quoted as both
 * "N buckets, each one finding" (the engine's truth) and
 * "N x M files" (the runner's number).</p>
 *
 * <p>The engine's findings carry the <em>raw local</em> name of the
 * function they landed on, so a bucket whose helpers are declared
 * without the CWE prefix ({@code badSink}) needs those short names in
 * its bad / good sets - the same way {@code countFile} puts them
 * there.  Without that every finding lands in {@code OTHER} and the
 * probe reports silence for a bucket that in fact fired.</p>
 *
 * <p>Usage:</p>
 *
 * <pre>
 *   java -cp &lt;test-classes&gt;:&lt;classes&gt;:&lt;deps&gt; \
 *        org.fathom.dfa.checkers.juliet.FreeNonHeapBucketProbe \
 *        &lt;family directory&gt; [flow ...]
 * </pre>
 */
public final class FreeNonHeapBucketProbe {

    /** The bucket stem: the category and the flow number, without the
     * variant spelling. */
    private static final Pattern BUCKET =
            Pattern.compile("^(CWE\\d+_[A-Za-z0-9_]+)_(\\d{2,3})([a-zA-Z]*)\\.(?:c|cpp)$");

    /** The runner's default short-name harvest: the helper functions a
     * Juliet file declares without the CWE prefix.  The engine's
     * findings carry the raw local name, so the attribution has to
     * know them too. */
    private static final Pattern SHORT_NAME = Pattern.compile(
            "(?:static\\s+)?(?:void|int|char|size_t|wchar_t|long|unsigned)\\s+(bad\\w*|good\\w*)\\s*\\(");

    private static String classify(String fn, Set<String> badNames, Set<String> goodNames) {
        if (badNames.contains(fn)) return "BAD";
        if (goodNames.contains(fn)) return "GOOD";
        return "OTHER:" + fn;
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
                 String stem = m.group(1) + "_" + m.group(2);
                 if (!flows.isEmpty() && !flows.contains(m.group(2))) return;
                 buckets.computeIfAbsent(stem, k -> new ArrayList<>()).add(p);
             });
        }

        System.out.println("buckets: " + buckets.size());

        int bucketsWithBad = 0;
        int bucketsWithGood = 0;
        int bucketsSilent = 0;
        int findingsOnBad = 0;
        Map<Integer, Integer> findingsPerBucket = new TreeMap<>();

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
                    String src = Files.readString(p);
                    // The runner's short-name harvest: a name that starts
                    // with "good" is a good side, everything else a bad
                    // side.  The engine's findings carry these raw
                    // local names, so the attribution needs them.
                    Matcher sm = SHORT_NAME.matcher(src);
                    while (sm.find()) {
                        String sn = sm.group(1);
                        if (sn.startsWith("good")) goodNames.add(sn);
                        else badNames.add(sn);
                    }
                    String withHeader = JulietSupport.withHeader(src, name);
                    TacBuilder.setPreserveMemberCallNameForTU(null);
                    TacProgram prog = new TacBuilder().build(TacDemo.parse(withHeader));
                    store.register(prog, p.toAbsolutePath().toString());
                } catch (Throwable t) {
                    System.out.println("  PARSE FAILED " + name + " : " + t.getMessage());
                }
            }

            FindingReporter rep = new FindingReporter();
            GlobalCallGraphBuilder builder = new GlobalCallGraphBuilder(store);
            AnalysisEngine engine = new AnalysisEngine(store,
                    DefaultCheckerRegistry.freeNonHeapOnly(), rep,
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

            if (!goods.isEmpty()) {
                bucketsWithGood++;
                System.out.println("  HAS_GOOD_FINDING " + stem + " : " + goods);
            }
            if (!bads.isEmpty()) bucketsWithBad++;
            else if (goods.isEmpty() && others.isEmpty()) {
                bucketsSilent++;
                System.out.println("  SILENT " + stem);
            }
            findingsOnBad += bads.size();
            findingsPerBucket.merge(bads.size(), 1, Integer::sum);
            if (!others.isEmpty()) {
                System.out.println("  OTHER " + stem + " : " + others);
            }
        }

        System.out.println("buckets with a bad-name finding : " + bucketsWithBad);
        System.out.println("buckets with a good-name finding: " + bucketsWithGood);
        System.out.println("buckets silent                  : " + bucketsSilent);
        System.out.println("findings on bad-named functions  : " + findingsOnBad);
        System.out.println("findings per bucket histogram   : " + findingsPerBucket);
    }
}
