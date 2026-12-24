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
import java.util.LinkedHashSet;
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
 * How many findings does the DOUBLE FREE engine actually make in one
 * Juliet bucket?
 *
 * <p>The runner's attribution is bucket-level: the whole family shares
 * one {@code FindingReporter}, and {@code countFile} matches a finding
 * against the bucket's bad / good name expansion by the function name
 * the finding carries.  One finding on a bad-named function therefore
 * turns every file of that bucket into a true positive.</p>
 *
 * <p>This probe replays the family run for the double-free registry
 * and reports, per bucket, how many findings the engine made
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
 * <p>R298: a member function of the bucket's C++ class carries the
 * class in its <em>qualified</em> name
 * ({@code CWE590_..._81_bad::action}) while its plain name
 * ({@code action}) is the same on both sides of the test case, so the
 * plain name says nothing about which side a finding belongs to.  The
 * probe therefore classifies on the qualified name first - exactly as
 * the runner's {@code qualifiedMatches} does - and falls back to the
 * plain name only when the qualified name carries no class.</p>
 *
 * <p>Usage:</p>
 *
 * <pre>
 *   java -cp &lt;test-classes&gt;:&lt;classes&gt;:&lt;deps&gt; \
 *        io.github.maijunsec.fathom.dfa.checkers.juliet.DoubleFreeBucketProbe \
 *        &lt;family directory&gt; [flow ...]
 * </pre>
 */
public final class DoubleFreeBucketProbe {

    /** The bucket stem: the category and the flow number, without the
     * variant spelling. */
    private static final Pattern BUCKET =
            Pattern.compile("^(CWE\\d+_[A-Za-z0-9_]+_[0-9]{2,3})([a-z]|_(?:bad|good\\w*))?\\.(?:c|cpp)$");

    /** The runner's default short-name harvest: the helper functions a
     * Juliet file declares without the CWE prefix.  The engine's
     * findings carry the raw local name, so the attribution has to
     * know them too. */
    private static final Pattern SHORT_NAME = Pattern.compile(
            "(?:static\\s+)?(?:void|int|char|size_t|wchar_t|long|unsigned)\\s+(bad\\w*|good\\w*)\\s*\\(");

    /** The flow number at the end of a bucket stem. */
    private static String flowOf(String stem) {
        java.util.regex.Matcher m =
                Pattern.compile("_(\\d{2,3})$").matcher(stem);
        // find(), not matches(): the flow number sits at the END of
        // the stem, so the pattern must not be anchored at its start.
        return m.find() ? m.group(1) : "?";
    }

    /**
     * The OLD attribution rule: the plain name of the function, matched
     * against the bucket's name expansion.
     */
    private static String classifyByPlainName(String plain,
            Set<String> badNames, Set<String> goodNames) {
        if (badNames.contains(plain)) return "BAD";
        if (goodNames.contains(plain)) return "GOOD";
        return "OTHER:" + plain;
    }

    /**
     * The NEW attribution rule (R298): the qualified name of the
     * function, matched against the bucket's name expansion.  A member
     * function carries its class in the qualified name, and the class
     * is what separates the bad side from the good side - the plain
     * name of a member is the same on both sides.
     *
     * <p>The rule is the one {@code AbstractJulietTestRunner} uses, and
     * it is written out here rather than called so that the probe does
     * not depend on the runner's revision: the same probe then runs on
     * both sides of the A/B and measures the engine, not the harness.
     * </p>
     */
    private static String classifyByQualifiedName(String plain, String qualified,
            Set<String> badNames, Set<String> goodNames) {
        if (qualified == null || qualified.isEmpty()) {
            return classifyByPlainName(plain, badNames, goodNames);
        }
        if (qualified.contains("::")) {
            if (qualifiedMatches(badNames, qualified)) return "BAD";
            if (qualifiedMatches(goodNames, qualified)) return "GOOD";
            return "OTHER:" + plain + "@" + qualified;
        }
        return classifyByPlainName(plain, badNames, goodNames);
    }

    /**
     * Does a qualified function name belong to one of the names?
     *
     * <p>The name has to be followed by {@code "::"} <em>and</em> a
     * member name, so the class {@code CWE590_..._81_bad} does not
     * claim the members of a class called {@code ..._81_badness}, and a
     * qualified name that ends at the separator names no member at
     * all.</p>
     */
    private static boolean qualifiedMatches(Set<String> names, String qualified) {
        if (qualified == null || qualified.isEmpty()) return false;
        for (String n : names) {
            if (n == null || n.isEmpty()) continue;
            if (!qualified.startsWith(n + "::")) continue;
            if (qualified.length() > n.length() + 2) return true;
        }
        return false;
    }

    public static void main(String[] args) throws IOException {
        Path root = Paths.get(args[0]);
        List<String> flows = new ArrayList<>();
        for (int i = 1; i < args.length; i++) flows.add(args[i]);

        Map<String, List<Path>> buckets = new TreeMap<>();
        int[] seen = new int[3];
        try (Stream<Path> s = Files.walk(root)) {
            s.filter(Files::isRegularFile)
             .filter(p -> {
                 String l = p.getFileName().toString().toLowerCase();
                 return l.endsWith(".c") || l.endsWith(".cpp");
             })
             .sorted(Comparator.comparing(p -> p.getFileName().toString()))
             .forEach(p -> {
                 seen[0]++;
                 Matcher m = BUCKET.matcher(p.getFileName().toString());
                 if (!m.matches()) return;
                 seen[1]++;
                 String stem = m.group(1);
                 if (!flows.isEmpty() && !flows.contains(flowOf(stem))) return;
                 seen[2]++;
                 buckets.computeIfAbsent(stem, k -> new ArrayList<>()).add(p);
             });
        }

        System.out.println("files seen: " + seen[0]
                + " / matched the bucket pattern: " + seen[1]
                + " / in the requested flow: " + seen[2]);
        System.out.println("buckets: " + buckets.size());

        int bucketsWithBad = 0;
        int bucketsWithGood = 0;
        int bucketsSilent = 0;
        int findingsOnBad = 0;
        int findingsOnGood = 0;
        // The same findings under the OLD rule (plain name only) - the
        // number the runner used before R298.
        int oldRuleBad = 0;
        int oldRuleGood = 0;
        Map<Integer, Integer> findingsPerBucket = new TreeMap<>();

        for (Map.Entry<String, List<Path>> e : buckets.entrySet()) {
            String stem = e.getKey();
            Set<String> badNames = AbstractJulietTestRunner.expandFamilyNames(stem + "_bad");
            Set<String> goodNames = new LinkedHashSet<>();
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
                    DefaultCheckerRegistry.doubleFreeOnly(), rep,
                    new SymbolicInterpreter(), builder.build());
            engine.run();

            List<String> bads = new ArrayList<>();
            List<String> goods = new ArrayList<>();
            List<String> others = new ArrayList<>();
            for (Finding f : rep.findings()) {
                String plain = f.function() == null ? "?" : f.function().name();
                String qualified = f.function() == null ? "" : f.function().qualifiedName();
                String old = classifyByPlainName(plain, badNames, goodNames);
                if (old.equals("BAD")) oldRuleBad++;
                else if (old.equals("GOOD")) oldRuleGood++;
                String c = classifyByQualifiedName(plain, qualified, badNames, goodNames);
                if (c.equals("BAD")) bads.add(plain + "@" + qualified);
                else if (c.equals("GOOD")) goods.add(plain + "@" + qualified);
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
            findingsOnGood += goods.size();
            findingsPerBucket.merge(bads.size(), 1, Integer::sum);
            if (!others.isEmpty()) {
                System.out.println("  OTHER " + stem + " : " + others);
            }
        }

        System.out.println("buckets with a bad-name finding : " + bucketsWithBad);
        System.out.println("buckets with a good-name finding: " + bucketsWithGood);
        System.out.println("buckets silent                  : " + bucketsSilent);
        System.out.println("findings on bad-named functions  : " + findingsOnBad);
        System.out.println("findings on good-named functions: " + findingsOnGood);
        System.out.println("OLD rule (plain name)  bad/good : " + oldRuleBad + " / " + oldRuleGood);
        System.out.println("NEW rule (qualified)   bad/good : " + findingsOnBad + " / " + findingsOnGood);
        System.out.println("findings per bucket histogram   : " + findingsPerBucket);
    }
}
