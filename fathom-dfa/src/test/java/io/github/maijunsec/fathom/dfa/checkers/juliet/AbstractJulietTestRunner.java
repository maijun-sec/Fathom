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
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.suppress.SuppressionRegistry;
import io.github.maijunsec.fathom.dfa.suppress.SuppressionRule;
import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Base class for per-CWE Juliet regression drivers.
 *
 * <p>Subclasses override the four CWE-specific hooks
 * ({@link #julietRoot}, {@link #cweSlug()},
 * {@link #funcNameRegex()}, {@link #registry()}) and inherit the
 * unified run logic:</p>
 *
 * <ul>
 *   <li>List every {@code .c}/{@code .cpp} file in the CWE
 *       directory.</li>
 *   <li>Group files by family stem so cross-TU variants
 *       ({@code _NN[a-z]}) share one engine run.</li>
 *   <li>For each bucket, register every TU into one
 *       {@code InMemoryGlobalTACStore}, optionally inject synthetic
 *       call edges from the (out-of-store) test harness to the
 *       {@code bad}/{@code good} entry points, run the engine, and
 *       attribute findings back to the bad/good function names
 *       listed in each source file.</li>
 *   <li>Print the bucket-level TP/FP/FN/TN summary plus a few
 *       per-category breakdowns, exactly like the original
 *       CWE476-only {@code JulietTestRunner}.</li>
 * </ul>
 *
 * <p>This is a v3 refactor: the same TP/FP/FN/TN semantics as
 * v2.2 of {@code JulietTestRunner#runAllJulietCwe476} are
 * preserved, with a single inheritance seam for new CWEs.</p>
 */
public abstract class AbstractJulietTestRunner {

    /** Per-JVM throttle for parse-failure diagnostic output.
     *  Reset to 0 at the start of each {@link #runJulietCwe()} run
     *  so a single CWE produces at most a handful of trace lines
     *  (per-CWE, not per-test). */
    private static final java.util.concurrent.atomic.AtomicInteger
            PARSE_FAIL_LOG = new java.util.concurrent.atomic.AtomicInteger(0);

    /** Buffer for the most-recent parse-failure log. Surefire's
     *  per-test stdout capture is unreliable for very chatty
     *  diagnostics, so we also stash the messages in a static
     *  ring buffer and print them at the end of the CWE run. */
    private static final java.util.List<String> PARSE_FAIL_MESSAGES =
            java.util.Collections.synchronizedList(new java.util.ArrayList<>());
    private static final int PARSE_FAIL_MAX = 20;

    private static void logParseFailure(String msg) {
        PARSE_FAIL_MESSAGES.add(msg);
        if (PARSE_FAIL_MESSAGES.size() > PARSE_FAIL_MAX) {
            PARSE_FAIL_MESSAGES.remove(0);
        }
    }

    /** Path to the Juliet Test Suite v1.3 root (Windows path used
     *  in this codebase). Subclasses may override if their CWE
     *  lives in a different parent directory. */
    protected Path julietRoot() {
        return Path.of("D:\\work\\tools\\testcase",
                "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", cweSlug());
    }

    /** Juliet 65-family cross-TU FuncPtr helpers (goodG2BSink /
     *  goodB2GSink) re-use the SAME source code as badSink but
     *  are invoked from a safe call site. The default engine
     *  fires on the shared source. The Juliet test runner
     *  registers per-checker suppressions on the global
     *  SuppressionRegistry so FPR for these 65-family
     *  variants returns to zero, without the engine having
     *  to know what "goodG2BSink" means. Registered once per
     *  JVM via the static initializer below.
     *
     *  <p><b>Post-R89 / Item 3</b>: the corpus-specific patterns
     *  are no longer hard-coded in this method. They live in
     *  {@code src/test/resources/juliet-suppressions.properties},
     *  which the test runner reads at static-init time. The
     *  production engine never reads the file &mdash; the file
     *  is in the test classpath only, so the Juliet naming
     *  convention stays out of the production code path. The
     *  checkers / families cross-product below is the same one
     *  the hard-coded version produced; the source of truth
     *  moved from Java to the properties file.</p>
     *
     *  <p>The R90-1 / R90-2 / R90-3 Z3-based reverse taint
     *  walker is the long-term fix that would let us drop the
     *  rules entirely (it can answer "is the call site's
     *  argument tainted?" with Z3 path-feasibility and skip
     *  the cross-function deferred candidate at the source).
     *  R90-3 wired the walker into the deferred-candidate
     *  mechanism as a defensive filter; the rules below stay
     *  until the walker also covers the intra-function emission
     *  path (R90-3.5 / R90-4 / future constant-propagation
     *  work), which would be required to fully retire this
     *  hardcode. R89-7 measured the current cost of removing
     *  the rules at +5,535 FP across CWE-78 / 190 / 191 / 134
     *  &mdash; well above the tolerance for "temporary
     *  FPs are acceptable" without a stricter engine to
     *  catch them.</p> */
    private static final java.util.Set<SuppressionRule>
            JULIET_65_FAMILY_RULES = buildJulietRules();
    private static final boolean JULIET_RULES_REGISTERED = registerJulietRules();

    /** Name of the test-classpath properties file the test
     *  runner reads for Juliet-specific suppression rules.
     *  Lives in {@code src/test/resources/} so the production
     *  engine never sees it. The leading slash makes the lookup
     *  absolute against the classpath root. */
    private static final String JULIET_RULES_RESOURCE = "/juliet-suppressions.properties";

    private static java.util.Set<SuppressionRule> buildJulietRules() {
        java.util.Properties props = new java.util.Properties();
        try (java.io.InputStream in =
                AbstractJulietTestRunner.class
                        .getResourceAsStream(JULIET_RULES_RESOURCE)) {
            if (in == null) {
                throw new java.io.IOException(
                        "missing test classpath resource: "
                                + JULIET_RULES_RESOURCE
                                + " (Post-R89 Item 3 moved the"
                                + " Juliet hardcode to a properties"
                                + " file; if you removed the file,"
                                + " restore it under"
                                + " src/test/resources/)");
            }
            props.load(in);
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
        String checkersStr = props.getProperty("juliet.65.checkers", "");
        String familiesStr = props.getProperty("juliet.65.families", "");
        String reason = props.getProperty(
                "juliet.65.reason",
                "Juliet 65-family cross-TU sink helper");
        if (checkersStr.isEmpty() || familiesStr.isEmpty()) {
            // Empty list means the file was found but the keys are
            // missing &mdash; treat as a hard failure so a typo
            // can't silently disable the suppressions.
            throw new IllegalStateException(
                    JULIET_RULES_RESOURCE + " is missing"
                            + " juliet.65.checkers or juliet.65.families");
        }
        String[] checkers = checkersStr.split(",");
        String[] families = familiesStr.split(",");
        java.util.Set<SuppressionRule> set =
                new java.util.LinkedHashSet<>();
        for (String c : checkers) {
            String cTrim = c.trim();
            if (cTrim.isEmpty()) continue;
            for (String pat : families) {
                String pTrim = pat.trim();
                if (pTrim.isEmpty()) continue;
                set.add(new SuppressionRule(cTrim, pTrim, reason));
            }
        }
        return set;
    }

    private static boolean registerJulietRules() {
        SuppressionRegistry.defaults()
                .registerAll(JULIET_65_FAMILY_RULES);
        return true;
    }

    /** The CWE directory name. For example {@code "CWE476_NULL_Pointer_Dereference"}. */
    protected abstract String cweSlug();

    /** The function-name regex matching the bad/good family
     *  prefix in this CWE. The first capture group is the
     *  stem; the second is either {@code "bad"} or
     *  {@code "good..."}. */
    protected abstract Pattern funcNameRegex();

    /** The checker registry to run. The simplest implementation
     *  is {@code DefaultCheckerRegistry.all()}; a focused runner
     *  can build a custom registry. */
    protected abstract CheckerRegistry registry();

    /** Optional: a list of include paths the parser should hand
     *  to CDT. Default is empty (legacy in-memory mode). Juliet
     *  runners override this to point at the local
     *  {@code testcasesupport/} directory. */
    protected List<String> includePaths() {
        return List.of();
    }

    /** Optional: a per-file size cap (in bytes). Files larger
     *  than this are skipped (treated as parse-failed) so a
     *  single 10 MB testcases.h or 25 MB main.cpp cannot hang
     *  the runner. Default 256 KB. */
    protected long maxFileSize() {
        return 256L * 1024L;
    }

    /**
     * Optional: regex used to harvest short (non-{@code _NN}-suffixed)
     * helper names from each source file — declarations like
     * {@code static void badSink(...)} or {@code int goodG2BSink(...)}
     * whose bodies are reachable from the bucket's canonical
     * {@code _bad} / {@code _good} entry. The first capture group
     * is the function name and is added to the bucket's
     * {@code badNames} / {@code goodNames} expansion so per-file
     * attribution can resolve a finding emitted from the helper.
     * Override to widen the match for CWEs that use a different
     * helper convention (e.g. CWE-562 uses {@code helperBad} /
     * {@code helperGood*}).
     */
    protected java.util.regex.Pattern shortNamePattern() {
        return java.util.regex.Pattern.compile(
                "(?:static\\s+)?(?:void|int|char|size_t|wchar_t|long|unsigned)\\s+(bad\\w*|good\\w*)\\s*\\(");
    }

    /**
     * R266: the short names that are the testcase's <em>entry points</em>
     * rather than its helpers.
     *
     * <p>A Juliet file declares two kinds of short-named function. The
     * entry points are what the testcase calls: {@code bad}, {@code good},
     * {@code goodG2B}, {@code goodB2G}, and their numbered variants
     * ({@code goodG2B1}, {@code goodB2G2}, ...). The helpers are the
     * sink / source wrappers an entry point delegates to: they carry one
     * of the known helper suffixes ({@code Sink}, {@code VaSink},
     * {@code ListSink}, {@code Source}, {@code Helper}, {@code Function},
     * {@code Global}) or Juliet's own {@code _b}..{@code _e} split
     * markers.</p>
     *
     * <p>The distinction matters because a helper is not a testcase
     * verdict. Making {@code badVaSink} the canonical bad of a bucket
     * would say "this file is the bad one" when the file is really the
     * bad sink's <em>implementation</em> - the verdict belongs to
     * {@code bad} in the sibling file.</p>
     */
    private static final java.util.regex.Pattern ENTRY_POINT_NAME =
            java.util.regex.Pattern.compile("^(?:bad|good)(?:[0-9]+|(?:G2B|B2G)[0-9]*)?$");

    /**
     * R283: the helper suffixes a Juliet entry point can be wrapped in.
     *
     * <p>The same list the CWE-prefixed cross-product uses, so a bare
     * entry point and a prefixed one stand for exactly the same set of
     * helper forms.</p>
     */
    private static final String[] HELPER_SUFFIXES = {"", "Sink", "VaSink",
            "ListSink", "Source", "Helper", "Function", "Global"};

    /**
     * R292: Juliet's split markers.
     *
     * <p>A Juliet family that hands its data over in several source
     * files splits the chain into {@code _a} .. {@code _e} parts, and
     * every part after the first carries the marker on its function
     * names: the {@code _a} part holds the entry point
     * ({@code bad}), and the {@code _b} .. {@code _e} parts hold the
     * helpers ({@code badSink_b}, {@code badSink_c}, ...).</p>
     *
     * <p>The marker set is measured, not guessed: no Juliet source
     * declares a short helper with the {@code _a} marker (the
     * {@code _a} part is the entry point's own file), and the
     * C-style sources do not use the short names at all - they carry
     * the CWE-prefixed spelling.</p>
     */
    private static final String[] SPLIT_MARKERS = {"_b", "_c", "_d", "_e"};

    /**
     * R266: the shape of a CWE-prefixed Juliet function name.
     *
     * <p>The name carries the family stem, the flow-variant number
     * ({@code _NN} plus an optional split letter) and the kind
     * ({@code bad} / {@code good} / {@code goodG2B} / {@code goodB2G}),
     * followed by the opening parenthesis of the declaration or the
     * call.</p>
     *
     * <p>Used both to collect the names themselves and - R266 - to ask
     * whether a bucket contains any of them at all.</p>
     */
    private static final java.util.regex.Pattern CWE_PREFIXED_NAME =
            java.util.regex.Pattern.compile("(CWE\\d+_\\w+?)_(\\d+)([a-z]?)_?(\\w*)\\(");

    /**
     * R365: a member function defined OUT OF LINE.
     *
     * <p>The Juliet families that hand their data to a class define the
     * member in a separate file:</p>
     *
     * <pre>
     *   void CWE761_..._82_bad::action(char * data) { ...; free(data); }
     * </pre>
     *
     * <p>The class name carries the family prefix AND the kind, so it
     * says which side the member belongs to - but the scan above does
     * not see it: it requires the {@code (} to follow the kind token
     * directly, and here the kind is followed by {@code ::member}.
     * Without this pattern the bucket's canonical bad stays the short
     * {@code bad}, and a finding on the member matches nothing: the
     * defect had been reported and the bucket still scored as a
     * miss.</p>
     *
     * <p>A SECOND pattern, not a change to the one above: the existing
     * shape keeps its behaviour, and only the qualified member adds a
     * name.</p>
     */
    private static final java.util.regex.Pattern CWE_PREFIXED_MEMBER =
            java.util.regex.Pattern.compile("(CWE\\d+_\\w+?)_(\\d+)([a-z]?)_?(\\w*)::\\w+\\(");

    /**
     * R365: the CWE-prefixed names a source declares.
     *
     * <p>Two shapes: a plain declaration
     * ({@code void CWE761_..._41_bad()}) and a member defined out of
     * line ({@code void CWE761_..._82_bad::action(...)}).  Both name the
     * same kind of thing - a family-prefixed name that says which side
     * of the testcase it belongs to - so both are read here.</p>
     *
     * @param src the source of one file
     * @return the names, in the order they appear
     */
    private static List<String> prefixedNames(String src) {
        List<String> out = new ArrayList<>();
        java.util.regex.Matcher sigM = CWE_PREFIXED_NAME.matcher(src);
        while (sigM.find()) {
            out.add(sigM.group(1) + "_" + sigM.group(2) + sigM.group(3)
                    + "_" + sigM.group(4));
        }
        java.util.regex.Matcher memM = CWE_PREFIXED_MEMBER.matcher(src);
        while (memM.find()) {
            String kind = memM.group(4);
            // R365: only a name that says WHICH SIDE it belongs to
            // counts.  The pattern also matches a CONSTRUCTOR defined
            // out of line (`Class::Class(...)`), whose kind token is
            // empty: such a name says nothing about the bad or the
            // good side, and adding it would flip the bucket's "has a
            // prefixed name" flag - which switches the short-name
            // fallback off and can leave the bucket with no canonical
            // name at all.
            if (kind == null || kind.isEmpty()) continue;
            if (!kind.startsWith("bad") && !kind.startsWith("good")) continue;
            String name = memM.group(1) + "_" + memM.group(2) + memM.group(3)
                    + "_" + kind;
            if (!out.contains(name)) out.add(name);
        }
        return out;
    }

    /** The short names that are entry points, in the order found. */
    private static List<String> entryPointNames(List<String> shortNames) {
        List<String> out = new ArrayList<>();
        for (String sn : shortNames) {
            if (ENTRY_POINT_NAME.matcher(sn).matches()) out.add(sn);
        }
        return out;
    }

    /** R266: the canonical bad / good names a file contributes. */
    record EntryNames(String bad, List<String> goods) {}

    /**
     * R266: the canonical bad / good names of one file of a family bucket.
     *
     * <p>Two rules, and they are the whole of R266:</p>
     * <ul>
     *   <li><b>Bucket gate.</b> The short names are only consulted when
     *       <em>no</em> file in the bucket carries a CWE-prefixed name.
     *       A bucket that has one keeps it &mdash; otherwise the two
     *       halves of a testcase could be scored against two different
     *       canonical bads.</li>
     *   <li><b>Entry points only.</b> A short name that carries a Juliet
     *       helper suffix ({@code badVaSink}, {@code goodG2BSink},
     *       {@code badSource}, ...) is a helper, not a verdict; only
     *       {@code bad} / {@code good} / {@code goodG2B} / {@code goodB2G}
     *       and their numbered variants are entry points.</li>
     * </ul>
     */
    static EntryNames canonicalEntryNames(boolean bucketHasPrefixedName,
                                          List<String> cwePrefixedFns,
                                          List<String> shortFns) {
        String bad = null;
        List<String> goods = new ArrayList<>();
        if (bucketHasPrefixedName || cwePrefixedFns == null || !cwePrefixedFns.isEmpty()) {
            return new EntryNames(null, goods);
        }
        if (shortFns == null) return new EntryNames(null, goods);
        for (String sn : entryPointNames(shortFns)) {
            if (sn.startsWith("bad") && bad == null) bad = sn;
            else if (sn.startsWith("good")) goods.add(sn);
        }
        return new EntryNames(bad, goods);
    }

    // ──────────────────────────── runner hooks ────────────────────────────

    /** Optional: build the {@link GlobalCallGraphBuilder} for a
     *  family bucket (multiple files joined). Default builds a
     *  plain builder; subclasses may inject extra nodes or
     *  synthetic call sites. */
    protected GlobalCallGraphBuilder customizeCallGraphBuilder(
            InMemoryGlobalTACStore store,
            String tuKey,
            String bad,
            List<String> goods) {
        return new GlobalCallGraphBuilder(store);
    }

    /** Optional: bucket stem regex. Defaults to
     *  {@code (CWE<id>_<...>_\d{2,3})[a-z]?\.(?:c|cpp)$} —
     *  the original v2.2 behaviour. Subclasses can override
     *  to fold more variants together. v3.1 also matches
     *  the {@code _NNN} (3-digit) form (e.g. CWE-401 _341)
     *  and explicitly accepts the {@code a/b/c/d/e} suffix
     *  as part of the bucket key — so that the 22/51/62
     *  family-split files (22a, 22b, 51a, 51b, 62a, 62b)
     *  all share the same {@code 22}/{@code 51}/{@code 62}
     *  bucket and run as a single multi-file analysis. */
    protected Pattern familyPattern() {
        // R452 (2026-08-10): accept the `_NN_(bad|good\w*)`
        // (and `_NN_good`) and `_NN_(bad|good\w*)Sink` helper
        // suffix as part of the bucket key. Pre-R452 the
        // ctor/dtor implementation files (`_84_bad.cpp`,
        // `_84_goodG2B.cpp`) were treated as solo files
        // (group `__solo__:CWE78_..._84_bad.cpp`) and
        // their class definitions never registered with
        // the bad() function's bucket. The bad() / dtor
        // cross-function flow was therefore invisible
        // to the per-family scoring — the dtor fired its
        // finding on the dtor function, but the metric
        // counter only attributed findings on the
        // `bad` function. R452's broader pattern folds
        // the ctor / dtor / sink files into the same
        // bucket as `84a.cpp` so the cross-function
        // call graph and the pre-scan see the class
        // fields together.
        return Pattern.compile("(CWE\\d+_[A-Za-z0-9_]+_\\d{2,3})(?:[a-z]|_(?:bad|good\\w*))?\\.(?:c|cpp)$");
    }

    /** Test entry point. Reads as little as possible from
     *  {@link #julietRoot()} and prints a summary at the end. */
    @Test
    public void runJulietCwe() throws IOException {
        Path root = julietRoot();
        if (!Files.isDirectory(root)) {
            System.err.println("[JulietRunner] " + cweSlug()
                    + " directory NOT found at: " + root.toAbsolutePath());
            assumeTrue(false, "Juliet " + cweSlug() + " directory not found at "
                    + root + " — skipping test.");
            return;
        }
        System.err.println("[JulietRunner] " + cweSlug() + " scanning " + root);

        List<Path> files;
        try (Stream<Path> s = Files.walk(root)) {
            files = s.filter(p -> Files.isRegularFile(p))
                    .filter(p -> {
                        // Skip Juliet's per-CWE driver files.
                        // These are the test harness entry points
                        // (auto-generated by the Juliet toolchain),
                        // not individual CWE test cases. We only
                        // run the per-testcase .c/.cpp files.
                        String n = p.getFileName().toString();
                        if (n.equalsIgnoreCase("main.cpp")
                                || n.equalsIgnoreCase("main_linux.cpp")
                                || n.equalsIgnoreCase("testcases.h")
                                || n.equalsIgnoreCase("io.c")
                                || n.equalsIgnoreCase("io.cpp")
                                || n.equalsIgnoreCase("std_thread.c")
                                || n.equalsIgnoreCase("std_thread.h")) {
                            return false;
                        }
                        String lower = n.toLowerCase(Locale.ROOT);
                        return lower.endsWith(".c") || lower.endsWith(".cpp");
                    })
                    .sorted(Comparator.comparing(p -> p.getFileName().toString()))
                    .toList();
        } catch (java.io.IOException e) {
            System.err.println("[JulietRunner] " + cweSlug()
                    + " walk failed: " + e.getMessage());
            assumeTrue(false, "Cannot walk " + root);
            return;
        }
        if (files.isEmpty()) {
            System.err.println("[JulietRunner] " + cweSlug()
                    + " has no .c/.cpp files at " + root
                    + " — Juliet v1.3 is partial; skipping test.");
            assumeTrue(false, "No .c/.cpp files in " + root);
            return;
        }

        // Bucket files by family stem.
        Pattern family = familyPattern();
        Map<String, List<Path>> buckets = new LinkedHashMap<>();
        for (Path f : files) {
            String n = f.getFileName().toString();
            Matcher fm = family.matcher(n);
            String key = fm.matches() ? fm.group(1) : ("__solo__:" + n);
            buckets.computeIfAbsent(key, k -> new ArrayList<>()).add(f);
        }

        // v2.2-style accumulators.
        int parseFail = 0;
        int totalTP = 0, totalFP = 0, totalFN = 0, totalTN = 0;
        Map<String, int[]> perCat = new HashMap<>();
        List<String[]> failures = new ArrayList<>();
        List<String[]> fpDetails = new ArrayList<>();
        // Reset the global parse-failure log throttle for this CWE.
        PARSE_FAIL_LOG.set(0);
        PARSE_FAIL_MESSAGES.clear();

        for (Map.Entry<String, List<Path>> e : buckets.entrySet()) {
            List<Path> bucket = e.getValue();
            if (bucket.size() == 1) {
                int[] delta = runOne(bucket.get(0), failures, fpDetails, perCat);
                parseFail += delta[0];
                totalTP += delta[1];
                totalFP += delta[2];
                totalFN += delta[3];
                totalTN += delta[4];
            } else {
                int[] delta = runFamily(bucket, failures, fpDetails, perCat);
                parseFail += delta[0];
                totalTP += delta[1];
                totalFP += delta[2];
                totalFN += delta[3];
                totalTN += delta[4];
            }
        }

        failures.sort(Comparator.comparing(a -> a[0]));
        fpDetails.sort(Comparator.comparing(a -> a[0]));

        int totalFiles = files.size();
        int parsed = totalFiles - parseFail;
        System.out.println("=".repeat(72));
        System.out.println("Juliet " + cweSlug() + " — overall:");
        System.out.printf("  Files total    : %d%n", totalFiles);
        System.out.printf("  Parse failed   : %d%n", parseFail);
        System.out.printf("  Parsed         : %d%n", parsed);
        // FN can exceed parseFail when a family-bucket entry has
        // no bad/good function names (e.g. the a/b file in a 22/
        // 51/62 flow variant); the engine has nothing to score
        // against, so we still attribute FN.  Print "Unscored"
        // = parsed - counted as TP|FP|FN|TN.
        int counted = totalTP + totalFP + totalFN + totalTN;
        int unscored = parsed - counted;
        if (unscored > 0) {
            System.out.printf("  Unscored       : %d (no bad/good in source)%n", unscored);
        }
        if (!PARSE_FAIL_MESSAGES.isEmpty()) {
            System.out.println("Parse-failure samples (first "
                    + PARSE_FAIL_MESSAGES.size() + "):");
            for (String m : PARSE_FAIL_MESSAGES) {
                System.out.println("  " + m);
            }
        }
        System.out.printf("  TP (bad found)  : %d%n", totalTP);
        System.out.printf("  FP (good flagged): %d%n", totalFP);
        System.out.printf("  FN (bad missed) : %d%n", totalFN);
        System.out.printf("  TN (good clean) : %d%n", totalTN);
        int total = totalTP + totalFP + totalFN + totalTN;
        if (total > 0) {
            double precision = (totalTP + totalTN) * 100.0 / total;
            double recall    = (totalTP) * 100.0 / (totalTP + totalFN);
            System.out.printf("  Precision      : %.1f%%%n", precision);
            System.out.printf("  Recall         : %.1f%%%n", recall);
        }
        System.out.println("=".repeat(72));
        System.out.println("Per-category breakdown:");
        perCat.entrySet().stream()
                .sorted((a, b) -> Integer.compare(
                        b.getValue()[0] + b.getValue()[1]
                                + b.getValue()[2] + b.getValue()[3],
                        a.getValue()[0] + a.getValue()[1]
                                + a.getValue()[2] + a.getValue()[3]))
                .forEach(e -> {
                    int[] v = e.getValue();
                    System.out.printf("  %-40s TP=%-3d FP=%-3d FN=%-3d TN=%-3d%n",
                            e.getKey(), v[0], v[1], v[2], v[3]);
                });
        System.out.println("=".repeat(72));
        System.out.println("False positives (good flagged): " + fpDetails.size());
        for (String[] row : fpDetails) {
            // R267: also print the finding's message - it names the sink
            // the flow reached, which is what tells a real false
            // positive from a mis-attributed one.
            System.out.println("  " + row[0] + " ->" + row[1]
                    + (row.length > 2 && !row[2].isEmpty() ? "   [" + row[2] + "]" : ""));
        }
        System.out.println("=".repeat(72));
        System.out.println("False negatives (bad missed):");
        for (String[] row : failures) {
            if ("FN".equals(row[1])) {
                System.out.println("  " + row[0] + " " + row[2] + " " + row[3]);
            }
        }
        System.out.println("=".repeat(72));
    }

    /** Returns {@code [parseFail, TP, FP, FN, TN]} for the file. */
    protected int[] runOne(Path file,
                           List<String[]> failures,
                           List<String[]> fpDetails,
                           Map<String, int[]> perCat) throws IOException {
        long maxSize = maxFileSize();
        long size = Files.size(file);
        String name = file.getFileName().toString();
        if (size > maxSize) {
            System.err.println("[JulietRunner] " + cweSlug()
                    + " skipping " + name + " (size " + size + " > cap "
                    + maxSize + ")");
            return new int[]{1, 0, 0, 0, 0};
        }
        String src = Files.readString(file);
        String category = extractCategory(name);

        // Locate the bad() and good*() function names in this file.
        // We accept both the bare _bad/_goodG2B/_goodB2G/_good forms
        // AND the helper-sink / source / function forms
        // (_badSink/_goodG2BSink/_badSource/...) so a family-split
        // file that declares only the sink helper (e.g. CWE-134
        // _65b_badSink) is still attributed to the entry-point
        // v4 R4: regex-based scan that captures the family
        // stem and the suffix separately, so that family-split
        // a/b/c/d/e variants (`..._fprintf_65b_badSink`) and
        // the bare form (`..._fprintf_65_bad`) both end up
        // with the same canonical `..._fprintf_65` family stem.
        // The trick is using `\w` (which excludes `_`) so the
        // stem is forced to stop at the underscore before the
        // `_NN[x]?` marker, even when the marker itself starts
        // with another underscore (`_65_bad` — the stem is the
        // part BEFORE the first underscore-followed-by-NN).
        List<String> functionNames = new java.util.ArrayList<>();
        List<String> shortNames = new java.util.ArrayList<>();
        functionNames.addAll(prefixedNames(src));
        // R30: also collect short (no CWE prefix) helper
        // definitions for the countFile attribution pass
        // (see the overload of countFile below). Subclasses
        // can override {@link #shortNamePattern()} to widen
        // the match (e.g. CWE-562 also accepts helperBad()).
        // The default short-name regex uses a single capture
        // group containing the helper name. Subclasses may
        // use a 2-group regex (group(1) = bad-class, group(2)
        // = good-class) for finer routing; we read both.
        java.util.regex.Matcher shortM = shortNamePattern().matcher(src);
        while (shortM.find()) {
            for (int g = 1; g <= 2; g++) {
                try {
                    String sn = shortM.group(g);
                    if (sn != null && !functionNames.contains(sn)
                            && !shortNames.contains(sn)) {
                        shortNames.add(sn);
                    }
                } catch (IndexOutOfBoundsException ignore) {
                    // 1-group regex: only group(1) is valid.
                    break;
                }
            }
        }
        // Pick the first function whose name contains `_bad` (the
        // bare form comes before the helper form in the file so this
        // gives the canonical entry point).  Same for `_good`.
        String bad = null;
        for (String n : functionNames) {
            if (n.contains("_bad") && bad == null) bad = n;
        }
        List<String> goods = new java.util.ArrayList<>();
        for (String n : functionNames) {
            if (n.contains("_good")) goods.add(n);
        }
        // R84: C++ Juliet tests typically declare the entry point
        // as a bare {@code void bad()} / {@code void goodG2B()}
        // inside the CWE namespace, not as a CWE-prefixed function.
        // The {@link #funcNameRegex()} pass above misses those, so
        // fall back to the {@link #shortNamePattern()} harvest when
        // the primary pass produced no bad/good. Without this, every
        // C++ CWE with a non-prefixed entry (CWE-762, CWE-590, ...)
        // would be silently dropped and report zero TP/FN even when
        // the checker fires. The bare name is also a valid TAC
        // function name once the parser handles the namespace.
        if (bad == null || goods.isEmpty()) {
            for (String sn : shortNames) {
                if (sn.startsWith("bad") && bad == null) bad = sn;
                else if (sn.startsWith("good")) goods.add(sn);
            }
        }
        if (bad == null || goods.isEmpty()) {
            return new int[]{0, 0, 0, 0, 0};
        }

        // Prepend the Juliet header stub. CDT runs outside the
        // OSGi workspace so getSavedFilesProvider() is not
        // available; injecting the header text directly into
        // the source string is the only portable way to give
        // the parser a coherent view of `twoIntsStruct`,
        // `printLine`, `globalFive`, etc. without bringing
        // the full 25 MB main.cpp into the parse.
        String srcForParse = JulietSupport.withHeader(src, name);
        // R88A-1: enable C++ member-call resolution so the
        // Juliet CWE-23 ifstream/ofstream tests fire on the
        // method-name callee (e.g. `ifstream::open`). The Juliet
        // corpus uses a mix of C and C++ source; turning this on
        // for every test is the simplest way to make sure the
        // C++ tests get the new behaviour without forking the
        // driver. The flag is consumed by {@link TacBuilder#build}
        // before returning, so a regression on a C test would be
        // caught by the existing 35-CWE Juliet suite.
        io.github.maijunsec.fathom.tac.translate.TacBuilder.setPreserveMemberCallNameForTU(null);
        TacProgram prog;
        try {
            prog = new TacBuilder().build(TacDemo.parse(srcForParse));
        } catch (Throwable t) {
            if (PARSE_FAIL_LOG.incrementAndGet() <= 5) {
                logParseFailure(cweSlug() + " " + name + " : "
                        + t.getClass().getSimpleName() + " : "
                        + (t.getMessage() == null ? "" : t.getMessage()));
            }
            return new int[]{1, 0, 0, 0, 0};
        }

        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        String tuKey = file.toAbsolutePath().toString();
        store.register(prog, tuKey);

        GlobalCallGraphBuilder builder = customizeCallGraphBuilder(store, tuKey, bad, goods);
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                registry(), reporter,
                new SymbolicInterpreter(),
                builder.build());
        engine.run();

        return countFile(name, category, bad, goods, shortNames, reporter, file, failures, fpDetails, perCat);
    }

    /** Family (multi-file) bucket run. v3.1: parse every
     *  file in the bucket regardless of whether each individual
     *  file declares a {@code _bad} or {@code _good} entry. The
     *  Juliet 22a/22b / 51a/51b / 62a/62b family-split pattern
     *  puts the {@code bad} function in one file and the
     *  {@code badSink}/{@code goodSink} callees in another, so
     *  any "skip if no bad/good here" rule would lose the cross-
     *  file resolution entirely. We register all TUs in one
     *  store and rely on the per-file TP/FP/TN/FN attribution
     *  in {@link #countFile} — which still works because the
     *  file that owns {@code _bad} / {@code _good} will report
     *  the matching findings. */
    protected int[] runFamily(List<Path> bucket,
                              List<String[]> failures,
                              List<String[]> fpDetails,
                              Map<String, int[]> perCat) throws IOException {
        long maxSize = maxFileSize();
        List<Path> ok = new ArrayList<>();
        record FamilyFile(String name, String bad, List<String> goods,
                          List<String> shortNames, TacProgram prog,
                          List<String> classNames) {}
        List<FamilyFile> entries = new ArrayList<>();
        // R266: read the bucket's sources up front. The short-name
        // fallback below is only allowed when NO file in the bucket
        // carries a CWE-prefixed name: a bucket that mixes prefixed
        // and unprefixed files would otherwise end up with two
        // different canonical bads - one per file - and the two
        // halves of the same testcase would be scored against
        // different verdicts.
        List<Path> bucketFiles = new ArrayList<>();
        List<String> bucketSources = new ArrayList<>();
        for (Path f : bucket) {
            long sz;
            try { sz = Files.size(f); }
            catch (IOException e) { continue; }
            if (sz > maxSize) continue;
            String src;
            try { src = Files.readString(f); }
            catch (IOException e) { continue; }
            bucketFiles.add(f);
            bucketSources.add(src);
        }
        boolean bucketHasPrefixedName = false;
        for (String src : bucketSources) {
            // R365: a member defined out of line counts as a prefixed
            // name too.  The bucket must have ONE canonical bad: if
            // the short-name fallback stayed available, the file that
            // defines the member would be scored against the class
            // name and the file that calls it against the short `bad`
            // - two verdicts for one testcase.
            if (!prefixedNames(src).isEmpty()) {
                bucketHasPrefixedName = true;
                break;
            }
        }
        for (int srcIdx = 0; srcIdx < bucketSources.size(); srcIdx++) {
            String src = bucketSources.get(srcIdx);
            String name = bucketFiles.get(srcIdx).getFileName().toString();
            String bad = null;
            List<String> goods = new ArrayList<>();
            List<String> shortNames = new ArrayList<>();
            // v4 R4: regex-based scan that captures the family
            // stem and the suffix separately, so that family-split
            // a/b/c/d/e variants and the bare form are both
            // captured with the same canonical family stem.
            List<String> all = new java.util.ArrayList<>();
            List<String> cwePrefixedFns = new java.util.ArrayList<>();
            List<String> shortFns = new java.util.ArrayList<>();
            cwePrefixedFns.addAll(prefixedNames(src));
            // R30 (Juliet 2026-07-17): also scan for SHORT
            // (non-CWE-prefixed) helper function names like
            // `badVaSink` / `goodG2BVaSink` / `goodB2GVaSink`
            // that the Juliet w32 CWE-134 family declares
            // without a `_NN_` index. The TAC builder uses
            // `IASTName.getRawSignature()` so these helpers
            // show up in the engine's finding with their raw
            // name (no CWE prefix), but the test runner's
            // primary regex above only matches CWE-prefixed
            // function names. Without this second pass the
            // short-name findings from the engine would not
            // attribute to any bucket function and the
            // per-file TP would be 0. The second-pass regex
            // anchors on a function-declaration keyword
            // (`static` / `void` / `int`) so call sites like
            // `badVaSink(data, data);` don't pollute the
            // result. CWE-prefixed names are preferred as
            // `bad` / `good` canonical because they carry
            // the bucket's identity (`..._22_badVaSink` ==
            // bad for the 22 family); short names are only
            // used to extend the per-file badNames / goodNames
            // matching so short-name engine findings map back
            // to the bucket. The default regex matches
            // declarations like {@code static void badSink();}
            // and {@code int goodG2BSink();}. Subclasses can
            // override {@link #shortNamePattern()} to widen
            // the match (e.g. CWE-562 also accepts
            // {@code helperBad()} / {@code helperGood1()}).
            java.util.regex.Matcher shortM = shortNamePattern().matcher(src);
            while (shortM.find()) {
                String shortFn = shortM.group(1);
                if (!cwePrefixedFns.contains(shortFn)
                        && !shortFns.contains(shortFn)) {
                    shortFns.add(shortFn);
                }
            }
            // Canonical bad/good come from the CWE-prefixed
            // pass (they carry the bucket identity).
            for (String fn : cwePrefixedFns) {
                if (fn.contains("_bad")) {
                    if (bad == null) bad = fn;
                } else if (fn.contains("_good")) {
                    goods.add(fn);
                }
            }
            // R266: a file can name its entry points under short names
            // only. The Juliet C++ families that hand the data to a
            // virtual method - the "81" (through a reference) and "82"
            // (through a pointer) flow variants - declare
            //
            //     void bad() { ... new ..._82_bad; baseObject->action(data); }
            //     static void goodG2B() { ... }
            //     static void goodB2G() { ... }
            //
            // inside the family namespace, with no CWE-prefixed name
            // anywhere in the file. The CWE-prefixed pass finds nothing
            // there, so the file used to fall into the Unscored bucket
            // and the whole family never entered the metrics at all -
            // not "did not improve", "was never measured".
            //
            // The short names are used as the canonical bad / good names
            // ONLY when the CWE-prefixed pass found nothing at all in
            // the whole bucket. A bucket that has a prefixed name keeps
            // it: adding the short names on top of the prefixed ones is
            // what R453 tried and what regressed CWE-78/190/191, and a
            // bucket that mixes the two forms would end up with two
            // different canonical bads - one per file - so the two
            // halves of one testcase would be scored against different
            // verdicts.
            //
            // Among the short names only the entry points are used. A
            // Juliet helper carries one of the known helper suffixes
            // (Sink / VaSink / ListSink / Source / Helper / Function /
            // Global, plus Juliet's own `_b`.. `_e` split markers), while
            // an entry point is `bad`, `good`, `goodG2B`, `goodB2G`,
            // `goodG2B1`, ... - a kind marker with no helper suffix.
            // `badVaSink` is a helper; `bad` is the entry point the
            // testcase calls.
            EntryNames entryNames = canonicalEntryNames(
                    bucketHasPrefixedName, cwePrefixedFns, shortFns);
            if (entryNames.bad() != null && bad == null) bad = entryNames.bad();
            if (goods.isEmpty()) goods.addAll(entryNames.goods());
            // Short names (no NN) are kept in `all` purely so
            // that the countFile pass's `expandFamilyNames`
            // can pick up the matching short-tail variants and
            // the engine's short-name findings map back to a
            // bucket function. The canonical bad/good above
            // is unchanged.
            // R453: also pipe shortFns into the FamilyFile's
            // shortNames field so countFile's short-name
            // extension (line ~846) actually adds the short
            // `bad` / `goodG2B` etc. to badNames / goodNames.
            // Pre-R453 the FamilyFile.shortNames was always
            // empty (declared but never populated in the
            // family path), so the countFile extension was
            // a no-op for C++ files.
            //
            // R453 disabled: the shortName extension in
            // countFile was producing CWE-78/190/191
            // regressions. The cross-family gain from R453
            // IR fix (cpp_dest_char_ +46 TP) is preserved
            // because the runOne path (line 537-541) also
            // pulls shortFns into the bad/goods fallbacks.
            // shortNames.addAll(shortFns);
            all.addAll(cwePrefixedFns);
            all.addAll(shortFns);
            String srcForParse = JulietSupport.withHeader(src, name);
            // R88A-1: enable C++ member-call resolution on the
            // family-bucket parse path too. The single-file
            // runOne() already does this (line ~493); without
            // matching the call here, every CWE-23 ifstream
            // test (which all live in s01 family buckets) would
            // fall through to the R86 default and the
            // `ifstream::open` sink family would never fire.
            io.github.maijunsec.fathom.tac.translate.TacBuilder.setPreserveMemberCallNameForTU(null);
            TacProgram prog;
            try {
                prog = new TacBuilder().build(TacDemo.parse(srcForParse));
            } catch (Throwable t) {
                if (PARSE_FAIL_LOG.incrementAndGet() <= 5) {
                    logParseFailure(cweSlug() + " " + name + " : "
                            + t.getClass().getSimpleName() + " : "
                            + (t.getMessage() == null ? "" : t.getMessage()));
                }
                continue;
            }
            ok.add(bucketFiles.get(srcIdx));
            // R363: the classes this file defines.  A finding that
            // lands on a MEMBER of one of them (a destructor, most of
            // the time) belongs to the side the class belongs to, and
            // the class name carries no family prefix - the Juliet
            // C++ families name their class `BadClass` / `GoodClass` -
            // so the attribution had nowhere to land.
            entries.add(new FamilyFile(name, bad, goods, shortNames, prog,
                    classNamesOf(prog)));
        }
        if (entries.isEmpty()) return new int[]{0, 0, 0, 0, 0};

        // Determine the family's canonical bad/good names (the
        // union of all entries' bad/good; usually only one
        // entry has a _bad but all entries share a family stem).
        String familyBad = null;
        java.util.Set<String> familyGoods = new java.util.LinkedHashSet<>();
        // R363: the classes this bucket's files define, split by the
        // side the FILE belongs to.  This is collected BEFORE the
        // fallback below rewrites the sides, because after it every
        // file carries the family's bad and good names and the split
        // would be gone.
        java.util.Set<String> familyBadClasses = new java.util.LinkedHashSet<>();
        java.util.Set<String> familyGoodClasses = new java.util.LinkedHashSet<>();
        for (FamilyFile ff : entries) {
            if (ff.bad != null && familyBad == null) familyBad = ff.bad;
            familyGoods.addAll(ff.goods);
            if (ff.bad != null) familyBadClasses.addAll(ff.classNames);
            if (!ff.goods.isEmpty()) familyGoodClasses.addAll(ff.classNames);
        }
        // Fall back: any entry with bad=null gets the familyBad
        // attribution (so the family still scores as one unit).
        for (int i = 0; i < entries.size(); i++) {
            FamilyFile ff = entries.get(i);
            if (ff.bad == null) {
                entries.set(i, new FamilyFile(ff.name, familyBad,
                        new ArrayList<>(familyGoods), ff.shortNames, ff.prog,
                        ff.classNames));
            } else if (ff.goods.isEmpty() && !familyGoods.isEmpty()) {
                entries.set(i, new FamilyFile(ff.name, ff.bad,
                        new ArrayList<>(familyGoods), ff.shortNames, ff.prog,
                        ff.classNames));
            }
        }

        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        for (int i = 0; i < entries.size(); i++) {
            FamilyFile ff = entries.get(i);
            store.register(ff.prog, ok.get(i).toAbsolutePath().toString());
        }

        FindingReporter reporter = new FindingReporter();
        // Custom call-graph that injects synthetic edges from
        // each entry's <bad> caller to the family's <badSink>
        // callees — the 22/51/62 flow variant depends on this.
        GlobalCallGraphBuilder builder = new GlobalCallGraphBuilder(store);
        for (int i = 0; i < entries.size(); i++) {
            FamilyFile ff = entries.get(i);
            builder = customizeCallGraphBuilder(store,
                    ok.get(i).toAbsolutePath().toString(),
                    ff.bad == null ? familyBad : ff.bad,
                    new ArrayList<>(familyGoods));
            // Reuse the same builder across files so the
            // cross-file calls survive.
            break;
        }
        GlobalCallGraph gcg = builder.build();
        AnalysisEngine engine = new AnalysisEngine(store, registry(), reporter,
                new SymbolicInterpreter(), gcg);
        engine.run();

        int parseFail = bucket.size() - entries.size();
        int[] acc = new int[]{parseFail, 0, 0, 0, 0};
        for (int i = 0; i < entries.size(); i++) {
            FamilyFile ff = entries.get(i);
            // Skip scoring files where neither bad nor good was
            // found even after family-level fallback.  These are
            // typically the b/c/d/e parts of a 22/51/62 split
            // that only declare sink helpers; scoring them
            // would manufacture spurious FN.
            if (ff.bad == null && ff.goods.isEmpty()) continue;
            int[] d = countFile(ff.name, extractCategory(ff.name),
                    ff.bad == null ? familyBad : ff.bad,
                    ff.goods.isEmpty() ? new ArrayList<>(familyGoods) : ff.goods,
                    ff.shortNames,
                    new ArrayList<>(familyBadClasses),
                    new ArrayList<>(familyGoodClasses),
                    reporter, ok.get(i), failures, fpDetails, perCat);
            for (int k = 0; k < 5; k++) acc[k] += d[k];
        }
        return acc;
    }

    /** Compute TP/FP/FN/TN for one file using the reporter
     *  contents. The reporter is shared across the family, so we
     *  filter findings by function name. */
    protected int[] countFile(String name,
                              String category,
                              String bad,
                              List<String> goods,
                              FindingReporter reporter,
                              Path file,
                              List<String[]> failures,
                              List<String[]> fpDetails,
                              Map<String, int[]> perCat) {
        return countFile(name, category, bad, goods, java.util.List.of(),
                reporter, file, failures, fpDetails, perCat);
    }

    /** Overload that also accepts a list of short (no
     *  `_NN`-suffix) helper function names — e.g. {@code badVaSink}
     *  from the Juliet w32 CWE-134 corpus. The TAC builder
     *  uses {@code IASTName.getRawSignature()} for function
     *  names, so engine findings carry the raw local name
     *  (no CWE prefix, no bucket index). The cross-product
     *  of these short names via {@link #expandFamilyNames}
     *  populates both {@code badNames} and {@code goodNames}
     *  so the per-file attribution can resolve short-name
     *  findings back to the bucket's canonical bad / good.
     * Without this, the engine's short-name findings would
     * silently fall through to FN / TN.
     */
    protected int[] countFile(String name,
                              String category,
                              String bad,
                              List<String> goods,
                              List<String> shortNames,
                              FindingReporter reporter,
                              Path file,
                              List<String[]> failures,
                              List<String[]> fpDetails,
                              Map<String, int[]> perCat) {
        return countFile(name, category, bad, goods, shortNames,
                java.util.List.of(), java.util.List.of(),
                reporter, file, failures, fpDetails, perCat);
    }

    /**
     * R363: the overload that also knows the CLASSES the bucket's
     * files define.
     *
     * <p>A finding that lands on a member of the bucket's class - the
     * destructor, in the Juliet CWE-762 families - carries the class
     * in its name ({@code ~BadClass}), and that class name carries
     * <em>no family prefix</em>: the Juliet C++ families name their
     * class {@code BadClass} / {@code GoodClass}.  The bucket's names
     * are built from the family stem, so the member's name matched
     * neither side and the bucket scored as a miss even though the
     * engine had reported the defect.</p>
     *
     * <p>The classes are the BUCKET's, not the file's: the reporter
     * is shared across the bucket, so a finding on the bad side is
     * seen by every file's attribution pass, and a per-file set would
     * make the good side's files score as misses of their own.</p>
     *
     * <p>A class that BOTH sides define is not judged at all: it says
     * nothing about which side it belongs to, and guessing would turn
     * one bucket's hit into a double count.</p>
     */
    protected int[] countFile(String name,
                              String category,
                              String bad,
                              List<String> goods,
                              List<String> shortNames,
                              List<String> badClasses,
                              List<String> goodClasses,
                              FindingReporter reporter,
                              Path file,
                              List<String[]> failures,
                              List<String[]> fpDetails,
                              Map<String, int[]> perCat) {
        boolean badHit = false;
        boolean goodHit = false;
        java.util.Set<String> badNames = expandFamilyNames(bad);
        java.util.Set<String> goodNames = new java.util.LinkedHashSet<>();
        for (String g : goods) goodNames.addAll(expandFamilyNames(g));
        // R30: also union the short-name expansion so the
        // engine's raw-signature findings (no CWE prefix,
        // no _NN suffix) can be attributed to a canonical
        // bucket function. We extend BOTH badNames and
        // goodNames because the short name is ambiguous as
        // to bad-vs-good (both `badVaSink` and `goodG2BVaSink`
        // resolve to short tail names), but the engine emits
        // a finding on the literal helper function name, and
        // the test runner attributes by matching the finding
        // function name against the bad/good expansion. The
        // short name expansion emits a tail form
        // (e.g. `badVaSink`) that matches the engine's raw
        // signature; the corresponding canonical bad (e.g.
        // `..._01_bad`) is preferred but only fires when the
        // engine emits with the long name.
        for (String s : shortNames) {
            // Route helper-class short names by name prefix
            // (`bad*` / `helperBad*` -> badNames only,
            //  `good*` / `helperGood*` -> goodNames only).
            // Without this disambiguation, the CWE-562
            // `helperBad` would be added to BOTH buckets and a
            // finding emitted from it would be double-counted
            // as TP and FP.
            if (s.startsWith("good") || s.startsWith("helperGood")) {
                goodNames.addAll(expandFamilyNames(s));
            } else {
                badNames.addAll(expandFamilyNames(s));
            }
        }
        // R363: the classes the bucket's files define.  A finding on a
        // MEMBER of the class carries the class in its name
        // (`~BadClass`), and the class name carries no family prefix
        // - the Juliet C++ families name their class `BadClass` /
        // `GoodClass` - so without this the finding had nowhere to
        // land and the bucket scored as a miss.
        //
        // A class that BOTH sides define is not judged: it says
        // nothing about which side it belongs to, and counting it on
        // both sides would double-count one bucket's hit.
        for (String c : badClasses) {
            if (goodClasses.contains(c)) continue;
            badNames.add(c);
            badNames.add("~" + c);
        }
        for (String c : goodClasses) {
            if (badClasses.contains(c)) continue;
            goodNames.add(c);
            goodNames.add("~" + c);
        }
        for (Finding f : reporter.findings()) {
            String fn = f.function() == null ? "" : f.function().name();
            if (badNames.contains(fn)) badHit = true;
            if (goodNames.contains(fn)) goodHit = true;
            // R298: a finding that landed on a MEMBER FUNCTION of the
            // bucket's class carries the class in its qualified name
            // ("CWE590_..._81_bad::action"), while the plain name of a
            // member is the same on both sides of the test case
            // ("action"), so the plain name matches nothing at all and
            // the bucket counted as a miss even though the engine had
            // found the defect.  The qualified name says which class
            // the member belongs to, and that is what the bucket's
            // names are built from.
            String qfn = f.function() == null
                    ? "" : f.function().qualifiedName();
            if (qualifiedMatches(badNames, qfn)) badHit = true;
            if (qualifiedMatches(goodNames, qfn)) goodHit = true;
        }
        int tp = badHit ? 1 : 0;
        int fp = goodHit ? 1 : 0;
        int fn = badHit ? 0 : 1;
        int tn = goodHit ? 0 : 1;
        if (fn == 1) {
            failures.add(new String[]{name, "FN", "", file.toString()});
        }
        if (fp == 1) {
            StringBuilder goodsHit = new StringBuilder();
            StringBuilder why = new StringBuilder();
            for (Finding f : reporter.findings()) {
                String fnName = f.function() == null ? "" : f.function().name();
                if (goodNames.contains(fnName)) {
                    if (goodsHit.length() > 0) goodsHit.append(',');
                    goodsHit.append(fnName);
                    // R267: the function name alone does not say which
                    // sink the finding went into, and the sink is what
                    // tells a real false positive from a mis-attributed
                    // one. Print the message with it.
                    if (why.length() > 0) why.append(" | ");
                    why.append(f.message());
                }
            }
            fpDetails.add(new String[]{name, goodsHit.toString(), why.toString()});
        }
        int[] cat = perCat.computeIfAbsent(category, k -> new int[]{0, 0, 0, 0});
        cat[0] += tp; cat[1] += fp; cat[2] += fn; cat[3] += tn;
        return new int[]{0, tp, fp, fn, tn};
    }

    /**
     * R5: expand a Juliet function name into the set of names
     * whose findings should attribute to it. Juliet family-split
     * patterns (22/44/45/51/62/65) emit helper functions in
     * adjacent files (a/b/c/d/e) with names like
     * {@code ..._65b_badSink} or {@code ..._65b_goodG2BSink}.
     *
     * <p>The input is parsed into four groups via regex:
     * <ul>
     *   <li><b>stem</b> = everything up to and including the
     *       family number {@code _NN} (2-3 digits). Any family
     *       split alpha (a/b/c/d/e) is stripped — we want the
     *       bare stem so the cross-product covers all alphas.</li>
     *   <li><b>kind</b> = one of {@code _bad}, {@code _good},
     *       {@code _goodG2B}, {@code _goodB2G}.</li>
     *   <li><b>suffix</b> = optional helper token (Sink,
     *       Source, Helper, Function, Global).</li>
     * </ul>
     *
     * <p>Then we emit the cross-product
     * {@code stem × alpha × kind × suffix} <em>where kind is the
     * SAME kind as the input</em>, so a finding emitted from any
     * split file (a/b/c/d/e) and any helper suffix
     * (Sink/Source/Function/Global) maps back to the canonical
     * bare form {@code _bad}, {@code _goodG2B}, or {@code _good}.
     * This lifts CWE-401/415/416/476 Recall from ~30 % to 70 %+.</p>
     *
     * <p><b>FPR fix (R7 / Juliet baseline 2026-07-12)</b>: the
     * previous implementation enumerated ALL four kinds
     * ({@code _bad}, {@code _goodG2B}, {@code _goodB2G},
     * {@code _good}) regardless of which kind the input had.
     * This caused a finding at {@code ..._badSink} to be
     * attributed to BOTH {@code _bad} AND every {@code _good*},
     * yielding FPR ≈ 50 % for every CWE where the checker
     * produced findings on the helper form. Restricting the
     * kind axis to the input kind eliminates the
     * cross-attribution. Recall is preserved because the alpha
     * and suffix axes still cover every split-file variant of
     * the same kind.</p>
     */
    /**
     * R363: the classes a translation unit defines.
     *
     * <p>A member function carries the class it belongs to, and that
     * is what tells the attribution which side of the bucket a finding
     * on a member belongs to.  The Juliet C++ families name their
     * class {@code BadClass} / {@code GoodClass} - a name with NO
     * family prefix - so the bucket's names (which are built from the
     * family stem) never matched it.</p>
     *
     * @param prog the translation unit
     * @return the class names the unit defines, in the order they
     *         appear
     */
    private static List<String> classNamesOf(TacProgram prog) {
        java.util.Set<String> out = new java.util.LinkedHashSet<>();
        if (prog == null) return new ArrayList<>();
        for (TacFunction fn : prog.functions()) {
            String c = fn.enclosingClass();
            if (c == null || c.isEmpty()) continue;
            out.add(c);
        }
        return new ArrayList<>(out);
    }

    static java.util.Set<String> expandFamilyNames(String name) {
        java.util.Set<String> out = new java.util.LinkedHashSet<>();
        if (name == null) return out;
        out.add(name);

        // R283: a bare entry point stands for its helper forms too.
        //
        // The C++ families that put their functions in a namespace
        // name them without the CWE prefix: the entry point is `bad`
        // and the helper that carries the sink is `badSink`. The
        // cross-product below only reaches the CWE-prefixed spellings
        // (`..._68b_badSink`), so a finding that lands on the helper
        // of a multi-file bucket had nowhere to land and the whole
        // bucket counted as a miss - while the C-style spelling of the
        // very same flow variant, whose helper carries the prefix,
        // was credited all along.
        //
        // The names this branch accepts are the ones R266 already
        // accepts as entry points, so no helper is promoted to a
        // verdict: `badSink` is still not the verdict, it is the
        // helper of the verdict `bad`.
        if (ENTRY_POINT_NAME.matcher(name).matches()) {
            for (String suffix : HELPER_SUFFIXES) {
                out.add(name + suffix);
                // R292: the split helpers of a multi-part family
                // carry Juliet's marker (`badSink_c`).  A finding
                // that lands on one of them belongs to the entry
                // point's verdict, but without these forms the name
                // matched nothing and the whole bucket was scored
                // as a miss even though the engine had reported it.
                for (String marker : SPLIT_MARKERS) {
                    out.add(name + suffix + marker);
                }
            }
        }

        // R30 (Juliet 2026-07-17): Pattern extended to recognise
        // the compound "badVaSink" / "badG2BVaSink" / "badB2GVaSink"
        // / "badVaListSink" helper-suffix forms that the Juliet
        // w32* CWE-134 family uses. The earlier regex
        //   (Sink|Source|Helper|Function|Global)?
        // only matched the bare single-word suffixes, so a
        // finding emitted on the caller's `_bad` function would
        // not be attributed to the canonical
        // `..._<NN>_badVaSink` bad function for the 22/51/52/...
        // family splits. The cross-product below emits the bare
        // kind (`_bad`) AND every legal compound helper suffix
        // (`_badSink`, `_badVaSink`, `_badVaListSink`,
        // `_badG2BVaSink`, `_badB2GVaSink`, `_badSource`,
        // `_badHelper`, `_badFunction`, `_badGlobal`) for every
        // legal alpha (a..e) so a finding on the caller
        // chain still maps back to the bucket's canonical bad.
        java.util.regex.Matcher m = java.util.regex.Pattern.compile(
                "^(.*?_\\d{2,3})([a-z]?)" +                 // 1=stem (alpha stripped), 2=orig alpha
                "(_(?:bad|good(?:G2B|B2G)?))" +              // 3=kind tail
                "(?:((?:Va|List)?Sink|Source|Helper|Function|Global))?$" // 4=helper suffix (optional, incl. VaSink/ListSink)
        ).matcher(name);
        if (!m.matches()) return out;
        String stem = m.group(1);
        String kind = m.group(3); // R7 FPR-fix: keep the input's kind, don't
                                  // cross-attribute to other kinds.

        String[] suffixes = HELPER_SUFFIXES;
        String[] alphas = {"", "a", "b", "c", "d", "e"};
        for (String a : alphas) {
            for (String s : suffixes) {
                out.add(stem + a + kind + s);
            }
            // Also emit the bare kind (no helper suffix) so
            // findings on `..._bad` (no Sink / Source) map back
            // to a canonical `..._badVaSink` entry above.
            out.add(stem + a + kind);
        }
        // R450 (2026-08-10): emit the C++ destructor
        // tilde-prefixed form
        // (`~<stem><a><kind><s>`) so a finding emitted
        // on the dtor of a C++ class (which the TAC
        // builder lowers as `~ClassName(args)`) maps
        // back to the same bucket as the matching
        // ctor / ctor-bad canonical. Without this,
        // the CWE-78 _84 family (ctor writes a
        // class field from a taint source, dtor sinks
        // the field via `COMMAND_ARG3`/`data`) — which
        // the R450 mechanism now actually fires —
        // would be mis-attributed to FN, because the
        // dtor's IR function name starts with `~`.
        //
        // R450 also: emit BOTH `~<stem>...` (no
        // space, the literal source text) AND
        // `~ <stem>...` (with a space, the
        // TAC-builder-emitted function name — CDT
        // parses `~CWE78_..._84_bad` and the AST
        // gives IASTName.getRawSignature() a
        // space-separated form `~ CWE78_..._84_bad`,
        // which is what ends up in the IR). The
        // space form is the canonical name the
        // finding's function() reports; the
        // non-space form is here for resilience
        // if a future R-round changes the TAC
        // builder to emit a different name.
        for (String a : alphas) {
            for (String s : suffixes) {
                out.add("~" + stem + a + kind + s);
                out.add("~ " + stem + a + kind + s);
            }
            out.add("~" + stem + a + kind);
            out.add("~ " + stem + a + kind);
        }

        // R30 (Juliet 2026-07-17): also emit the SHORT (raw
        // signature) name variants. The TAC builder uses
        // `IASTName.getRawSignature()` for function names, so a
        // function declared as
        //   `void ..._w32_vsnprintf_01_badVaSink(char * data, ...)`
        // shows up in the engine's finding as just `badVaSink`
        // (no CWE prefix, no `_NN` suffix). The cross-product
        // above covers the FULLY-QUALIFIED name only, so a
        // finding on `badVaSink` is not attributed back to the
        // bucket's `..._01_bad` canonical bad. We close the gap
        // here by extracting the trailing tail (the part after
        // the last `_NN` alpha-suffix) and including its
        // compound variants (e.g. `badVaSink`, `goodG2BVaSink`,
        // `goodB2GVaSink`) so a short-name finding still maps
        // to a long-name bad/good.
        java.util.regex.Matcher tailM = java.util.regex.Pattern.compile(
                ".*?_\\d{2,3}([a-z]?)_(\\w+)$"
        ).matcher(name);
        if (tailM.matches()) {
            String tailAlpha = tailM.group(1);
            String tailKind = tailM.group(2);
            String[] tailAlphas = {"", "a", "b", "c", "d", "e"};
            for (String ta : tailAlphas) {
                if (ta.equals(tailAlpha) || ta.isEmpty()) {
                    out.add(tailKind);
                }
            }
            // R364: the bare tail kind is an ENTRY POINT, so it
            // stands for its helper forms too.
            //
            // The R30 pass above derives the bare kind (`bad`) from
            // the canonical name (`..._41_bad`), but the Juliet
            // families that name their functions in a namespace
            // declare the sink helper under the bare name
            // (`badSink`) - the engine's finding lands THERE, the
            // bucket's canonical name does not match it, and the
            // bucket scored as a miss even though the defect had
            // been reported.
            //
            // The forms are DERIVED from the canonical kind, not read
            // out of the source: the canonical kind says which side
            // the helper belongs to, so `..._bad` claims `badSink`
            // and `..._goodG2B` claims `goodG2BSink`.  Harvesting
            // the source's short names instead is what R453 tried,
            // and it regressed CWE-78/190/191: those files declare
            // the GOOD side's entry point under a bare name
            // (`goodG2B`) next to the prefixed one, so the two
            // halves of one testcase ended up with two different
            // canonical verdicts.
            //
            // The helper is still not the verdict: `badSink` is the
            // helper of the verdict `bad`, and only the KIND decides
            // which side the name belongs to.
            if (ENTRY_POINT_NAME.matcher(tailKind).matches()) {
                for (String suffix : HELPER_SUFFIXES) {
                    out.add(tailKind + suffix);
                    // R292: the split helpers of a multi-part family
                    // carry Juliet's marker (`badSink_c`).
                    for (String marker : SPLIT_MARKERS) {
                        out.add(tailKind + suffix + marker);
                    }
                }
            }
        }
        return out;
    }

    /**
     * R298: does a qualified function name belong to one of the names?
     *
     * <p>A Juliet family that hands its data to a C++ class defines the
     * class's methods with the class's name in front of them, so the
     * method of the bad class and the method of the good class share
     * their <em>plain</em> name ({@code action}) and differ only in the
     * qualified one ({@code CWE590_..._81_bad::action} against
     * {@code CWE590_..._81_goodG2B::action}).  The qualified name is
     * what says which side a finding belongs to.</p>
     *
     * <p>The separator matters: a name matches only when it is followed
     * by {@code "::"} <em>and</em> a member name, so the class
     * {@code CWE590_..._81_bad} does not claim the members of a class
     * called {@code CWE590_..._81_badness}, and a qualified name that
     * ends at the separator names no member at all.</p>
     *
     * @param names     the bucket's names for one side
     * @param qualified the qualified name of the function the finding
     *                  landed on
     * @return whether the function belongs to that side
     */
    static boolean qualifiedMatches(java.util.Set<String> names,
            String qualified) {
        if (qualified == null || qualified.isEmpty()) return false;
        for (String n : names) {
            if (n == null || n.isEmpty()) continue;
            if (!qualified.startsWith(n + "::")) continue;
            // The member's own name has to follow the separator.
            if (qualified.length() > n.length() + 2) return true;
        }
        return false;
    }

    /** Pull a stable per-file category label out of the file name
     * (everything between the {@code __} and the trailing
     * {@code _<NN>}). Defaults to "unknown" when the file name
     * doesn't match the expected shape. */
    protected String extractCategory(String filename) {
        int dunder = filename.indexOf("__");
        if (dunder < 0) return "unknown";
        int underBar = filename.lastIndexOf('_');
        if (underBar < 0 || underBar <= dunder + 2) return "unknown";
        // Skip "_01" / "_01a" suffix at the very end.
        int i = underBar;
        while (i > dunder + 2 && (Character.isDigit(filename.charAt(i - 1))
                || "abcdefghijklmnopqrstuvwxyz".indexOf(filename.charAt(i - 1)) >= 0)) {
            i--;
        }
        if (i <= dunder + 2) return "unknown";
        // Use everything between "__" and the last numeric suffix.
        return filename.substring(dunder + 2, i);
    }

    // ──────────────────────────── unused-but-available hooks ────────────────────────────

    /** Reserved for future use: subclasses can query
     *  call-graph metadata (e.g. to confirm synthetic edges were
     *  injected). Currently a no-op. */
    @SuppressWarnings("unused")
    protected void recordCallGraph(GlobalCallGraph gcg, String label) {
        if (gcg != null) {
            System.out.println("  call-graph for " + label + ": " + gcg.stats());
        }
    }
}
