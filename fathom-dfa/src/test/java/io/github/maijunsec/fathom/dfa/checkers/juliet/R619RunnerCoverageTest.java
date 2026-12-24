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
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * R619: the Juliet corpus coverage gate.
 *
 * <p>The Juliet Test Suite v1.3 ships 118 CWE directories. Before R619
 * only 42 of them had a driver class, so 13,727 of the 100,883 test
 * files were never analysed at all. This test is the machine-checked
 * version of that claim: it fails whenever a corpus directory has no
 * driver, so the coverage cannot silently regress.</p>
 *
 * <p>Three invariants are checked:</p>
 *
 * <ol>
 *   <li><b>Coverage</b> &mdash; every CWE directory of the corpus has a
 *       driver class.</li>
 *   <li><b>No orphans</b> &mdash; every driver class points at a
 *       directory that actually exists in the corpus (a corpus rename
 *       must not leave a driver behind that silently analyses
 *       nothing).</li>
 *   <li><b>Self-consistency</b> &mdash; each driver's
 *       {@code funcNameRegex()} mentions its own corpus slug, so a
 *       copy-paste error in a generated driver cannot hide behind a
 *       green test run.</li>
 * </ol>
 *
 * <p>The test is skipped when the corpus is not on disk, exactly like
 * the drivers themselves.</p>
 */
public class R619RunnerCoverageTest {

    /** Corpus root; same location the drivers use. */
    private static final Path CORPUS = Path.of(
            "D:\\work\\tools\\testcase",
            "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
            "C", "testcases");

    /** {@code CWE<number>_} prefix of a corpus directory. */
    private static final Pattern CWE_DIR =
            Pattern.compile("^CWE(\\d+)_.*$");

    @Test
    public void everyCorpusCweHasADriver() throws Exception {
        assumeTrue(Files.isDirectory(CORPUS),
                "Juliet corpus not found at " + CORPUS + " — skipping.");

        Map<String, AbstractJulietTestRunner> drivers = loadDrivers();
        List<String> corpusSlugs = corpusSlugs();

        // ── invariant 1: coverage ──
        List<String> uncovered = new ArrayList<>();
        for (String slug : corpusSlugs) {
            if (!drivers.containsKey(slug)) {
                uncovered.add(slug);
            }
        }
        assertTrue(uncovered.isEmpty(),
                "corpus CWE directories without a driver class: " + uncovered
                        + " (add a JulietTestRunnerCwe<N> for each; see"
                        + " fathom-dfa/scripts/gen_juliet_runners.py)");

        // ── invariant 2: no orphan drivers ──
        TreeSet<String> orphans = new TreeSet<>();
        for (Map.Entry<String, AbstractJulietTestRunner> e : drivers.entrySet()) {
            if (!corpusSlugs.contains(e.getKey())) {
                orphans.add(e.getKey() + " -> " + e.getValue().getClass().getSimpleName());
            }
        }
        assertTrue(orphans.isEmpty(),
                "driver classes that point at a non-existing corpus directory: "
                        + orphans);

        // ── invariant 3: self-consistency ──
        List<String> inconsistent = new ArrayList<>();
        for (Map.Entry<String, AbstractJulietTestRunner> e : drivers.entrySet()) {
            Pattern p = e.getValue().funcNameRegex();
            if (p == null || !p.pattern().contains(e.getKey())) {
                inconsistent.add(e.getValue().getClass().getSimpleName()
                        + " (slug " + e.getKey() + ", pattern "
                        + (p == null ? "null" : p.pattern()) + ")");
            }
        }
        assertTrue(inconsistent.isEmpty(),
                "drivers whose funcNameRegex() does not mention their slug: "
                        + inconsistent);
    }

    /** The CWE directory names of the corpus, sorted. */
    private static List<String> corpusSlugs() throws IOException {
        List<String> out = new ArrayList<>();
        try (Stream<Path> s = Files.list(CORPUS)) {
            s.filter(Files::isDirectory)
                    .map(p -> p.getFileName().toString())
                    .filter(n -> CWE_DIR.matcher(n).matches())
                    .sorted()
                    .forEach(out::add);
        }
        return out;
    }

    /**
     * Load every {@code JulietTestRunner*} class of this package from the
     * compiled test-classes directory and index it by its corpus slug.
     *
     * <p>Scanning the class directory instead of hard-coding a class
     * name keeps the gate honest: it finds the drivers whatever they
     * are called, and it finds a driver whose slug is wrong (it lands
     * under the wrong key and shows up as a missing coverage).</p>
     */
    private static Map<String, AbstractJulietTestRunner> loadDrivers()
            throws IOException, URISyntaxException, ReflectiveOperationException {
        // The code source is the module's target/test-classes root; the
        // driver classes live in the *package* directory below it, so
        // the package path has to be appended before listing.
        Path classesRoot = Path.of(AbstractJulietTestRunner.class
                .getProtectionDomain().getCodeSource().getLocation().toURI());
        String pkgPath = AbstractJulietTestRunner.class.getPackage()
                .getName().replace('.', '/');
        Path classesDir = classesRoot.resolve(pkgPath);
        Map<String, AbstractJulietTestRunner> out = new LinkedHashMap<>();
        List<Path> classFiles = new ArrayList<>();
        try (Stream<Path> s = Files.list(classesDir)) {
            s.filter(p -> p.getFileName().toString().startsWith("JulietTestRunner"))
                    .filter(p -> p.getFileName().toString().endsWith(".class"))
                    .sorted()
                    .forEach(classFiles::add);
        }
        if (classFiles.isEmpty()) {
            // Fail loudly and specifically: an empty list would make the
            // coverage invariant report *every* corpus CWE as uncovered,
            // which looks like "the drivers vanished" instead of "the
            // gate cannot find the class directory".
            throw new IllegalStateException(
                    "no JulietTestRunner*.class under " + classesDir
                    + " — the gate cannot see the drivers");
        }
        for (Path cf : classFiles) {
            String simple = cf.getFileName().toString();
            simple = simple.substring(0, simple.length() - ".class".length());
            // Skip the nested / anonymous classes.
            if (simple.indexOf('$') >= 0) {
                continue;
            }
            Class<?> c = Class.forName(
                    "io.github.maijunsec.fathom.dfa.checkers.juliet." + simple,
                    true, AbstractJulietTestRunner.class.getClassLoader());
            if (!AbstractJulietTestRunner.class.isAssignableFrom(c)) {
                continue;
            }
            java.lang.reflect.Constructor<?> ctor = c.getDeclaredConstructor();
            ctor.setAccessible(true);
            AbstractJulietTestRunner r = (AbstractJulietTestRunner) ctor.newInstance();
            out.put(r.cweSlug(), r);
        }
        return out;
    }

    /** Kept for readability: the pattern a generated driver uses. */
    @SuppressWarnings("unused")
    private static final Pattern GENERATED_ENTRY_POINT =
            Pattern.compile("\\((CWE\\d+_[A-Za-z0-9_]+)__[A-Za-z0-9_]+?\\)_(bad|good\\w*)\\(");

    /** Utility: does the given text contain a Juliet bad/good entry point? */
    @SuppressWarnings("unused")
    static boolean hasEntryPoint(String text) {
        Matcher m = GENERATED_ENTRY_POINT.matcher(text);
        return m.find();
    }
}
