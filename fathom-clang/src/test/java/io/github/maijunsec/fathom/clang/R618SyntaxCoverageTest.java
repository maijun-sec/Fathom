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
package io.github.maijunsec.fathom.clang;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.clang.sidecar.ClangPython;
import io.github.maijunsec.fathom.clang.sidecar.ClangSidecarPool;

/**
 * R618 — the gate that keeps the C/C++ syntax coverage from regressing.
 *
 * <p>The corpus ({@code /io/github/maijunsec/fathom/clang/features2/}) holds one
 * translation unit per language construct, from C90 to C23 and from
 * C++98 to C++23.  {@link R618FeatureMatrix} measures what the two TAC
 * backends do with each of them.  This class turns the measurement into
 * a pass/fail gate with three rules:</p>
 *
 * <ol>
 *   <li><b>Every construct must be measured.</b>  A construct that is
 *       silently skipped is worse than one that is known to be
 *       unsupported, because the gap stops being visible.</li>
 *   <li><b>Every construct must reach its declared tier</b>, unless it
 *       is listed in {@code gaps.tsv} with a reason.</li>
 *   <li><b>Every listed gap must still be exactly that gap.</b>  When a
 *       construct starts reaching its tier, the gate fails until the
 *       row is removed from {@code gaps.tsv} — so the gap list cannot
 *       rot into a blanket suppression.</li>
 * </ol>
 *
 * <p>The gap list is the honest part of the contract: it says which
 * constructs the frontends cannot parse (an environment limit) and
 * which ones the TAC does not lower yet (a product gap), and it is
 * checked in so that every such statement has to be justified.</p>
 *
 * <p>The test is skipped (not failed) when no Python with the libclang
 * binding is installed.</p>
 */
class R618SyntaxCoverageTest {

    /** The checked-in list of known gaps. */
    private static final String GAPS_RESOURCE =
            "/io/github/maijunsec/fathom/clang/features2/gaps.tsv";

    /** One declared gap. */
    private record Gap(String id, String backend, String tier, String reason) {
    }

    private static List<R618FeatureMatrix.Row> rows;
    private static Map<String, Gap> gaps;

    @BeforeAll
    static void setUp() throws Exception {
        Path python = ClangPython.discover();
        assumeTrue(python != null,
                "no Python interpreter with the libclang binding is installed");
        assumeTrue(ClangPython.hasLibclang(python),
                "the discovered Python has no clang.cindex module");
        try (ClangSidecarPool pool = ClangSidecarPool.start(1)) {
            rows = R618FeatureMatrix.measure(pool);
        }
        gaps = loadGaps();
    }

    /** Read the checked-in gap list. */
    private static Map<String, Gap> loadGaps() {
        Map<String, Gap> out = new LinkedHashMap<>();
        try (InputStream in = R618SyntaxCoverageTest.class
                .getResourceAsStream(GAPS_RESOURCE)) {
            assertNotNull(in, GAPS_RESOURCE + " is missing from the test resources");
            for (String line : new String(in.readAllBytes(), StandardCharsets.UTF_8)
                    .split("\\R")) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                    continue;
                }
                String[] parts = trimmed.split("\t", -1);
                assertTrue(parts.length >= 4,
                        "malformed gap row (id, backend, tier, reason): " + line);
                String key = parts[0] + "/" + parts[1];
                assertFalse(out.containsKey(key),
                        "duplicate gap row for " + key + ": " + line);
                out.put(key, new Gap(parts[0], parts[1], parts[2], parts[3]));
            }
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
        return out;
    }

    // ------------------------------------------------------------- rules

    /**
     * Rule 1 — every construct in the manifest is measured.
     *
     * <p>A row that never reaches the measurement (because the corpus
     * file is missing, or the manifest names a file that is not there)
     * would otherwise pass silently.</p>
     */
    @Test
    void everyCorpusConstructIsMeasured() {
        List<R618FeatureMatrix.Feature> manifest =
                R618FeatureMatrix.loadManifest();
        assertEquals(manifest.size(), rows.size(),
                "the measurement did not cover every manifest row");
        Set<String> measured = new LinkedHashSet<>();
        for (R618FeatureMatrix.Row r : rows) {
            assertTrue(measured.add(r.feature().id()),
                    "the manifest lists " + r.feature().id() + " twice");
        }
        for (R618FeatureMatrix.Feature f : manifest) {
            assertTrue(measured.contains(f.id()),
                    "the manifest row " + f.id() + " was not measured");
        }
    }

    /**
     * Rule 1b — the manifest's symbols really are in the corpus file.
     *
     * <p>Otherwise a construct could be declared "covered" while the
     * corpus file does not contain it at all — the manifest would then
     * measure nothing.</p>
     */
    @Test
    void everyCorpusFileDefinesItsDeclaredSymbols() {
        Path root = R618FeatureMatrix.corpusRoot();
        for (R618FeatureMatrix.Row r : rows) {
            Path file = root.resolve(r.feature().file());
            assertTrue(Files.isRegularFile(file),
                    "the corpus file of " + r.feature().id() + " is missing: " + file);
            String text;
            try {
                text = Files.readString(file, StandardCharsets.UTF_8);
            } catch (IOException ex) {
                throw new UncheckedIOException(ex);
            }
            for (String symbol : r.feature().symbols()) {
                String bare = symbol.startsWith("~") ? symbol.substring(1) : symbol;
                assertTrue(text.contains(bare),
                        "the corpus file of " + r.feature().id()
                                + " does not define " + symbol + ":\n" + text);
            }
        }
    }

    /**
     * Rule 2 — every construct reaches its declared tier, unless it is
     * a declared gap.
     */
    @Test
    void everyConstructReachesItsDeclaredTier() {
        List<String> failures = new ArrayList<>();
        for (R618FeatureMatrix.Row r : rows) {
            for (String backend : List.of("clang", "cdt")) {
                if (gaps.containsKey(r.feature().id() + "/" + backend)) {
                    continue;
                }
                R618FeatureMatrix.Backend b = backendOf(r, backend);
                if (!r.meets(b)) {
                    failures.add(r.feature().id() + " [" + backend + "] -> "
                            + R618FeatureMatrix.status(b)
                            + (b.missingSymbols().isEmpty() ? ""
                               : " missing=" + b.missingSymbols())
                            + (b.errors().isEmpty() ? ""
                               : " errors=" + b.errors().get(0))
                            + (b.markers().isEmpty() ? ""
                               : " markers=" + degradations(b)));
                }
            }
        }
        assertEquals(List.of(), failures,
                "these constructs do not reach their declared tier:\n"
                        + String.join("\n", failures));
    }

    /**
     * Rule 3 — a declared gap is still exactly that gap.
     *
     * <p>When a construct starts reaching the level above the one its
     * gap row records, the row is stale and the gate fails until it is
     * removed.  That is what keeps the gap list from turning into a
     * blanket suppression.</p>
     */
    @Test
    void everyDeclaredGapIsStillExactlyThatGap() {
        Set<String> known = new LinkedHashSet<>();
        for (R618FeatureMatrix.Row r : rows) {
            known.add(r.feature().id());
        }
        List<String> stale = new ArrayList<>();
        for (Gap g : gaps.values()) {
            assertTrue(known.contains(g.id()),
                    "the gap list names " + g.id() + ", which the manifest "
                            + "does not contain");
            assertTrue(List.of("clang", "cdt").contains(g.backend()),
                    "the gap list names an unknown backend: " + g.backend());
            assertFalse(g.reason().isBlank(),
                    "the gap " + g.id() + " [" + g.backend()
                            + "] has no reason — every gap must be justified");
            R618FeatureMatrix.Row row = rowOf(g.id());
            int level = row.level(backendOf(row, g.backend()));
            int expected = levelOf(g.tier());
            if (level != expected) {
                stale.add(g.id() + " [" + g.backend() + "] reaches level "
                        + level + ", but its gap records level " + expected
                        + " - the row has to be removed (the construct now"
                        + " reaches its tier) or re-tiered (the gap is a"
                        + " different one now)");
            }
        }
        assertEquals(List.of(), stale, String.join("\n", stale));
    }

    /**
     * The level a gap of this tier records.
     *
     * <p>The tiers are the four levels a construct can be stuck at, so
     * the tier of a gap is exactly the level it is stuck at.  Comparing
     * for equality - rather than "not better than" - is what keeps a gap
     * from being widened silently: a row whose tier is raised above the
     * measured level would otherwise let the construct through without
     * anyone noticing that the exemption grew.</p>
     */
    private static int levelOf(String tier) {
        switch (tier) {
            case "parse": return 0;
            case "none":  return 1;
            case "empty": return 2;
            case "weak":  return 3;
            default:
                throw new AssertionError("unknown gap tier: " + tier);
        }
    }

    /** The gap list must not name a construct twice for one backend. */
    @Test
    void theGapListIsWellFormed() {
        assertFalse(gaps.isEmpty(),
                "the gap list is empty — but the measurement reports gaps;"
                        + " an empty list means the gap list was not"
                        + " maintained");
        for (Gap g : gaps.values()) {
            assertTrue(List.of("parse", "none", "empty", "weak").contains(g.tier()),
                    "the gap " + g.id() + " has an unknown tier: " + g.tier());
        }
    }

    // ------------------------------------------------------------ helpers

    private static R618FeatureMatrix.Row rowOf(String id) {
        for (R618FeatureMatrix.Row r : rows) {
            if (r.feature().id().equals(id)) {
                return r;
            }
        }
        throw new AssertionError("no measured row for " + id);
    }

    private static R618FeatureMatrix.Backend backendOf(
            R618FeatureMatrix.Row r, String backend) {
        return "clang".equals(backend) ? r.clang() : r.cdt();
    }

    /** The degradation markers of a measurement, joined. */
    private static String degradations(R618FeatureMatrix.Backend b) {
        List<String> out = new ArrayList<>();
        for (String m : b.markers()) {
            if (R618FeatureMatrix.isDegradation(m)) {
                out.add(m);
            }
        }
        return String.join(" | ", out).toLowerCase(Locale.ROOT);
    }
}
