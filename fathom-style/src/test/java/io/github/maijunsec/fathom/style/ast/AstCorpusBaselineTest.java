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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentMap;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The corpus baseline has to measure the corpus, not the thread schedule.
 *
 * <p>The baseline scores the corpus with a pool of workers, and every worker
 * writes into one shared table of per-rule scores. That table used to be a
 * {@code TreeMap}, which is not safe to write from several threads: a
 * concurrent structural modification corrupts it, so a rule's score is lost
 * or the insertion throws and the file that triggered it drops out of the
 * measurement. The header total took a different path, so the total stayed
 * the same while the per-rule table changed from one run to the next - three
 * runs over the same corpus gave three different tables, and none of them was
 * wrong in a way anybody could see.</p>
 *
 * <p>Two things are pinned here: the table the workers write into has to be a
 * concurrent map, and the measurement must not depend on how many workers
 * there are.</p>
 */
class AstCorpusBaselineTest {

    /** Write a small corpus that exercises both a family and a neutral file. */
    private static void writeCorpus(Path root) throws IOException {
        Path family = root.resolve("CWE563_Unused_Variable");
        Files.createDirectories(family);
        Path other = root.resolve("CWE190_Integer_Overflow");
        Files.createDirectories(other);

        for (int i = 0; i < 24; i++) {
            String body = """
                    int helper_%1$d(int value) {
                        int unused_%1$d = value;
                        if (value > 0) {
                            return value + 1;
                        }
                        return 0;
                    }
                    """.formatted(i);
            Files.writeString(family.resolve("sample_%1$d_bad.c".formatted(i)),
                    body, StandardCharsets.UTF_8);
            Files.writeString(family.resolve("sample_%1$d_good1.c".formatted(i)),
                    """
                    int helper_%1$d(int value) {
                        if (value > 0) {
                            return value + 1;
                        }
                        return 0;
                    }
                    """.formatted(i), StandardCharsets.UTF_8);
            Files.writeString(other.resolve("sample_%1$d.cpp".formatted(i)),
                    body, StandardCharsets.UTF_8);
        }
    }

    /**
     * The score table is written by every worker, so it has to be concurrent.
     *
     * <p>A plain map is the whole defect: the symptom is a measurement that
     * changes between runs, which looks like a flaky rule set and is not.</p>
     */
    @Test
    void theScoreTableIsConcurrent() {
        AstCorpusBaseline.Baseline baseline = new AstCorpusBaseline.Baseline();
        assertTrue(baseline.scores instanceof ConcurrentMap,
                "the workers write the score table from several threads, so it has "
                        + "to be a concurrent map");
    }

    /**
     * The measurement must not depend on the number of workers.
     */
    @Test
    void theMeasurementDoesNotDependOnTheThreadCount(@TempDir Path root)
            throws IOException {
        writeCorpus(root);

        AstCorpusBaseline.Baseline single = AstCorpusBaseline.run(root,
                List.of(), 1);
        AstCorpusBaseline.Baseline many = AstCorpusBaseline.run(root,
                List.of(), 4);

        assertEquals(AstCorpusBaseline.report(single),
                AstCorpusBaseline.report(many),
                "the corpus measurement must be the same whether one worker or "
                        + "four score the files");
    }

    /**
     * Two runs of the same corpus must give the same table.
     */
    @Test
    void twoRunsOfTheSameCorpusAgree(@TempDir Path root) throws IOException {
        writeCorpus(root);

        String first = AstCorpusBaseline.report(
                AstCorpusBaseline.run(root, List.of(), 4));
        String second = AstCorpusBaseline.report(
                AstCorpusBaseline.run(root, List.of(), 4));

        assertEquals(first, second,
                "the same corpus measured twice must give the same table");
    }

    /**
     * The report lists the rules in a fixed order.
     *
     * <p>The score table is concurrent and therefore unordered; the report
     * sorts the rule ids, so two runs print two comparable tables.</p>
     */
    @Test
    void theReportListsTheRulesSorted(@TempDir Path root) throws IOException {
        writeCorpus(root);

        List<String> ids = new ArrayList<>();
        for (String line : AstCorpusBaseline.report(
                AstCorpusBaseline.run(root, List.of(), 4)).split("\n")) {
            if (line.isBlank() || line.startsWith("rule ") || line.startsWith("---")
                    || line.startsWith("files=")) {
                continue;
            }
            ids.add(line.substring(0, Math.min(42, line.length())).trim());
        }
        assertFalse(ids.isEmpty(), "the corpus has to produce some rule rows");
        List<String> sorted = new ArrayList<>(ids);
        sorted.sort(String::compareTo);
        assertEquals(sorted, ids, "the report has to list the rules in order");
    }

    /**
     * A file that cannot be scored is reported, not only counted.
     *
     * <p>A counter without a reason is a number nobody can act on, and a file
     * that drops out of the measurement shifts every rule's count.</p>
     */
    @Test
    void theReportNamesTheFilesThatCouldNotBeScored(@TempDir Path root)
            throws IOException {
        writeCorpus(root);

        AstCorpusBaseline.Baseline baseline =
                AstCorpusBaseline.run(root, List.of(), 2);
        assertEquals(0, baseline.errors,
                "the sample corpus has to score cleanly");
        assertTrue(baseline.failures.isEmpty(),
                "a clean run has no file to report as failed");
        assertFalse(AstCorpusBaseline.report(baseline)
                        .contains("files that could not be scored"),
                "a clean run has no failure section in the report");
    }
}
