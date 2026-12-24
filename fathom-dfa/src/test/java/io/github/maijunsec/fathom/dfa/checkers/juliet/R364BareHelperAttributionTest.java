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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.regex.Pattern;

import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * R364 gate: the Juliet runner's attribution of a finding that lands on a
 * BARE-named helper.
 *
 * <p>The Juliet CWE-761 flow 41 family declares its sink helper under a
 * bare name while the bucket's canonical bad carries the family prefix:</p>
 *
 * <pre>
 *   static void badSink(char * data) { ...; free(data); }
 *   void CWE761_..._41_bad() { ...; badSink(data); }
 * </pre>
 *
 * <p>The engine's finding sits on {@code badSink}, and the bucket's names
 * are built from the canonical bad ({@code CWE761_..._41_bad}), so the
 * finding matched neither side: the defect had been reported, and the
 * bucket still scored as a miss.</p>
 *
 * <p>The test runs the REAL runner over a real bucket, because the
 * attribution is a property of the runner and of nothing else.  The twin
 * is the same bucket with the defect on the GOOD side: there the finding
 * has to land on the good side - a false positive, not a true positive.</p>
 */
@DisplayName("R364: Juliet runner attribution of a bare-named helper")
class R364BareHelperAttributionTest {

    /** The family stem of the bucket. */
    private static final String STEM =
            "CWE761_Free_Pointer_Not_at_Start_of_Buffer__char_connect_socket_41";

    /** The file the bucket is written to. */
    private static final String FILE = STEM + ".c";

    /**
     * The defective sink: the POINTER walks the buffer, so the release is
     * at an offset - the Juliet CWE-761 shape.
     */
    private static final String ADVANCE =
            "for (; *data != '\\0'; data++) {\n"
            + "        break;\n"
            + "    }\n";

    /**
     * The clean sink: an INDEX walks the buffer, so the release is still
     * at the start of the block.
     */
    private static final String INDEX =
            "size_t i;\n"
            + "    for (i = 0; i < strlen(data); i++) {\n"
            + "        break;\n"
            + "    }\n";

    /** The index of the true positives in the runner's result. */
    private static final int TP = 1;
    /** The index of the false positives in the runner's result. */
    private static final int FP = 2;
    /** The index of the false negatives in the runner's result. */
    private static final int FN = 3;

    /** Where the bucket's file is written. */
    @TempDir
    Path dir;

    /** A runner with the free-side registry. */
    private static AbstractJulietTestRunner runner() {
        return new AbstractJulietTestRunner() {
            @Override protected String cweSlug() { return STEM; }
            @Override protected Pattern funcNameRegex() {
                return Pattern.compile(
                        "(CWE761_Free_Pointer_Not_at_Start_of_Buffer__[A-Za-z0-9_]+?)_(bad|good\\w*)\\(");
            }
            @Override protected CheckerRegistry registry() {
                return DefaultCheckerRegistry.freeNonHeapOnly();
            }
        };
    }

    @Test
    @DisplayName("a finding on the bad side's bare helper is attributed to the bad")
    void findingOnTheBadBareHelperIsAttributed() throws IOException {
        int[] c = runBucket(ADVANCE, INDEX);
        assertTrue(c[TP] >= 1, "the bucket's bad is found: "
                + java.util.Arrays.toString(c));
        assertEquals(0, c[FN], "the bucket's bad is not missed: "
                + java.util.Arrays.toString(c));
        assertEquals(0, c[FP], "the good side is clean: "
                + java.util.Arrays.toString(c));
    }

    @Test
    @DisplayName("a finding on the good side's bare helper is a false positive")
    void findingOnTheGoodBareHelperIsAFalsePositive() throws IOException {
        int[] c = runBucket(INDEX, ADVANCE);
        assertEquals(1, c[FP], "the finding belongs to the good side: "
                + java.util.Arrays.toString(c));
        assertEquals(0, c[TP], "the bad side carries no defect: "
                + java.util.Arrays.toString(c));
    }

    /**
     * Build the bucket's one file: the bad side and the good side, each
     * with a bare-named sink helper.
     *
     * @param badBody  the bad side's sink body
     * @param goodBody the good side's sink body
     * @return the source of the bucket
     */
    private static String source(String badBody, String goodBody) {
        return "static void badSink(char * data)\n"
                + "{\n"
                + "    " + badBody
                + "    free(data);\n"
                + "}\n"
                + "\n"
                + "void " + STEM + "_bad()\n"
                + "{\n"
                + "    char * data = (char *)malloc(100);\n"
                + "    data[0] = '\\0';\n"
                + "    badSink(data);\n"
                + "}\n"
                + "\n"
                + "static void goodSink(char * data)\n"
                + "{\n"
                + "    " + goodBody
                + "    free(data);\n"
                + "}\n"
                + "\n"
                + "void " + STEM + "_good()\n"
                + "{\n"
                + "    char * data = (char *)malloc(100);\n"
                + "    data[0] = '\\0';\n"
                + "    goodSink(data);\n"
                + "}\n";
    }

    /**
     * Run the real runner over the bucket.
     *
     * @param badBody  the bad side's sink body
     * @param goodBody the good side's sink body
     * @return {parseFail, tp, fp, fn, tn}
     */
    private int[] runBucket(String badBody, String goodBody) throws IOException {
        Path file = dir.resolve(FILE);
        Files.writeString(file, source(badBody, goodBody));
        return runner().runFamily(List.of(file),
                new ArrayList<>(), new ArrayList<>(), new HashMap<>());
    }
}
