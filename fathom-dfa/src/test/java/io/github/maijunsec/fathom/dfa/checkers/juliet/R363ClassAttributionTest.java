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
 * R363 gate: the Juliet runner's attribution of a finding that lands on a
 * member of a class whose name carries NO family prefix.
 *
 * <p>The Juliet CWE-762 families name their class {@code BadClass} /
 * {@code GoodClass} - no family prefix at all - and the defect lives in the
 * destructor:</p>
 *
 * <pre>
 *   BadClass::~BadClass() { delete name; }
 * </pre>
 *
 * <p>The bucket's names are built from the family stem
 * ({@code CWE762_..._calloc_delete_01_bad}), so the member's name matched
 * neither side: the engine had reported the defect, and the bucket still
 * scored as a miss.</p>
 *
 * <p>The test runs the REAL runner over a real bucket - two files, the bad
 * side and the good side - because the attribution is a property of the
 * runner and of nothing else.</p>
 */
@DisplayName("R363: Juliet runner attribution of an unprefixed class member")
class R363ClassAttributionTest {

    /** The family stem of the bucket. */
    private static final String STEM =
            "CWE762_Mismatched_Memory_Management_Routines__calloc_delete_01";

    /** The namespace the bucket's files declare. */
    private static final String NS = STEM;

    /** The bad side: the destructor releases a C heap buffer with delete. */
    private static final String BAD_SRC =
            "namespace " + NS + " {\n"
            + "class BadClass {\n"
            + "public:\n"
            + "    BadClass(char *name);\n"
            + "    ~BadClass();\n"
            + "private:\n"
            + "    char *name;\n"
            + "};\n"
            + "BadClass::BadClass(char *name) {\n"
            + "    this->name = (char *)calloc(10, sizeof(char));\n"
            + "}\n"
            + "BadClass::~BadClass() {\n"
            + "    delete name;\n"
            + "}\n"
            + "void bad() {\n"
            + "    BadClass badClassObject(\"bad\");\n"
            + "}\n"
            + "}\n";

    /** The good side: the destructor releases the buffer the C way. */
    private static final String GOOD_SRC =
            "namespace " + NS + " {\n"
            + "class GoodClass {\n"
            + "public:\n"
            + "    GoodClass(char *name);\n"
            + "    ~GoodClass();\n"
            + "private:\n"
            + "    char *name;\n"
            + "};\n"
            + "GoodClass::GoodClass(char *name) {\n"
            + "    this->name = (char *)calloc(10, sizeof(char));\n"
            + "}\n"
            + "GoodClass::~GoodClass() {\n"
            + "    free(name);\n"
            + "}\n"
            + "void good() {\n"
            + "    GoodClass goodClassObject(\"good\");\n"
            + "}\n"
            + "}\n";

    /** The index of the true positives in the runner's result. */
    private static final int TP = 1;
    /** The index of the false positives in the runner's result. */
    private static final int FP = 2;
    /** The index of the false negatives in the runner's result. */
    private static final int FN = 3;

    /** Where the bucket's files are written. */
    @TempDir
    Path dir;

    /** A runner with the free-side registry. */
    private static AbstractJulietTestRunner runner() {
        return new AbstractJulietTestRunner() {
            @Override protected String cweSlug() { return STEM; }
            @Override protected Pattern funcNameRegex() {
                return Pattern.compile(
                        "(CWE762_Mismatched_Memory_Management_Routines__[A-Za-z0-9_]+?)_(bad|good\\w*)\\(");
            }
            @Override protected CheckerRegistry registry() {
                return DefaultCheckerRegistry.freeNonHeapOnly();
            }
        };
    }

    @Test
    @DisplayName("a finding on the bad class's destructor is attributed to the bad")
    void findingOnTheBadDestructorIsAttributed() throws IOException {
        int[] c = runBucket();
        assertTrue(c[TP] >= 1, "the bucket's bad is found: "
                + java.util.Arrays.toString(c));
        assertEquals(0, c[FN], "the bucket's bad is not missed: "
                + java.util.Arrays.toString(c));
    }

    @Test
    @DisplayName("the good side's destructor is not a false positive")
    void theGoodDestructorIsNotAFalsePositive() throws IOException {
        int[] c = runBucket();
        assertEquals(0, c[FP], "the good side is clean: "
                + java.util.Arrays.toString(c));
    }

    /**
     * Run the real runner over a bucket of two files: the bad side and
     * the good side.
     *
     * @return {parseFail, tp, fp, fn, tn}
     */
    private int[] runBucket() throws IOException {
        Path bad = dir.resolve(STEM + "_bad.cpp");
        Path good = dir.resolve(STEM + "_good1.cpp");
        Files.writeString(bad, BAD_SRC);
        Files.writeString(good, GOOD_SRC);
        return runner().runFamily(List.of(bad, good),
                new ArrayList<>(), new ArrayList<>(), new HashMap<>());
    }
}
