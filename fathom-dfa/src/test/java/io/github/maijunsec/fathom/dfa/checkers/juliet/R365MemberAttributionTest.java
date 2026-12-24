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
 * R365 gate: the Juliet runner's attribution of a finding that lands on a
 * member defined OUT OF LINE.
 *
 * <p>The Juliet families that hand their data to a class define the member
 * in a separate file:</p>
 *
 * <pre>
 *   void CWE761_..._82_bad::action(char * data) { ...; free(data); }
 * </pre>
 *
 * <p>The class name carries the family prefix AND the kind, so it says
 * which side the member belongs to - but the runner's prefixed-name scan
 * did not see it: it required the {@code (} to follow the kind token
 * directly.  The bucket's canonical bad therefore stayed the short
 * {@code bad}, the member's plain name ({@code action}) is the same on both
 * sides, and the finding matched nothing: the defect had been reported and
 * the bucket still scored as a miss.</p>
 *
 * <p>The test runs the REAL runner over a real bucket - the member
 * definitions and the entry points - because the attribution is a property
 * of the runner and of nothing else.</p>
 */
@DisplayName("R365: Juliet runner attribution of an out-of-line member")
class R365MemberAttributionTest {

    /** The family stem of the bucket. */
    private static final String STEM =
            "CWE761_Free_Pointer_Not_at_Start_of_Buffer__char_connect_socket_82";

    /** The bad class: its name carries the family prefix and the kind. */
    private static final String BAD_CLASS = STEM + "_bad";

    /** The good class: same shape, the other side. */
    private static final String GOOD_CLASS = STEM + "_goodG2B";

    /**
     * The defective member: the POINTER walks the buffer, so the release is
     * at an offset - the Juliet CWE-761 shape.
     */
    private static final String ADVANCE =
            "for (; *data != '\\0'; data++) {\n"
            + "        break;\n"
            + "    }\n";

    /**
     * The clean member: an INDEX walks the buffer, so the release is still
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

    /** Where the bucket's files are written. */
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
    @DisplayName("a finding on the bad class's member is attributed to the bad")
    void findingOnTheBadMemberIsAttributed() throws IOException {
        int[] c = runBucket(ADVANCE, INDEX);
        assertTrue(c[TP] >= 1, "the bucket's bad is found: "
                + java.util.Arrays.toString(c));
        assertEquals(0, c[FN], "the bucket's bad is not missed: "
                + java.util.Arrays.toString(c));
        assertEquals(0, c[FP], "the good side is clean: "
                + java.util.Arrays.toString(c));
    }

    @Test
    @DisplayName("a finding on the good class's member is a false positive")
    void findingOnTheGoodMemberIsAFalsePositive() throws IOException {
        int[] c = runBucket(INDEX, ADVANCE);
        assertTrue(c[FP] >= 1, "the finding belongs to the good side: "
                + java.util.Arrays.toString(c));
        assertEquals(0, c[TP], "the bad side carries no defect: "
                + java.util.Arrays.toString(c));
    }

    /**
     * The member definition of one side.
     *
     * @param cls  the class the member belongs to
     * @param body the body of the member
     * @return the source of the member's file
     */
    private static String member(String cls, String body) {
        return "void " + cls + "::action(char * data)\n"
                + "{\n"
                + "    " + body
                + "    free(data);\n"
                + "}\n";
    }

    /**
     * The entry points: they own the heap block and hand it to the member.
     *
     * @return the source of the entry points' file
     */
    private static String entryPoints() {
        return "void bad()\n"
                + "{\n"
                + "    char * data;\n"
                + "    data = (char *)malloc(100*sizeof(char));\n"
                + "    if (data == NULL) { return; }\n"
                + "    data[0] = '\\0';\n"
                + "    " + BAD_CLASS + "* baseObject = new " + BAD_CLASS + ";\n"
                + "    baseObject->action(data);\n"
                + "}\n"
                + "\n"
                + "void goodB2G()\n"
                + "{\n"
                + "    char * data;\n"
                + "    data = (char *)malloc(100*sizeof(char));\n"
                + "    if (data == NULL) { return; }\n"
                + "    data[0] = '\\0';\n"
                + "    " + GOOD_CLASS + "* baseObject = new " + GOOD_CLASS + ";\n"
                + "    baseObject->action(data);\n"
                + "}\n";
    }

    /**
     * Run the real runner over the bucket.
     *
     * @param badBody  the bad class's member body
     * @param goodBody the good class's member body
     * @return {parseFail, tp, fp, fn, tn}
     */
    private int[] runBucket(String badBody, String goodBody) throws IOException {
        Path badMember = dir.resolve(STEM + "_bad.cpp");
        Path goodMember = dir.resolve(STEM + "_goodG2B.cpp");
        Path entry = dir.resolve(STEM + "a.cpp");
        Files.writeString(badMember, member(BAD_CLASS, badBody));
        Files.writeString(goodMember, member(GOOD_CLASS, goodBody));
        Files.writeString(entry, entryPoints());
        return runner().runFamily(List.of(badMember, goodMember, entry),
                new ArrayList<>(), new ArrayList<>(), new HashMap<>());
    }
}
