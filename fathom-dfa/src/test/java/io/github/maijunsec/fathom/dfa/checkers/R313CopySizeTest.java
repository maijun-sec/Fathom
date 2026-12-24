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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
/*
 * R313: the size of a copy, read from the value the program gives it.
 *
 * The buffer-overflow checker used to read the size of a memcpy / memmove /
 * strncpy from the call's argument, and the argument had to be a literal.  A
 * size that lives in a variable said nothing, so the checker stayed silent -
 * and a size that lives in a variable is the shape the defect hides in:
 *
 *     unsigned int length = 4;
 *     memcpy(payload, source, length - 6);   // 4294967294 bytes
 *
 * The wrap-around turns a small length into an enormous one, and the enormous
 * one overruns the buffer.  Two facts have to hold for the engine to see it:
 * the size has to be resolved through the variable, and it has to be read in
 * the variable's own type - an unsigned length holds a modular value, so
 * "4 - 6" is 4294967294 and not -2.
 *
 * The cases below use only APIs that exist at HEAD, so the old engine can be
 * asked the same question - and must answer it differently.
 */
package io.github.maijunsec.fathom.dfa.checkers;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

class R313CopySizeTest {

    /**
     * The wrap-around: an unsigned length that goes below zero becomes a huge
     * number, and the copy of that many bytes overruns a 16-byte buffer.
     */
    private static final String WRAP = """
            extern void *memcpy(void *d, const void *s, unsigned long n);
            void r313_wrap(void) {
                char payload[16];
                unsigned int length = 4;
                memcpy(payload, "0123456789abcdef", length - 6);
            }
            """;

    /**
     * The same copy with a length that fits: 64 - 58 = 6 bytes into a
     * 16-byte buffer.  The quiet half of every cell is the half that matters
     * - a checker that fires on everything is wrong about the whole matrix.
     */
    private static final String WRAP_FITS = """
            extern void *memcpy(void *d, const void *s, unsigned long n);
            void r313_wrap(void) {
                char payload[16];
                unsigned int length = 64;
                memcpy(payload, "0123456789abcdef", length - 58);
            }
            """;

    /** The size in a variable, without a wrap-around. */
    private static final String SIZE_IN_VARIABLE = """
            extern void *memcpy(void *d, const void *s, unsigned long n);
            void r313_size_in_variable(void) {
                char payload[16];
                unsigned int length = 48;
                memcpy(payload, "0123456789abcdef", length);
            }
            """;

    /** The same copy with a size that fits. */
    private static final String SIZE_IN_VARIABLE_FITS = """
            extern void *memcpy(void *d, const void *s, unsigned long n);
            void r313_size_in_variable(void) {
                char payload[16];
                unsigned int length = 8;
                memcpy(payload, "0123456789abcdef", length);
            }
            """;

    private static List<Finding> run(String source) {
        GlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(new TacBuilder().build(TacDemo.parse(source)), "test.c");
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(OutOfBoundsChecker.class)
                .build();
        new AnalysisEngine(store, reg, reporter).run();
        return reporter.findings();
    }

    /**
     * The pin: the wrap-around becomes the overflow it causes.
     *
     * <p>Old side: silent - the size was not a literal, so the checker had
     * nothing to compare with the buffer's bound.  New side: the size is
     * resolved through the variable and read in the variable's unsigned
     * type, so the copy is 4294967294 bytes into a 16-byte buffer.</p>
     */
    @Test
    void theWrapAroundBecomesAnOverflow() {
        List<Finding> findings = run(WRAP);
        assertEquals(1, findings.size(),
                "the wrap-around must surface as the overflow it causes, got: "
                        + messagesOf(findings));
    }

    /**
     * The quiet half: the same shape with a length that fits stays silent.
     */
    @Test
    void theSameCopyWithAFittingLengthIsSilent() {
        List<Finding> findings = run(WRAP_FITS);
        assertEquals(0, findings.size(),
                "a copy that fits must not be reported, got: " + messagesOf(findings));
    }

    /**
     * The pin: a size held in a variable is resolved.
     *
     * <p>The literal case has worked for a long time; the variable case is
     * the one the defect hides in.</p>
     */
    @Test
    void aCopySizeInAVariableIsResolved() {
        List<Finding> findings = run(SIZE_IN_VARIABLE);
        assertEquals(1, findings.size(),
                "a copy of 48 bytes into a 16-byte buffer must be reported, got: "
                        + messagesOf(findings));
    }

    /**
     * The quiet half of the variable case.
     */
    @Test
    void aCopySizeThatFitsIsSilent() {
        List<Finding> findings = run(SIZE_IN_VARIABLE_FITS);
        assertEquals(0, findings.size(),
                "a copy of 8 bytes into a 16-byte buffer must not be reported, got: "
                        + messagesOf(findings));
    }

    /**
     * The finding sits on the function that owns the too-small buffer.
     *
     * <p>The count alone cannot say <em>where</em> a finding landed, and
     * where it lands is the question a domain-sensitive case asks.</p>
     */
    @Test
    void theFindingSitsOnTheFunctionThatOwnsTheBuffer() {
        List<Finding> findings = run(WRAP);
        assertTrue(findings.stream().anyMatch(f -> f.function() != null
                        && "r313_wrap".equals(f.function().name())),
                "the finding must sit on the function that owns the buffer, got: "
                        + functionsOf(findings));
    }

    private static String messagesOf(List<Finding> findings) {
        return findings.stream()
                .map(f -> f.kind() + ":" + f.message())
                .reduce((a, b) -> a + ", " + b)
                .orElse("<none>");
    }

    private static String functionsOf(List<Finding> findings) {
        return findings.stream()
                .map(f -> f.function() == null ? "?" : f.function().name())
                .reduce((a, b) -> a + ", " + b)
                .orElse("<none>");
    }
}
