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
package io.github.maijunsec.fathom.dfa.checkers;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.memory.BufferSizeCalculationNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsReadNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsWriteNarrowChecker;

/**
 * R225: verify the Cwe125 / Cwe787 / OutOfBounds
 * {@code reverseValidatePath} wiring works end-to-end against
 * a synthetic {@link SuspiciousPath}.
 *
 * <p>The R209 round added API-parity stubs for Cwe125 / Cwe787
 * (returning {@code true} unconditionally) so future R-rounds
 * could plug in sourceName-based suppression without changing
 * the analysis-engine contract. R210 added Alloca-size S1.5
 * logic to the helper, and R212 added path-condition
 * extraction. But the wire never had an end-to-end test
 * proving the SuspiciousPath → reverseValidatePath →
 * suppression chain actually works.</p>
 *
 * <p>This test pins the contract at the unit level: with a
 * SuspiciousPath whose {@code sourceName} matches the
 * {@code constant-index=N base-size=M} shape and
 * {@code 0 <= N < M}, all three checkers' reverseValidatePath
 * must return {@code false} (suppress). With {@code N >= M},
 * they must return {@code true} (keep).</p>
 */
class R225ReverseValidateWiringTest {

    private static final FactKind FACT = FactKind.builder("R225_TEST").build();

    private static SuspiciousPath pathWith(Checker checker, String sourceName) {
        return new SuspiciousPath(
                checker, FACT, FACT, sourceName,
                null, java.util.List.of(), null,
                SuspiciousPath.PathFlags.NONE);
    }

    // ───────────────────────── Cwe125 ─────────────────────────

    @Test
    void cwe125InBoundsConstantAccessIsSuppressed() {
        OutOfBoundsReadNarrowChecker c = new OutOfBoundsReadNarrowChecker();
        SuspiciousPath p = pathWith(c, "constant-index=5 base-size=10");
        assertFalse(c.reverseValidatePath(p, null),
                "5 < 10: in-bounds constant access must be suppressed");
    }

    @Test
    void cwe125OutOfBoundsConstantAccessIsKept() {
        OutOfBoundsReadNarrowChecker c = new OutOfBoundsReadNarrowChecker();
        SuspiciousPath p = pathWith(c, "constant-index=20 base-size=10");
        assertTrue(c.reverseValidatePath(p, null),
                "20 >= 10: out-of-bounds constant access must be kept");
    }

    @Test
    void cwe125BoundaryAtBaseIsKept() {
        // N == M is OOB per CWE-119 (R200 boundary policy).
        OutOfBoundsReadNarrowChecker c = new OutOfBoundsReadNarrowChecker();
        SuspiciousPath p = pathWith(c, "constant-index=10 base-size=10");
        assertTrue(c.reverseValidatePath(p, null),
                "N == M: boundary case must NOT be suppressed (OOB)");
    }

    // ───────────────────────── Cwe787 ─────────────────────────

    @Test
    void cwe787InBoundsConstantAccessIsSuppressed() {
        OutOfBoundsWriteNarrowChecker c = new OutOfBoundsWriteNarrowChecker();
        SuspiciousPath p = pathWith(c, "constant-index=5 base-size=10");
        assertFalse(c.reverseValidatePath(p, null),
                "5 < 10: in-bounds constant access must be suppressed");
    }

    @Test
    void cwe787OutOfBoundsConstantAccessIsKept() {
        OutOfBoundsWriteNarrowChecker c = new OutOfBoundsWriteNarrowChecker();
        SuspiciousPath p = pathWith(c, "constant-index=20 base-size=10");
        assertTrue(c.reverseValidatePath(p, null),
                "20 >= 10: out-of-bounds constant access must be kept");
    }

    // ───────────────────────── OutOfBounds (parity check) ─────────────────────────

    @Test
    void outOfBoundsParityInBoundsIsSuppressed() {
        // The legacy OutOfBoundsChecker has the same policy. This
        // test pins that the Cwe125 / Cwe787 / OutOfBounds
        // trio all behave identically on the same input.
        OutOfBoundsChecker c = new OutOfBoundsChecker();
        SuspiciousPath p = pathWith(c, "constant-index=5 base-size=10");
        assertFalse(c.reverseValidatePath(p, null));
    }

    @Test
    void outOfBoundsParityOutOfBoundsIsKept() {
        OutOfBoundsChecker c = new OutOfBoundsChecker();
        SuspiciousPath p = pathWith(c, "constant-index=20 base-size=10");
        assertTrue(c.reverseValidatePath(p, null));
    }

    // ───────────────────────── Cross-checker isolation ─────────────────────────

    @Test
    void cwe125IgnoresOtherCheckerPaths() {
        // A SuspiciousPath from a different checker must not be
        // suppressed by Cwe125 (Cwe125's check is gated on
        // path.checker().id() == "OutOfBoundsReadNarrow").
        OutOfBoundsReadNarrowChecker c = new OutOfBoundsReadNarrowChecker();
        Checker other = new BufferSizeCalculationNarrowChecker();
        SuspiciousPath p = pathWith(other, "constant-index=5 base-size=10");
        assertTrue(c.reverseValidatePath(p, null),
                "Cwe125 must not suppress paths from other checkers");
    }

    @Test
    void cwe787IgnoresOtherCheckerPaths() {
        OutOfBoundsWriteNarrowChecker c = new OutOfBoundsWriteNarrowChecker();
        Checker other = new BufferSizeCalculationNarrowChecker();
        SuspiciousPath p = pathWith(other, "constant-index=5 base-size=10");
        assertTrue(c.reverseValidatePath(p, null),
                "Cwe787 must not suppress paths from other checkers");
    }

    // ───────────────────────── Null sourceName handling ─────────────────────────

    @Test
    void cwe125NullSourceNameIsKept() {
        // When a SuspiciousPath is constructed without a
        // sourceName (the field is nullable in v2.5 of the
        // record), the reverseValidatePath should return true
        // (keep). The OobReverseValidate.isProvablyInBounds
        // helper already handles this conservatively.
        OutOfBoundsReadNarrowChecker c = new OutOfBoundsReadNarrowChecker();
        SuspiciousPath p = pathWith(c, null);
        assertTrue(c.reverseValidatePath(p, null),
                "null sourceName must not trigger suppression");
    }

    @Test
    void cwe787NullSourceNameIsKept() {
        OutOfBoundsWriteNarrowChecker c = new OutOfBoundsWriteNarrowChecker();
        SuspiciousPath p = pathWith(c, null);
        assertTrue(c.reverseValidatePath(p, null),
                "null sourceName must not trigger suppression");
    }
}
