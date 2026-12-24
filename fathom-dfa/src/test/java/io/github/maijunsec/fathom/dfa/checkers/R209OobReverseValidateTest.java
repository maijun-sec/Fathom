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

import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.memory.OobReverseValidate;

/**
 * R209: shared {@link OobReverseValidate#isProvablyInBounds}
 * helper. Extracted from
 * {@link OutOfBoundsChecker#reverseValidatePath} so the same
 * precision check is available to {@code Cwe125} /
 * {@code Cwe787} (R210 territory) without re-implementing the
 * regex. Also confirms the conservative policy: drop only on
 * {@code 0 <= N < M}; keep the boundary case, negative
 * constants, and unparseable / non-matching source names.
 */
class R209OobReverseValidateTest {

    @Test
    void constantIndexStrictlyLessThanBoundDrops() {
        // arr[3] against a 16-element buffer.
        assertTrue(OobReverseValidate.isProvablyInBounds(
                "pointer-arith-const=3 base-size=16"));
    }

    @Test
    void constantIndexZeroAgainstPositiveBoundDrops() {
        // arr[0] is provably safe for any positive-size buffer.
        assertTrue(OobReverseValidate.isProvablyInBounds(
                "pointer-arith-const=0 base-size=10"));
    }

    @Test
    void sizeLessThanEqualBoundDrops() {
        // -size<=N bound=M form (lowercase, <= separator).
        assertTrue(OobReverseValidate.isProvablyInBounds(
                "-size<=3 bound=16"));
    }

    @Test
    void strlenStrictlyLessThanBoundDrops() {
        assertTrue(OobReverseValidate.isProvablyInBounds(
                "-strlen=5 bound=10"));
    }

    @Test
    void indexEqualToBoundKeepsAsBoundaryOob() {
        // N == M is a boundary OOB (CWE-119) and must be kept.
        assertFalse(OobReverseValidate.isProvablyInBounds(
                "-index=10 bound=10"));
    }

    @Test
    void indexGreaterThanBoundKeeps() {
        assertFalse(OobReverseValidate.isProvablyInBounds(
                "-index=99 base-size=8"));
    }

    @Test
    void negativeConstantKeeps() {
        // Negative index is not a valid array index; keep.
        assertFalse(OobReverseValidate.isProvablyInBounds(
                "-const=-1 base-size=10"));
    }

    @Test
    void zeroBoundKeeps() {
        // Zero-size buffer; any access is OOB. Keep.
        assertFalse(OobReverseValidate.isProvablyInBounds(
                "-const=0 base-size=0"));
    }

    @Test
    void nullSourceNameKeeps() {
        // No source name; cannot drop without a confident answer.
        assertFalse(OobReverseValidate.isProvablyInBounds(null));
    }

    @Test
    void unparseableSourceNameKeeps() {
        // Non-matching shape; conservative direction.
        assertFalse(OobReverseValidate.isProvablyInBounds(
                "random-irrelevant-source-name"));
    }

    @Test
    void unparseableNumbersKeeps() {
        // Regex matches but group(1) / group(2) aren't Longs.
        assertFalse(OobReverseValidate.isProvablyInBounds(
                "-const=foo base-size=bar"));
    }

    // ───────────────────────────── R212: path-condition variant ─────────────────────────

    /** R212: 1-arg variant behavior preserved when path conditions empty. */
    @Test
    void r212_emptyPathConditionsMatchesOneArg() {
        // Same source name + empty path conditions should match the 1-arg result.
        assertTrue(OobReverseValidate.isProvablyInBounds(
                "pointer-arith-const=3 base-size=16",
                java.util.List.of()));
        assertFalse(OobReverseValidate.isProvablyInBounds(
                "-index=99 base-size=8",
                java.util.List.of()));
        assertFalse(OobReverseValidate.isProvablyInBounds(
                "unparseable-shape",
                java.util.List.of()));
    }

    /** R212: a path condition {@code idx LT N} for positive N
     *  drops the finding even when the sourceName alone doesn't match. */
    @Test
    void r212_ltPathConditionDrops() {
        // Source name doesn't match the constant-vs-bound regex
        // (variable index), but a path condition bounds the
        // index. Drop.
        io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar idx =
                new io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar("idx", 0,
                        io.github.maijunsec.fathom.tac.ir.TacType.UNKNOWN, 0);
        java.util.List<io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath.PathCondition> pcs =
                java.util.List.of(new io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath.PathCondition(
                        idx, io.github.maijunsec.fathom.dfa.analyze.Condition.Operation.LT, 10L));
        assertTrue(OobReverseValidate.isProvablyInBounds("index=var", pcs),
                "LT 10 path condition should drop the finding");
    }

    /** R212: LE path condition also drops. */
    @Test
    void r212_lePathConditionDrops() {
        io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar idx =
                new io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar("idx", 0,
                        io.github.maijunsec.fathom.tac.ir.TacType.UNKNOWN, 0);
        java.util.List<io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath.PathCondition> pcs =
                java.util.List.of(new io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath.PathCondition(
                        idx, io.github.maijunsec.fathom.dfa.analyze.Condition.Operation.LE, 5L));
        assertTrue(OobReverseValidate.isProvablyInBounds("index=var", pcs),
                "LE 5 path condition should drop the finding");
    }

    /** R212: NE / EQ path conditions don't bound above; don't drop. */
    @Test
    void r212_nonBoundingPathConditionsKeep() {
        io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar idx =
                new io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar("idx", 0,
                        io.github.maijunsec.fathom.tac.ir.TacType.UNKNOWN, 0);
        for (io.github.maijunsec.fathom.dfa.analyze.Condition.Operation op : new io.github.maijunsec.fathom.dfa.analyze.Condition.Operation[]{
                io.github.maijunsec.fathom.dfa.analyze.Condition.Operation.EQ,
                io.github.maijunsec.fathom.dfa.analyze.Condition.Operation.NEQ}) {
            java.util.List<io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath.PathCondition> pcs =
                    java.util.List.of(new io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath.PathCondition(
                            idx, op, 0L));
            assertFalse(OobReverseValidate.isProvablyInBounds("index=var", pcs),
                    "non-LT/LE op " + op + " should not drop");
        }
    }

    /** R212: LT 0 (or LE 0) path condition doesn't drop. */
    @Test
    void r212_nonPositiveRhsKeeps() {
        io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar idx =
                new io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar("idx", 0,
                        io.github.maijunsec.fathom.tac.ir.TacType.UNKNOWN, 0);
        java.util.List<io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath.PathCondition> pcs =
                java.util.List.of(new io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath.PathCondition(
                        idx, io.github.maijunsec.fathom.dfa.analyze.Condition.Operation.LT, 0L));
        assertFalse(OobReverseValidate.isProvablyInBounds("index=var", pcs),
                "LT 0 doesn't bound above a positive index");
    }

    /** R212: 1-arg variant unchanged (delegates correctly). */
    @Test
    void r212_oneArgVariantUnchanged() {
        // Spot-check that the 1-arg variant still works as documented.
        assertTrue(OobReverseValidate.isProvablyInBounds(
                "pointer-arith-const=0 base-size=10"));
        assertFalse(OobReverseValidate.isProvablyInBounds(
                "-index=10 bound=10"));
    }
}
