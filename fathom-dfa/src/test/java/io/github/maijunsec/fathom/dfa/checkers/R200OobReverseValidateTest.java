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

import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.regex.Pattern;
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPointerDereferenceNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;

/**
 * R200: regression test for the OutOfBounds checker's
 * {@code reverseValidatePath} override. The forward OOB
 * checker's constant-pointer-arith path emits a SuspiciousPath
 * with {@code sourceName = "pointer-arith-const=N base-size=M"}.
 * When {@code N < M} the access is provably in-bounds, so the
 * R200 override drops the path. The test exercises the
 * happy-path (drop), the boundary case (keep, N == M is OOB),
 * the unsafe case (keep, N > M is OOB), and several non-matching
 * sourceName shapes (all kept).
 */
class R200OobReverseValidateTest {

    private final OutOfBoundsChecker checker = new OutOfBoundsChecker();

    private static final FactKind SINK =
            FactKind.builder("ArrayAccessSink_R200Test")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build();
    private static final FactKind SOURCE =
            FactKind.builder("ArrayIndexSource_R200Test")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();

    private SuspiciousPath path(String sourceName) {
        TacOperand.TacVar dummyVar =
                new TacOperand.TacVar("idx", 0, null, 0);
        return new SuspiciousPath(
                checker,
                SINK,
                SOURCE,
                sourceName,
                dummyVar,
                List.of(),
                null,
                null,
                List.of());
    }

    @Test
    void r200_dropsInBoundsConstantPointerArith() {
        // N=10, M=100: 10 < 100, in-bounds. Drop.
        SuspiciousPath p = path("pointer-arith-const=10 base-size=100");
        assertFalse(checker.reverseValidatePath(p, (TacFunction) null),
                "R200 should drop an in-bounds constant access");
    }

    @Test
    void r200_dropsConstantIndexZero() {
        // Index 0 is provably safe for any positive-size buffer.
        // The R200 regex matches "index=0" + a bound, so this
        // shape is also dropped.
        SuspiciousPath p = path("constant-index=0 base-size=10");
        assertFalse(checker.reverseValidatePath(p, (TacFunction) null),
                "R200 should drop constant index 0 against a positive bound");
    }

    @Test
    void r200_dropsInBoundsStringCopy() {
        // size=N bound=M shape: N < M, drop.
        SuspiciousPath p = path("memcpy-size=50 bound=100");
        assertFalse(checker.reverseValidatePath(p, (TacFunction) null),
                "R200 should drop an in-bounds string-copy size");
    }

    @Test
    void r200_dropsInBoundsSizeLeq() {
        // size<=N bound=M shape: N < M, drop.
        SuspiciousPath p = path("strncpy-size<=32 bound=64");
        assertFalse(checker.reverseValidatePath(p, (TacFunction) null),
                "R200 should drop an in-bounds size<= case");
    }

    @Test
    void r200_keepsBoundaryCase() {
        // N=100, M=100: 100 >= 100 is OOB (the boundary case).
        // Keep — the access IS unsafe.
        SuspiciousPath p = path("pointer-arith-const=100 base-size=100");
        assertTrue(checker.reverseValidatePath(p, (TacFunction) null),
                "R200 must keep the boundary case (N == M is OOB)");
    }

    @Test
    void r200_keepsTrueOobCase() {
        // N=200, M=100: 200 >= 100 is OOB. Keep.
        SuspiciousPath p = path("pointer-arith-const=200 base-size=100");
        assertTrue(checker.reverseValidatePath(p, (TacFunction) null),
                "R200 must keep a true OOB case (N > M)");
    }

    @Test
    void r200_keepsSymbolicIndex() {
        // No constant in sourceName — symbolic index case.
        // R200 cannot reason without Z3; keep the path.
        SuspiciousPath p = path("array-index (symbolic, no Z3)");
        assertTrue(checker.reverseValidatePath(p, (TacFunction) null),
                "R200 must keep symbolic OOB paths (no constant to check)");
    }

    @Test
    void r200_keepsPathFromOtherChecker() {
        // The path's checker is not OutOfBounds; keep (not ours).
        SuspiciousPath p = new SuspiciousPath(
                new NullPointerDereferenceNarrowChecker(),
                SINK,
                SOURCE,
                "pointer-arith-const=10 base-size=100",
                new TacOperand.TacVar("idx", 0, null, 0),
                List.of(),
                null,
                null,
                List.of());
        assertTrue(checker.reverseValidatePath(p, (TacFunction) null),
                "R200 must not touch paths from other checkers");
    }

    @Test
    void r200_keepsNullSourceName() {
        // sourceName == null is a defensive case (shouldn't happen
        // for OutOfBounds paths but be safe).
        SuspiciousPath p = path(null);
        assertTrue(checker.reverseValidatePath(p, (TacFunction) null),
                "R200 must keep paths with null sourceName");
    }

    @Test
    void r200_regexCoversAllKnownShapes() {
        // Sanity check: confirm the regex actually matches the
        // documented sourceName shapes from OutOfBoundsChecker.
        Pattern re = Pattern.compile(
                "(?:const|index|offset|size|strlen)(?:<=|<|=)(\\d+).*?(?:base-size|bound)=(\\d+)");
        assertTrue(re.matcher("pointer-arith-const=10 base-size=100").find());
        assertTrue(re.matcher("constant-index=5 base-size=10").find());
        assertTrue(re.matcher("pointer-arith-offset=20 base-size=100").find());
        assertTrue(re.matcher("memcpy-size=50 bound=100").find());
        assertTrue(re.matcher("strncpy-size<=32 bound=64").find());
        assertTrue(re.matcher("strlen-size=5 bound=10").find());
        // Negative cases:
        assertFalse(re.matcher("array-index (symbolic, no Z3)").find(),
                "regex must not match the symbolic shape");
        assertFalse(re.matcher("pointer-arith-symbolic (no Z3) base-size=100").find(),
                "regex must not match the no-Z3 shape");
    }
}
