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
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPointerDereferenceNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.UseAfterFreeChecker;

/**
 * R201: regression test for the UseAfterFree checker's
 * {@code reverseValidatePath} override. The forward UAF
 * check is tight (R83 was a major fix), so the R201 win is
 * small (defensive double-check on paths the engine emits).
 * The test exercises the conservative fallbacks: any
 * non-UAF path is preserved, any path with a null
 * sinkVar is preserved, and paths whose sinkVar is not
 * in the freed set are dropped (engine-level path
 * leakage defense).
 */
class R201UafReverseValidateTest {

    private final UseAfterFreeChecker checker = new UseAfterFreeChecker();

    private static final FactKind SINK =
            FactKind.builder("PointerUseSink_R201Test")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build();
    private static final FactKind SOURCE =
            FactKind.builder("FreedSource_R201Test")
                    .build();

    private SuspiciousPath uafPath(TacOperand.TacVar v) {
        return new SuspiciousPath(
                checker,
                SINK,
                SOURCE,
                "use-after-free",
                v,
                List.of(),
                null,
                null,
                List.of());
    }

    @Test
    void r201_keepsPathFromOtherChecker() {
        // Path emitted by a different checker: keep.
        SuspiciousPath p = new SuspiciousPath(
                new NullPointerDereferenceNarrowChecker(),
                SINK,
                SOURCE,
                "use-after-free",
                new TacOperand.TacVar("p", 0, null, 0),
                List.of(),
                null,
                null,
                List.of());
        assertTrue(checker.reverseValidatePath(p, (TacFunction) null),
                "R201 must keep paths from other checkers");
    }

    @Test
    void r201_keepsPathWithNullSinkVar() {
        // sinkVar == null: the UAF forward check would not have
        // emitted this, but the reverse-validate must not crash
        // and must preserve (conservative).
        SuspiciousPath p = new SuspiciousPath(
                checker, SINK, SOURCE, "use-after-free",
                null, List.of(), null, null, List.of());
        assertTrue(checker.reverseValidatePath(p, (TacFunction) null),
                "R201 must keep paths with null sinkVar");
    }

    @Test
    void r201_dropsStalePathNotInFreedSet() {
        // sinkVar is not in either freed set (no local free, no
        // inter-proc free). The forward UAF check would not have
        // emitted this path; R201 catches the leakage and drops.
        TacOperand.TacVar v = new TacOperand.TacVar("p_never_freed", 0, null, 0);
        SuspiciousPath p = uafPath(v);
        // The freed maps are empty (no initFunction has been
        // called), so the path is "stale" and should be dropped.
        assertFalse(checker.reverseValidatePath(p, (TacFunction) null),
                "R201 must drop stale paths whose sinkVar is not in the freed set");
    }
}
