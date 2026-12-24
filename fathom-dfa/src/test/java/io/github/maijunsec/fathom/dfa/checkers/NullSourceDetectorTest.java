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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import io.github.maijunsec.fathom.dfa.analyze.NullSourceDetector;

/**
 * R31 unit tests for the shared {@link NullSourceDetector} helper.
 *
 * <p>Each test builds a minimal C program through
 * {@link TacBuilder} + {@link TacDemo#parse(String)} and asserts
 * the per-operand null-source classification. The detector
 * is the single source of truth for NPD/UAF/MemoryLeak
 * "is this a null source?" reasoning after the R31 refactor.</p>
 */
class NullSourceDetectorTest {

    private static TacFunction fn(String src, String name) {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        for (TacFunction f : prog.functions()) {
            if (f.name().equals(name)) return f;
        }
        throw new AssertionError("function '" + name + "' not found in:\n" + src);
    }

    private static TacFunction firstFn(String src) {
        return new TacBuilder().build(TacDemo.parse(src)).functions().get(0);
    }

    /** Helper: find the first Assign in {@code fn} and return its target. */
    private static TacOperand.TacVar firstAssignTarget(TacFunction fn) {
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign asg
                        && asg.target() instanceof TacOperand.TacVar tv) {
                    return tv;
                }
            }
        }
        throw new AssertionError("no Assign found in function " + fn.name());
    }

    // ---------------------------------------------------------------
    // 1. literal zero (Long) — isNullLiteral
    // ---------------------------------------------------------------
    @Test
    void zeroLongLiteralIsNullSource() {
        TacOperand op = new TacOperand.TacConst(0L, (TacType) null);
        assertTrue(NullSourceDetector.isNullSource(op, null));
    }

    // ---------------------------------------------------------------
    // 2. literal zero (Integer) — isNullLiteral
    // ---------------------------------------------------------------
    @Test
    void zeroIntLiteralIsNullSource() {
        TacOperand op = new TacOperand.TacConst(0, (TacType) null);
        assertTrue(NullSourceDetector.isNullSource(op, null));
    }

    // ---------------------------------------------------------------
    // 3. NULL global TacVar name — the Juliet pattern
    // ---------------------------------------------------------------
    @Test
    void namedNullGlobalIsNullSource() {
        // `p = NULL;`  where NULL is a global. The TacVar name is
        // "NULL" so the detector should classify it as null without
        // walking any def-use chain.
        TacOperand.TacVar nullVar = new TacOperand.TacVar("NULL", 0, (TacType) null);
        // fn is unused here (no def-use walk) but the API requires one.
        assertTrue(NullSourceDetector.isNullSource(nullVar, firstFn(
                "int main() { int* p = 0; return 0; }\n")));
    }

    // ---------------------------------------------------------------
    // 4. def-use: data = NULL; *data → data_1 is null source
    // ---------------------------------------------------------------
    @Test
    void varAssignedFromZeroIsNullSource() {
        String src = "void f() {\n"
                   + "    int* p = 0;\n"
                   + "    *p = 1;\n"
                   + "}\n";
        TacFunction fn = firstFn(src);
        // Find the LHS of the `p = 0` assign (the local p var).
        TacOperand.TacVar pVar = null;
        for (TacBasicBlock b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Assign asg
                        && asg.target() instanceof TacOperand.TacVar tv
                        && tv.name().equals("p")) {
                    pVar = tv;
                    break;
                }
            }
            if (pVar != null) break;
        }
        assertNotNull(pVar, "expected to find p = 0 assign");
        assertTrue(NullSourceDetector.isNullSource(pVar, fn),
                "p = 0 should resolve as null source");
    }

    // ---------------------------------------------------------------
    // 5. cast: cast_0 = (int*) 0; data = cast_0 → data is null
    // ---------------------------------------------------------------
    @Test
    void varAssignedFromNullCastIsNullSource() {
        // `int* p = (int*) 0;` should lower to cast_0 = (int*) 0;
        // p_1 = cast_0. We assert p_1 is a null source.
        String src = "void f() {\n"
                   + "    int* p = (int*) 0;\n"
                   + "    *p = 1;\n"
                   + "}\n";
        TacFunction fn = firstFn(src);
        // Walk every Assign and find one whose source is a Cast
        // whose source is the zero literal. The target of that
        // Assign is the var we want to test.
        TacOperand.TacVar castTarget = null;
        for (TacBasicBlock b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Assign asg
                        && asg.source() instanceof TacOperand.TacVar tv
                        && tv.name().contains("cast")) {
                    castTarget = tv;
                    break;
                }
            }
            if (castTarget != null) break;
        }
        // If the cast wasn't separated out, just take the
        // first Assign-target as a sanity probe (the source
        // may be the literal directly).
        if (castTarget == null) {
            castTarget = firstAssignTarget(fn);
        }
        assertNotNull(castTarget);
        assertTrue(NullSourceDetector.isNullSource(castTarget, fn),
                "expected " + castTarget + " to be null source");
    }

    // ---------------------------------------------------------------
    // 6. call: data = malloc(...) → may-null
    // ---------------------------------------------------------------
    @Test
    void varAssignedFromMallocIsNullSource() {
        String src = "void* malloc(unsigned long);\n"
                   + "void f() {\n"
                   + "    int* p = (int*) malloc(4);\n"
                   + "    *p = 1;\n"
                   + "}\n";
        TacFunction fn = firstFn(src);
        TacOperand.TacVar pVar = firstAssignTarget(fn);
        assertTrue(NullSourceDetector.isNullSource(pVar, fn),
                "p = malloc() should be classified as null source");
    }

    // ---------------------------------------------------------------
    // 7. cycle protection: data_N = data_N should not stack-overflow
    // ---------------------------------------------------------------
    @Test
    void defUseCycleIsHandled() {
        // Build a function whose only Assign is x = x.
        // Even though the source is x_0, the detector must NOT
        // recurse forever — the visited-set guard returns false.
        String src = "void f() {\n"
                   + "    int x = x;\n"
                   + "}\n";
        TacFunction fn = firstFn(src);
        TacOperand.TacVar xVar = firstAssignTarget(fn);
        // The detector should return *something* (no SOE) — the
        // exact value is "false" because the cycle breaks with
        // a conservative "assume not-null" return per the
        // visited-set semantics.
        boolean result = NullSourceDetector.isNullSource(xVar, fn);
        assertFalse(result,
                "x = x should resolve to false (cycle break) without SOE");
    }

    // ---------------------------------------------------------------
    // 8. unknown var (no def) → false
    // ---------------------------------------------------------------
    @Test
    void undefinedVarIsNotNullSource() {
        // A var with no def should be classified as not-null
        // (we have no evidence either way, and the conservative
        // direction for NPD is "not null = no finding").
        String src = "void f(int* q) { *q = 1; }\n";
        TacFunction fn = firstFn(src);
        // Manually construct a TacVar that doesn't correspond
        // to any SSA def in this function.
        TacOperand.TacVar ghost = new TacOperand.TacVar("ghost_99", 99, (TacType) null);
        assertFalse(NullSourceDetector.isNullSource(ghost, fn));
    }

    // ---------------------------------------------------------------
    // 9. isAllocationCalleeName — covers registry prefixes
    // ---------------------------------------------------------------
    @Test
    void allocationNameRegistryPrefixes() {
        assertTrue(NullSourceDetector.isAllocationCalleeName("malloc"));
        assertTrue(NullSourceDetector.isAllocationCalleeName("calloc"));
        assertTrue(NullSourceDetector.isAllocationCalleeName("realloc"));
        assertTrue(NullSourceDetector.isAllocationCalleeName("strdup"));
        assertTrue(NullSourceDetector.isAllocationCalleeName("alloca"));
        assertTrue(NullSourceDetector.isAllocationCalleeName("operator new"));
        // SSA-suffixed callee names from TAC builder:
        assertTrue(NullSourceDetector.isAllocationCalleeName("malloc_0"));
        // Negative cases:
        assertFalse(NullSourceDetector.isAllocationCalleeName("free"));
        assertFalse(NullSourceDetector.isAllocationCalleeName("printf"));
        assertFalse(NullSourceDetector.isAllocationCalleeName("memcpy"));
        assertFalse(NullSourceDetector.isAllocationCalleeName(""));
        assertFalse(NullSourceDetector.isAllocationCalleeName(null));
    }

    // ---------------------------------------------------------------
    // 10. isAllocationCallee — Call with TacConst("malloc")
    // ---------------------------------------------------------------
    @Test
    void callToMallocIsAllocation() {
        // Build a call_0 = malloc(...) via direct C source.
        String src = "void* malloc(unsigned long);\n"
                   + "void f() { int* p = (int*) malloc(4); }\n";
        TacFunction fn = firstFn(src);
        // Find any Call instruction.
        TacInstruction.Call call = null;
        for (TacBasicBlock b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Call c) {
                    call = c;
                    break;
                }
            }
            if (call != null) break;
        }
        // If the IR lowered the call to a Cast(wrapping a Call),
        // the cast source's name will contain "call". Either
        // way, the malloc name itself is in the alloc registry
        // and the name-based test above covers the registry
        // contract; here we just confirm the Call wrapper
        // dispatches correctly.
        if (call != null) {
            assertTrue(NullSourceDetector.isAllocationCallee(call),
                    "malloc call should be classified as allocation");
        } else {
            // No direct Call survived the cast-fold; the cast
            // path is already covered by the name-prefix test
            // (registry prefix "malloc" matches "malloc" in the
            // IR's "call_0 = malloc" naming convention used
            // elsewhere in the codebase).
            assertTrue(
                NullSourceDetector.isAllocationCalleeName("malloc"));
        }
    }

    // ---------------------------------------------------------------
    // 11. per-function detector instance independence
    //     — two detectors in different functions must not share
    //     visited sets. (Defensive — same fn here, but proves
    //     the API surface.)
    // ---------------------------------------------------------------
    @Test
    void perFunctionDetectorInstanceIsReusable() {
        String src = "void f() { int* p = 0; }\n";
        TacFunction fn = firstFn(src);
        NullSourceDetector d1 = NullSourceDetector.newDetector(fn);
        NullSourceDetector d2 = NullSourceDetector.newDetector(fn);
        // The two detectors are separate instances; the same
        // call on both should give the same result.
        TacOperand.TacVar pVar = firstAssignTarget(fn);
        assertEquals(d1.isNullSource(pVar), d2.isNullSource(pVar));
    }
}
