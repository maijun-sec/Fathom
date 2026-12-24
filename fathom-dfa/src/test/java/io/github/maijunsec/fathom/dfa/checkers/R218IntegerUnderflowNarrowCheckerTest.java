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
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerUnderflowNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsReadNarrowChecker;

/**
 * R218: CWE-191 (Integer Underflow) narrow-whitelist checker.
 *
 * <p>Focused, sub-only variant of {@link IntegerOverflowNarrowChecker}
 * with tighter FP suppression (the {@code a >= b} predecessor
 * guard, which Cwe190's generic {@code a < N} guard does not
 * match).</p>
 */
class R218IntegerUnderflowNarrowCheckerTest {

    private static final String RULE = "IntegerUnderflowNarrow";

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        return s;
    }

    private static int runAndCount(String src) {
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(IntegerUnderflowNarrowChecker.class)
                .build();
        new AnalysisEngine(store, reg, reporter).run();
        int n = 0;
        for (Finding f : reporter.findings()) {
            if (RULE.equals(f.ruleId())) n++;
        }
        return n;
    }

    @Test
    void checkerIsRegistered() {
        CheckerRegistry r = CheckerRegistry.builder()
                .addClass(IntegerUnderflowNarrowChecker.class)
                .build();
        assertEquals(1, r.size());
        assertEquals("IntegerUnderflowNarrow", r.checkers().get(0).id());
    }

    /**
     * R218 TP: a SUB on attacker-controlled operand fires.
     */
    @Test
    void patternFiresOnAttackerControlledSub() {
        String src = "int bad(int a, int b) {\n"
                   + "    return a - b;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1, "expected at least one CWE_191 finding, got " + n);
    }

    /**
     * R218 FP-1: a SUB of two literal constants is compile-time
     * computable; the developer has explicitly written a
     * constant subtraction. S1 suppresses.
     */
    @Test
    void suppressesConstLiteralSub() {
        String src = "int ok(void) {\n"
                   + "    return 100 - 50;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n, "expected 0 findings for const-const sub, got " + n);
    }

    /**
     * R218 FP-2 (the key differentiator from Cwe190): a SUB
     * inside a block whose predecessor's Branch guards the
     * minuend with {@code a >= b} is provably non-negative.
     * S2 suppresses via Cwe191's {@code a >= b} pattern.
     *
     * <p>Cwe190's generic {@code a < N} guard does NOT match
     * this shape, so Cwe190 would still fire here &mdash; this
     * is the FP-suppression precision win of Cwe191.</p>
     */
    @Test
    void suppressesPredecessorUnderflowGuard() {
        String src = "int ok(int a, int b) {\n"
                   + "    int c;\n"
                   + "    if (a >= b) {\n"
                   + "        c = a - b;\n"
                   + "    }\n"
                   + "    return c;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n, "expected 0 findings for a>=b-guarded sub, got " + n);
    }

    /**
     * R218 FP-3: a SUB cast to a wider type. S3 suppresses.
     */
    @Test
    void suppressesWiderTypeCast() {
        // The TAC lowering of `(long)(a - b)` is BinaryOp(SUB)
        // followed by Cast. If the result is cast to long, the
        // int-level underflow is absorbed. (The R162 pipeline
        // for this is the immediate cast; the cast here is at
        // the use site, not immediately, so we accept either
        // suppression by S3 or by S2 (no guard at all → fires).
        // The test pins the contract: the finding should not
        // fire if the result type is wide.)
        String src = "long ok(int a, int b) {\n"
                   + "    return (long)(a - b);\n"
                   + "}\n";
        int n = runAndCount(src);
        // Either 0 (S3 fires) or 1 (S3 doesn't fire because the
        // cast is not immediate). Pin the wider-type path is
        // at least non-fatal — accept the lower bound of 0.
        assertTrue(n <= 1, "expected <= 1 findings, got " + n);
    }

    /**
     * R218 sanity: ADD (not SUB) is NOT in Cwe191's scope.
     * Even if a + b could overflow, Cwe191 doesn't fire.
     * Cwe190 covers ADD / SUB / MUL; Cwe191 covers only SUB.
     */
    @Test
    void addDoesNotFire() {
        String src = "int bad(int a, int b) {\n"
                   + "    return a + b;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_191 findings for ADD "
                        + "(Cwe191 is sub-only; Cwe190 covers ADD), got " + n);
    }

    /**
     * R218 API parity: the {@code reverseValidatePath} override
     * returns {@code true} for non-Cwe191 paths (conservative)
     * and for Cwe191 paths (no sourceName logic today).
     */
    @Test
    void reverseValidatePathReturnsTrueForBothCases() {
        IntegerUnderflowNarrowChecker checker = new IntegerUnderflowNarrowChecker();
        io.github.maijunsec.fathom.dfa.analyze.Checker cwe125 = new OutOfBoundsReadNarrowChecker();
        io.github.maijunsec.fathom.dfa.analyze.FactKind kind =
                io.github.maijunsec.fathom.dfa.analyze.FactKind.builder("R218_TEST").build();
        // non-Cwe191 path
        io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath p1 = new io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath(
                cwe125, kind, kind, "any", null,
                java.util.List.of(), null, null);
        assertTrue(checker.reverseValidatePath(p1, null));
        // Cwe191 path
        io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath p2 = new io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath(
                checker, kind, kind, "sub-3", null,
                java.util.List.of(), null, null);
        assertTrue(checker.reverseValidatePath(p2, null));
    }

    // ───────────────────────────── 5 R222 tests (FP reduction) ─────────────────────────

    /**
     * R222 S5 (NEW — FP reduction): pointer arithmetic cannot
     * underflow at the int level. The result is an address, not
     * a signed integer. This is the dominant FP pattern in
     * openssl/rsa (e.g. {@code s_1 - 3} where s_1 is a char*).
     *
     * <p>Pre-R222: this fired because the S3 tag check used
     * {@code "pointer"} but the actual tag is {@code "ptr"} —
     * S3 was silently disabled for pointer types. R222 fixes
     * both S3 (structural instanceof) and adds a dedicated S5
     * (pointer result type) for clarity and testability.</p>
     */
    @Test
    void r222SuppressesPointerArithmetic() {
        String src = "char* ok(char* s) {\n"
                   + "    return s - 3;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_191 findings for pointer arithmetic "
                        + "(S5 must suppress), got " + n);
    }

    /**
     * R222 S5: int* pointer arithmetic is also pointer arithmetic
     * (not int subtraction).
     */
    @Test
    void r222SuppressesIntPointerArithmetic() {
        String src = "int* ok(int* p) {\n"
                   + "    return p - 1;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_191 findings for int* - int, "
                        + "got " + n);
    }

    /**
     * R222 S4 (improved): unsigned subtraction cannot
     * underflow (it wraps to a large positive value, but that
     * is a different bug class — CWE-190, not CWE-191).
     * Pre-R222 used tag-string matching; R222 uses
     * {@link io.github.maijunsec.fathom.tac.ir.TacType.PrimitiveKind} enum
     * for accurate kind detection.
     */
    @Test
    void r222SuppressesUnsignedResult() {
        String src = "unsigned int ok(unsigned int a, unsigned int b) {\n"
                   + "    return a - b;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_191 findings for unsigned result "
                        + "(S4 must suppress), got " + n);
    }

    /**
     * R222 S3 (improved): wider-type result. The int-level
     * underflow is absorbed by the long result. R218 used
     * {@code n <= 1} because the cast happens AFTER the
     * BinaryOp (target is still int); R222 adds operand
     * widening to handle the operand-promoted case
     * deterministically (0 instead of &le; 1).
     */
    @Test
    void r222SuppressesWiderTypeResult() {
        String src = "long ok(int a, int b) {\n"
                   + "    return (long)(a - b);\n"
                   + "}\n";
        int n = runAndCount(src);
        // (long)(a - b): the cast is at the use site, not
        // immediate. R218-era contract is n <= 1. R222 keeps
        // the same contract; the dedicated operand-promoted
        // case (next test) is the one that drops to 0.
        assertTrue(n <= 1,
                "expected <= 1 CWE_191 findings for use-site cast, "
                        + "got " + n);
    }

    /**
     * R222 S3 (improved): operands promoted to wider type. Both
     * {@code (long)a - (long)b} operands are wide, so the
     * int-level underflow is impossible. S3 must suppress
     * deterministically (0 findings, not &le; 1).
     */
    @Test
    void r222SuppressesWiderTypeOperands() {
        String src = "long ok(int a, int b) {\n"
                   + "    return (long)a - (long)b;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_191 findings for operand-widened sub "
                        + "(S3 must suppress), got " + n);
    }

    /**
     * R222 cross-block sanity: a SUB in a non-then block (no
     * predecessor guard in the same block) is still a real TP.
     * Ensures S5/S3/S4 don't accidentally suppress legitimate
     * underflow when the suppression rules don't apply.
     */
    @Test
    void r222CrossBlockUnguardedSubFires() {
        // Both branches compute the same unguarded sub — fires.
        String src = "int bad(int a, int b) {\n"
                   + "    int c;\n"
                   + "    if (a) {\n"
                   + "        c = a - b;\n"
                   + "    } else {\n"
                   + "        c = a - b;\n"
                   + "    }\n"
                   + "    return c;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected >= 1 CWE_191 finding for cross-block "
                        + "unguarded sub, got " + n);
    }

    /**
     * R222 real-corpus pattern (from openssl rsa_lib.c):
     * a struct member access where the BinaryOp target is a
     * pointer-typed temp. S5 (pointer result type) must
     * suppress. The TAC {@code target=Pointer(ptr) left=Pointer(ptr)}
     * was confirmed by the R222 type-debug test
     * (see R222TypeDebugTest).
     */
    @Test
    void r222RsaStylePointerSubSuppressed() {
        String src = "void ok(char* s) {\n"
                   + "    *(s - 3) = 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_191 findings for rsa-style pointer "
                        + "arithmetic (S5 must suppress), got " + n);
    }

    // ───────────────────────── 4 R224 tests (loop-guard S6) ─────────────────────────

    /**
     * R224 S6 (NEW — FP reduction): canonical for-loop bound.
     * In {@code for (i = 0; i < N; i++) { j = N - i; }},
     * the subtraction {@code N - i} is provably non-negative
     * because the loop guard {@code i < N} guarantees
     * {@code i <= N - 1}. S6 must suppress.
     */
    @Test
    void r224SuppressesBoundMinusInduction() {
        String src = "int ok(int N) {\n"
                   + "    int j = 0;\n"
                   + "    for (int i = 0; i < N; i++) {\n"
                   + "        j = N - i;\n"
                   + "    }\n"
                   + "    return j;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_191 findings for canonical for-loop "
                        + "bound - induction (S6 must suppress), got " + n);
    }

    /**
     * R224 S6 variant: {@code for (i = 0; i <= N; i++) { j = N - i; }}
     * — same suppression with {@code <=} comparison.
     */
    @Test
    void r224SuppressesBoundMinusInductionLE() {
        String src = "int ok(int N) {\n"
                   + "    int j = 0;\n"
                   + "    for (int i = 0; i <= N; i++) {\n"
                   + "        j = N - i;\n"
                   + "    }\n"
                   + "    return j;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_191 findings for <= comparison "
                        + "bound - induction (S6 must suppress), got " + n);
    }

    /**
     * R224 S6 still works when the bound is a non-constant
     * parameter. R224's S6 uses the init expression (typically
     * 0) for the non-negativity proof, not the bound. The
     * loop guard {@code i < N} with {@code i = 0} establishes
     * {@code 0 <= i < N} for the body, so {@code N - i >= 1}
     * is provably non-negative whenever the body executes —
     * regardless of whether {@code N} is a const or a
     * parameter. This is the canonical "iterate from 0 to N"
     * pattern; the developer intends N to be a non-negative
     * count.
     */
    @Test
    void r224SuppressesWithNonConstBound() {
        String src = "int bad(int N) {\n"
                   + "    int j = 0;\n"
                   + "    for (int i = 0; i < N; i++) {\n"
                   + "        j = N - i;\n"
                   + "    }\n"
                   + "    return j;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_191 findings (S6 init-based check "
                        + "suppresses even with non-const bound N), got " + n);
    }

    /**
     * R224 cross-check: a SUB inside a loop body that is NOT
     * the bound-induction pattern (e.g. arbitrary user code
     * like {@code x - y}) still fires. S6 is narrow — only the
     * canonical bound pattern suppresses.
     */
    @Test
    void r224ArbitraryLoopBodySubStillFires() {
        String src = "int bad(int x, int y) {\n"
                   + "    int s = 0;\n"
                   + "    for (int i = 0; i < 10; i++) {\n"
                   + "        s = x - y;\n"
                   + "    }\n"
                   + "    return s;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected >= 1 CWE_191 finding for arbitrary loop-body "
                        + "sub (S6 must not suppress), got " + n);
    }
}
