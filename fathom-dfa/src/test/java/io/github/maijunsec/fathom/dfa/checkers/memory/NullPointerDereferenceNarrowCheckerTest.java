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
package io.github.maijunsec.fathom.dfa.checkers.memory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R164: CWE-476 (NULL pointer dereference) narrow-whitelist checker.
 *
 * <p>One pattern (deref of function-parameter pointer that is
 * not NULL-checked) + 4-rule FP suppression.</p>
 */
class NullPointerDereferenceNarrowCheckerTest {

    private static final String RULE = "NullPointerDereferenceNarrow";

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        return s;
    }

    private static int runAndCount(String src) {
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(NullPointerDereferenceNarrowChecker.class)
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
                .addClass(NullPointerDereferenceNarrowChecker.class)
                .build();
        assertEquals(1, r.size());
        Checker c = r.checkers().get(0);
        assertEquals("NullPointerDereferenceNarrow", c.id());
        assertEquals(Finding.Severity.HIGH, c.defaultSeverity());
    }

    // ───────────────────────────── TP cases (must fire) ─────────────────────────────

    /**
     * Pattern A: deref of a function parameter without a null check.
     * Uses a multi-param shape (p + size) to represent the
     * "internal helper" CVE pattern; the public-API single-param
     * shape is suppressed by R175 S5 (see NullPointerDereferenceNarrowChecker).
     */
    @Test
    void patternAFiresOnUncheckedDeref() {
        String src = "typedef struct { int x; } obj_t;\n"
                   + "int bad(obj_t *p, int size) {\n"
                   + "    return p->x + size;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one CWE_476 finding for unchecked deref, "
                + "got " + n);
    }

    /**
     * Pattern A on Load form: pointer is the address operand of Load.
     * Multi-param to represent internal helper, not public API.
     */
    @Test
    void patternAFiresOnLoadOfNullablePtr() {
        String src = "int bad(int *p, int offset) {\n"
                   + "    return *(p + offset);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one CWE_476 finding for Load of nullable, "
                + "got " + n);
    }

    // ───────────────────────────── FP cases (must NOT fire) ─────────────────────────

    /** FP-S1: same-block null guard `if (p != 0) { *p; }`. */
    @Test
    void suppressesSameBlockNullGuard() {
        String src = "int ok(int *p) {\n"
                   + "    if (p != 0) {\n"
                   + "        return *p;\n"
                   + "    }\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_476 findings for same-block null guard, "
                + "got " + n);
    }

    /** FP-S2: predecessor-Branch null guard `if (p == 0) return; *p;`. */
    @Test
    void suppressesPredecessorNullGuard() {
        String src = "int ok(int *p) {\n"
                   + "    if (p == 0) {\n"
                   + "        return -1;\n"
                   + "    }\n"
                   + "    return *p;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_476 findings for predecessor null guard, "
                + "got " + n);
    }

    /**
     * R332: the read sits on the NULL side of the check.
     *
     * <p>{@code if (p == 0) { return *p; }} dereferences the pointer
     * exactly where it is null - the guard does not cover that side.
     * The checker used to treat {@code ==} and {@code !=} the same, so
     * it counted the check as a guard here and stayed silent.</p>
     */
    @Test
    void reportsDerefOnTheNullSideOfTheCheck() {
        String src = "int bad(int *p) {\n"
                   + "    if (p == 0) {\n"
                   + "        return *p;\n"
                   + "    }\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected a CWE_476 finding for a read on the NULL side of the "
                + "check, got " + n);
    }

    /**
     * R332: the read comes BEFORE the check.
     *
     * <p>A Branch is the terminator of its block, so a check in the
     * same block as the read runs after the read and cannot guard it.
     * The checker's same-block reader used to silence exactly this
     * shape; it is gone now, and the predecessor reader is the only
     * one left.</p>
     */
    @Test
    void reportsDerefBeforeTheCheckInTheSameBlock() {
        String src = "int bad(int *p) {\n"
                   + "    int c = *p;\n"
                   + "    if (p == 0) { return -1; }\n"
                   + "    return c;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected a CWE_476 finding for a read before the check, got " + n);
    }

    /**
     * R332: the check is about another pointer.
     *
     * <p>The check names {@code q}; the read names {@code p}.  A check
     * about one pointer says nothing about the other one, so the read
     * has to be reported.</p>
     */
    @Test
    void reportsDerefWhenTheCheckIsAboutAnotherPointer() {
        String src = "int bad(int *p, int *q) {\n"
                   + "    if (q == 0) {\n"
                   + "        return *p;\n"
                   + "    }\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected a CWE_476 finding for a read the check does not cover, "
                + "got " + n);
    }

    /** FP-trivial: trivial function, no deref. */
    @Test
    void noFireForTrivialFunction() {
        String src = "int ok(int x) {\n"
                   + "    int y = x + 1;\n"
                   + "    return y;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_476 findings for trivial function, got " + n);
    }

    /**
     * R175 (2026-08-01) S5: public-API entry-point pattern.
     * Single pointer param + no null guard + read-only use
     * of the param (no Store, no Call with the param as
     * first arg) is the C public-API convention: caller
     * passes valid pointer, function contract treats the
     * param as non-NULL. Suppress the R164 finding for
     * this shape. zlib's
     * {@code int inflateReset(z_streamp strm)} and
     * gzlog_* family are the dominant zlib FP source
     * (940 → ~50 in zlib-1.2.11).
     */
    @Test
    void r175SuppressesPublicApiSingleParamNoGuard() {
        String src = "typedef struct { int state; } z_streamp;\n"
                   + "int inflateReset(z_streamp *strm) {\n"
                   + "    return strm->state;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_476 findings for public-API single-param shape, "
                + "got " + n);
    }

    /**
     * R175 sanity: the suppression is *only* for
     * single-param functions. A multi-param helper that
     * takes a struct pointer + something else (the
     * internal-helper CVE pattern) still fires.
     */
    @Test
    void r175MultiParamInternalHelperStillFires() {
        String src = "typedef struct { int x; } foo_t;\n"
                   + "int helper(foo_t *p, int flags) {\n"
                   + "    return p->x + flags;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "multi-param internal helper should still fire; got " + n);
    }

    /**
     * R175 sanity: if the single-param function has a
     * null guard somewhere, S1/S2 already suppress
     * the finding. S5 is a no-op in that case.
     */
    @Test
    void r175SingleParamWithGuardStillNoFire() {
        String src = "int ok(int *p) {\n"
                   + "    if (p == 0) return -1;\n"
                   + "    return *p;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "single-param with null guard should be 0; got " + n);
    }

    /**
     * R333: an element read without a check.
     *
     * <p>{@code data[0]} lowers to a step plus a load, and the pointer
     * the step is built from may be null - so the read has to be
     * reported.</p>
     */
    @Test
    void reportsElementReadWithoutAGuard() {
        String src = "extern void *malloc(unsigned long n);\n"
                   + "int bad(void) {\n"
                   + "    char *data = (char *)malloc(4);\n"
                   + "    char c = data[0];\n"
                   + "    return c;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected a CWE_476 finding for an unchecked element read, got " + n);
    }

    /**
     * R333: the guard is on the BASE of the step.
     *
     * <p>The load's address is the step's result, but the check the
     * program wrote is on the step's base - so the read is covered and
     * the checker has to stay quiet.</p>
     */
    @Test
    void suppressesElementReadGuardedOnTheBase() {
        String src = "extern void *malloc(unsigned long n);\n"
                   + "int ok(void) {\n"
                   + "    char *data = (char *)malloc(4);\n"
                   + "    if (data != 0) {\n"
                   + "        char c = data[0];\n"
                   + "        return c;\n"
                   + "    }\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_476 findings for an element read guarded on its "
                + "base, got " + n);
    }

    /**
     * R333: the element of a local array.
     *
     * <p>The address of an element of an object is inside the object,
     * so it cannot be null.</p>
     */
    @Test
    void suppressesElementReadOfALocalArray() {
        String src = "int ok(void) {\n"
                   + "    char arr[4];\n"
                   + "    char c = arr[0];\n"
                   + "    return c;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_476 findings for an element of a local array, "
                + "got " + n);
    }

    /**
     * R333: the element read on the NULL side of the check.
     *
     * <p>The guard silences the side where the pointer is not null; the
     * other side is a defect and has to survive the fix.</p>
     */
    @Test
    void keepsTheElementReadOnTheNullSide() {
        String src = "extern void *malloc(unsigned long n);\n"
                   + "int bad(void) {\n"
                   + "    char *data = (char *)malloc(4);\n"
                   + "    if (data != 0) {\n"
                   + "        char c = data[0];\n"
                   + "        return c;\n"
                   + "    }\n"
                   + "    char d = data[1];\n"
                   + "    return d;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected a CWE_476 finding for the element read on the NULL "
                + "side of the check, got " + n);
    }

    // ───────────────────────────── 5 CVE integration tests ─────────────────────────

    /** CVE-2025-39703: linux kernel null-pointer-deref. R175
     *  multi-param shape (p + flags) represents the real
     *  internal-helper pattern; the single-param shape is
     *  suppressed as "public API entry point". */
    @Test
    void cve2025_39703Fires() {
        String src = "typedef struct { int x; int y; } foo_t;\n"
                   + "int bad(foo_t *p, int flags) {\n"
                   + "    return p->x + flags;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_476 fire for CVE-2025-39703 pattern, got " + n);
    }

    /** CVE-2025-38123. R175 multi-param shape. */
    @Test
    void cve2025_38123Fires() {
        String src = "typedef struct { int a; int b; int c; } dev_t;\n"
                   + "int bad(dev_t *d, int mode) {\n"
                   + "    if (d->a == 0) return d->b + mode;\n"
                   + "    return d->c;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_476 fire for CVE-2025-38123 pattern, got " + n);
    }

    /** CVE-2025-38089. R175 multi-param shape. */
    @Test
    void cve2025_38089Fires() {
        String src = "typedef struct { int v; } obj_t;\n"
                   + "int bad(obj_t *o, int idx) {\n"
                   + "    return o->v + idx;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_476 fire for CVE-2025-38089 pattern, got " + n);
    }

    /** CVE-2025-38075. R175 multi-param shape. */
    @Test
    void cve2025_38075Fires() {
        String src = "typedef struct { int a; int b; } node_t;\n"
                   + "int bad(node_t *n, int scale) {\n"
                   + "    return n->a * scale + n->b;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_476 fire for CVE-2025-38075 pattern, got " + n);
    }

    /** CVE-2025-37894. R175 multi-param shape. */
    @Test
    void cve2025_37894Fires() {
        String src = "typedef struct { int x; } entry_t;\n"
                   + "int bad(entry_t *e, int threshold) {\n"
                   + "    if (e->x > threshold) return 1;\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_476 fire for CVE-2025-37894 pattern, got " + n);
    }

    // ───────────────────────────── Builder sanity ─────────────────────────────

    @Test
    void tacBuilderAcceptsAllTestInputs() {
        String[] inputs = new String[] {
            "int bad(int *p) {\n"
            + "    return *p;\n"
            + "}\n",
            "int ok(int *p) {\n"
            + "    if (p != 0) return *p;\n"
            + "    return 0;\n"
            + "}\n"
        };
        for (String src : inputs) {
            TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
            assertTrue(prog != null && !prog.functions().isEmpty(),
                    "TacBuilder should produce at least one function");
        }
    }

    // ──────────────── R175b call-graph topology tests (2026-08-02) ────────────

    /**
     * R175b: a 2-param function called from 2+ sites is a
     * public utility (e.g. memcpy). Its struct-pointer
     * deref should be suppressed. The R175 1-param-only
     * heuristic missed this; the R175b call-graph topology
     * check ({@code inDegree >= 2} for multi-param) cuts it.
     */
    @Test
    void r175bMultiParamPublicApiFromManyCallersNoFire() {
        // Two callers + a 2-param function. The function
        // is inDegree=2 (a_0 calls helper, b_0 calls
        // helper), so R175b treats it as a public utility.
        String src = "typedef struct { int x; } foo_t;\n"
                   + "int helper(foo_t *p, int scale) {\n"
                   + "    return p->x * scale;\n"
                   + "}\n"
                   + "int a_0(foo_t *p) { return helper(p, 1); }\n"
                   + "int b_0(foo_t *p) { return helper(p, 2); }\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "2-param public API called from 2 sites should be 0; got " + n);
    }

    /**
     * R175b sanity: a 2-param function with ONLY ONE
     * caller is still an internal helper (caller just
     * happens to use it once). R175b's
     * {@code inDegree >= 2} gate does NOT match, and the
     * 1-param-only shape gate also fails (size != 1). The
     * R164 finding must fire — exactly the kernel CVE
     * pattern.
     */
    @Test
    void r175bMultiParamOneCallerStillFires() {
        // One caller, 2-param function. R175b should NOT
        // suppress (inDegree=1 < 2, size=2 != 1).
        String src = "typedef struct { int x; } foo_t;\n"
                   + "int helper(foo_t *p, int flags) {\n"
                   + "    return p->x + flags;\n"
                   + "}\n"
                   + "int caller_0(foo_t *p) { return helper(p, 7); }\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "2-param internal helper (1 caller) should still fire; got " + n);
    }
}
