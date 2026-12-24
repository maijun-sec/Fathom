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
 * R162: CWE-125 (Out-of-bounds read) narrow-whitelist checker.
 *
 * <p>Two patterns:
 * <ol>
 *   <li><b>Pattern A</b> — array read with attacker-controlled index
 *       (no same-block constant fold, no same-block bounds guard,
 *       no for-loop induction).</li>
 *   <li><b>Pattern B</b> — array write with attacker-controlled index
 *       (same suppression rules).</li>
 * </ol>
 *
 * <p>False-positive suppression (R162 hard requirement):
 * <ul>
 *   <li><b>S1</b> — same-block constant fold of the index.</li>
 *   <li><b>S2</b> — same-block path-condition bounds guard (Branch on
 *       {@code idx LT/LE N} where N is a literal).</li>
 *   <li><b>S3</b> — for-loop induction (Assign {@code idx = idx + k}
 *       in same block, terminator Branch bounds it).</li>
 *   <li><b>S4</b> — cross-block guards do NOT suppress (conservative
 *       over-fire; R166 candidate).</li>
 * </ul>
 */
class OutOfBoundsReadNarrowCheckerTest {

    private static final String RULE = "OutOfBoundsReadNarrow";

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        return s;
    }

    private static int runAndCount(String src) {
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(OutOfBoundsReadNarrowChecker.class)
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
                .addClass(OutOfBoundsReadNarrowChecker.class)
                .build();
        assertEquals(1, r.size());
        Checker c = r.checkers().get(0);
        assertEquals("OutOfBoundsReadNarrow", c.id());
        assertEquals(Finding.Severity.HIGH, c.defaultSeverity());
    }

    // ───────────────────────────── TP cases (must fire) ─────────────────────────────

    /**
     * Pattern A: array read with param (attacker-controlled) index, no guard.
     */
    @Test
    void patternAFiresOnUnboundedArrayRead() {
        String src = "int bad(unsigned char *buf, int index) {\n"
                   + "    return buf[index];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one CWE_125 finding for unbounded array "
                + "read with param index, got " + n);
    }

    /**
     * Pattern B: array write with param (attacker-controlled) index, no guard.
     */
    @Test
    void patternBFiresOnUnboundedArrayWrite() {
        String src = "void bad(unsigned char *buf, int index, unsigned char v) {\n"
                   + "    buf[index] = v;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one CWE_125 finding for unbounded array "
                + "write with param index, got " + n);
    }

    /**
     * Pattern A on GEP form: Fathom TAC lowers {@code buf[i]} to
     * {@code gep t = gep buf, i} + {@code load t}. Should still fire.
     */
    @Test
    void patternAFiresOnGepFormArrayRead() {
        String src = "int bad(unsigned char *buf, int index) {\n"
                   + "    return buf[index];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1, "expected CWE_125 fire on GEP-form read, got " + n);
    }

    // ───────────────────────────── FP cases (must NOT fire) ─────────────────────────

    /**
     * FP-S1: constant literal index — definitely safe.
     */
    @Test
    void suppressesConstantLiteralIndex() {
        String src = "int ok(unsigned char *buf) {\n"
                   + "    return buf[3];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_125 findings for constant index, got " + n);
    }

    /**
     * FP-S1: same-block constant assignment to a local.
     */
    @Test
    void suppressesSameBlockConstantAssignment() {
        String src = "int ok(unsigned char *buf) {\n"
                   + "    int idx = 7;\n"
                   + "    return buf[idx];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_125 findings for same-block constant "
                + "assignment, got " + n);
    }

    /**
     * FP-S2: same-block bounds guard {@code if (i < 10) arr[i]}.
     */
    @Test
    void suppressesSameBlockBoundsGuard() {
        String src = "int ok(unsigned char *buf, int i) {\n"
                   + "    if (i < 10) {\n"
                   + "        return buf[i];\n"
                   + "    }\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_125 findings for same-block bounds guard, "
                + "got " + n);
    }

    /**
     * FP-S3: canonical C for-loop {@code for (i=0; i<10; i++) arr[i]}.
     */
    @Test
    void suppressesForLoopInduction() {
        String src = "int sum(unsigned char *buf) {\n"
                   + "    int s = 0;\n"
                   + "    for (int i = 0; i < 10; i++) {\n"
                   + "        s += buf[i];\n"
                   + "    }\n"
                   + "    return s;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_125 findings for canonical for-loop, got " + n);
    }

    /**
     * FP-S2 alt: {@code if (i <= N-1) arr[i]} where N-1 is a const-folded
     * constant.
     */
    @Test
    void suppressesLeGuardWithConstant() {
        String src = "int ok(unsigned char *buf, int i) {\n"
                   + "    if (i <= 9) {\n"
                   + "        return buf[i];\n"
                   + "    }\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_125 findings for if (i <= 9) guard, got " + n);
    }

    /**
     * Regression guard: trivial function must not fire.
     */
    @Test
    void noFireForTrivialFunction() {
        String src = "int ok(int x) {\n"
                   + "    int y = x + 1;\n"
                   + "    return y;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_125 findings for trivial function, got " + n);
    }

    // ───────────────────────────── 7 CVE integration tests ─────────────────────────

    /** CVE-2024-22004: linux non-secure OS - TA memory access. */
    @Test
    void cve2024_22004Fires() {
        String src = "#include <string.h>\n"
                   + "#define TA_BUF_SIZE 64\n"
                   + "int read_ta_buffer(const char *input, int user_len) {\n"
                   + "    char ta_buf[TA_BUF_SIZE];\n"
                   + "    memset(ta_buf, 0, sizeof(ta_buf));\n"
                   + "    return (unsigned char)ta_buf[user_len];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_125 fire for CVE-2024-22004 TA pattern, got " + n);
    }

    /** CVE-2025-55086: NetXDuo DHCPV6 client. */
    @Test
    void cve2025_55086Fires() {
        String src = "#include <string.h>\n"
                   + "#define DUID_MAX 256\n"
                   + "int extract_duid(const unsigned char *pkt, int duid_len) {\n"
                   + "    unsigned char duid_buf[DUID_MAX];\n"
                   + "    memset(duid_buf, 0, sizeof(duid_buf));\n"
                   + "    memcpy(duid_buf, pkt, DUID_MAX);\n"
                   + "    return (int)duid_buf[duid_len];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_125 fire for CVE-2025-55086 DHCPV6 pattern, "
                + "got " + n);
    }

    /** CVE-2025-38139: linux kernel netfs write-retry iterator. */
    @Test
    void cve2025_38139Fires() {
        String src = "#include <string.h>\n"
                   + "#define NETFS_BUF 128\n"
                   + "int netfs_write_retry(unsigned char *data, int offset) {\n"
                   + "    unsigned char buf[NETFS_BUF];\n"
                   + "    memset(buf, 0, sizeof(buf));\n"
                   + "    buf[offset] = data[0];\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_125 fire for CVE-2025-38139 netfs pattern, "
                + "got " + n);
    }

    /** CVE-2025-37879: linux kernel 9p/net. */
    @Test
    void cve2025_37879Fires() {
        String src = "#include <string.h>\n"
                   + "#define P9_REPLY_MAX 32\n"
                   + "int p9_client_read(const unsigned char *reply, int reply_size) {\n"
                   + "    unsigned char stack_buf[P9_REPLY_MAX];\n"
                   + "    memcpy(stack_buf, reply, P9_REPLY_MAX);\n"
                   + "    return (int)stack_buf[reply_size];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_125 fire for CVE-2025-37879 9p pattern, "
                + "got " + n);
    }

    /** CVE-2025-29913: CryptoLib CCSDS SDLS-EP. */
    @Test
    void cve2025_29913Fires() {
        String src = "#include <string.h>\n"
                   + "#define SDLS_FRAME_MAX 256\n"
                   + "int sdls_parse(const unsigned char *frame, int frame_len) {\n"
                   + "    unsigned char sdls_buf[SDLS_FRAME_MAX];\n"
                   + "    memcpy(sdls_buf, frame, SDLS_FRAME_MAX);\n"
                   + "    return (int)sdls_buf[frame_len];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_125 fire for CVE-2025-29913 SDLS pattern, "
                + "got " + n);
    }

    /** CVE-2024-54506: macOS Sequoia 15.2. */
    @Test
    void cve2024_54506Fires() {
        String src = "#include <string.h>\n"
                   + "#define MACOS_BUF 64\n"
                   + "int macos_handle_msg(const unsigned char *msg, int idx) {\n"
                   + "    unsigned char sys_buf[MACOS_BUF];\n"
                   + "    memset(sys_buf, 0, sizeof(sys_buf));\n"
                   + "    return (int)sys_buf[idx];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_125 fire for CVE-2024-54506 macOS pattern, "
                + "got " + n);
    }

    /** CVE-2017-17772: 802.11 frames. */
    @Test
    void cve2017_17772Fires() {
        String src = "#include <string.h>\n"
                   + "#define DOT11_FRAME_MAX 512\n"
                   + "int dot11_process(const unsigned char *frame, int elem_len) {\n"
                   + "    unsigned char ies[DOT11_FRAME_MAX];\n"
                   + "    memcpy(ies, frame, DOT11_FRAME_MAX);\n"
                   + "    return (int)ies[elem_len];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_125 fire for CVE-2017-17772 802.11 pattern, "
                + "got " + n);
    }

    // ───────────────────────────── Builder sanity ─────────────────────────────

    @Test
    void tacBuilderAcceptsAllTestInputs() {
        String[] inputs = new String[] {
            "int bad(unsigned char *buf, int index) {\n"
            + "    return buf[index];\n"
            + "}\n",
            "#include <string.h>\n"
            + "int bad(unsigned char *buf, int index, unsigned char v) {\n"
            + "    buf[index] = v;\n"
            + "    return 0;\n"
            + "}\n"
        };
        for (String src : inputs) {
            TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
            assertTrue(prog != null && !prog.functions().isEmpty(),
                    "TacBuilder should produce at least one function");
        }
    }

    // ───────────────────────────── R210: Alloca size lookup ─────────────────────────

    /**
     * R210 (TP-fix): a constant-folded index that exceeds the
     * array's Alloca size MUST fire. Pre-R210, S1 was an
     * unconditional constant-fold suppression that over-suppressed
     * this case (false negative). R210 adds S1.5: lookup the
     * Alloca's {@code allocatedType} length, and only suppress
     * when the constant is provably in-bounds.
     *
     * <p>Note: the test routes the constant through a local
     * variable so the IR has a TacVar to fold (S0 short-circuits
     * direct TacConst indices, which the pre-R210 path never
     * saw).</p>
     */
    @Test
    void r210_constFoldedIndexExceedingAllocaSizeFires() {
        String src = "int bad(void) {\n"
                   + "    char local[16];\n"
                   + "    int idx = 100;\n"
                   + "    return local[idx];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one CWE_125 finding for local[100] vs local[16], got " + n);
    }

    /**
     * R210 (FP-keep): a constant-folded index that is
     * provably in-bounds should still be suppressed by S1.5.
     */
    @Test
    void r210_constFoldedIndexInBoundsSuppressed() {
        String src = "int ok(void) {\n"
                   + "    char local[16];\n"
                   + "    int idx = 3;\n"
                   + "    return local[idx];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_125 findings for local[3] vs local[16] (in-bounds), got " + n);
    }

    /**
     * R210 (FP-keep): a pointer parameter (unknown size) with
     * a constant index falls through to the original S1
     * (suppress). The function parameter has no Alloca in
     * scope, so {@code lookupAllocaArraySize} returns null and
     * the broad S1 still suppresses — preserving the
     * pre-R210 behavior for this common case.
     */
    @Test
    void r210_unknownAllocaSizeFallsBackToS1() {
        String src = "int ok(unsigned char *buf) {\n"
                   + "    int idx = 3;\n"
                   + "    return buf[idx];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_125 findings for param[3] (no Alloca, S1 fallback), got " + n);
    }

    /**
     * R210 (FP-keep): the boundary case (N == M) is OOB and
     * fires (per CWE-119). S1.5 only suppresses when
     * {@code 0 <= N < M}; the equality case is excluded.
     */
    @Test
    void r210_constIndexEqualToAllocaSizeFires() {
        String src = "int bad(void) {\n"
                   + "    char local[16];\n"
                   + "    int idx = 16;\n"
                   + "    return local[idx];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one CWE_125 finding for local[16] vs local[16] "
                        + "(boundary OOB per CWE-119), got " + n);
    }
}
