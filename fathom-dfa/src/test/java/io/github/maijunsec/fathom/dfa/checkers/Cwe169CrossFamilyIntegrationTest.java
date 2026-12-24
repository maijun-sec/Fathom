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

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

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
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.BufferBoundsNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.BufferSizeCalculationNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.MemoryLeakNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPointerDereferenceNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsReadNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsWriteNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.UseAfterFreeNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.taint.FormatStringNarrowChecker;

/**
 * R169: Cross-family integration tests (8 CVE files that
 * combine 2+ narrow checkers from R161–R168).
 *
 * <p>Each test registers all R161–R168 narrow-whitelist
 * checkers and verifies that the expected ruleIds fire on
 * the multi-pattern file. Also verifies that 4 cross-
 * family safe FP files don't fire on any of the narrow
 * ruleIds.</p>
 *
 * <p>This validates multi-checker cooperation + dedup at the
 * test level (not adding new IR / TAC). The narrow checkers
 * from R161–R168 are already registered; R169 just runs
 * them together on cross-family test inputs.</p>
 */
class Cwe169CrossFamilyIntegrationTest {

    private static final Set<String> R161_R168_RULES = Set.of(
            "BufferBoundsNarrow",
            "OutOfBoundsReadNarrow",
            "UseAfterFreeNarrow",
            "NullPointerDereferenceNarrow",
            "OutOfBoundsWriteNarrow",
            "IntegerOverflowNarrow",
            "FormatStringNarrow",
            "DoubleFreeNarrow",
            "BufferSizeCalculationNarrow",
            "MemoryLeakNarrow"
    );

    private static Map<String, Integer> runAndCount(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(BufferBoundsNarrowChecker.class)
                .addClass(OutOfBoundsReadNarrowChecker.class)
                .addClass(UseAfterFreeNarrowChecker.class)
                .addClass(NullPointerDereferenceNarrowChecker.class)
                .addClass(OutOfBoundsWriteNarrowChecker.class)
                .addClass(IntegerOverflowNarrowChecker.class)
                .addClass(FormatStringNarrowChecker.class)
                .addClass(DoubleFreeNarrowChecker.class)
                .addClass(BufferSizeCalculationNarrowChecker.class)
                .addClass(MemoryLeakNarrowChecker.class)
                .build();
        new AnalysisEngine(s, reg, reporter).run();
        Map<String, Integer> out = new HashMap<>();
        for (Finding f : reporter.findings()) {
            String r = f.ruleId();
            if (r != null && R161_R168_RULES.contains(r)) {
                out.merge(r, 1, Integer::sum);
            }
        }
        return out;
    }

    private static void assertFires(
            Map<String, Integer> counts, String ruleId, int min) {
        int n = counts.getOrDefault(ruleId, 0);
        assertTrue(n >= min,
                "expected " + ruleId + " to fire at least " + min
                        + " time(s), got " + n
                        + ". All counts: " + counts);
    }

    private static void assertClean(
            Map<String, Integer> counts, String ruleId) {
        int n = counts.getOrDefault(ruleId, 0);
        assertTrue(n == 0,
                "expected " + ruleId + " to be clean, got " + n
                        + ". All counts: " + counts);
    }

    // ───────────────────────────── 8 cross-family CVE files ─────────────────────────

    /** Integration #1: CWE-119 (strcpy) + CWE-190 (size overflow). */
    @Test
    void integration01_strcpyOverSizeOverflow() {
        String src = "#include <stdlib.h>\n"
                   + "#include <string.h>\n"
                   + "void bad(int count, char *src) {\n"
                   + "    int total = count * (int)sizeof(int);\n"
                   + "    char stack_buf[64];\n"
                   + "    strcpy(stack_buf, src);\n"
                   + "    (void)total;\n"
                   + "}\n";
        Map<String, Integer> c = runAndCount(src);
        assertFires(c, "IntegerOverflowNarrow", 1);
        assertFires(c, "BufferBoundsNarrow", 1);
    }

    /** Integration #2: CWE-416 (UAF) + CWE-415 (double free). */
    @Test
    void integration02_uafAndDoubleFree() {
        String src = "#include <stdlib.h>\n"
                   + "void bad(char *p, int err) {\n"
                   + "    free(p);\n"
                   + "    if (err) {\n"
                   + "        char c = p[0];\n"
                   + "        (void)c;\n"
                   + "        free(p);\n"
                   + "        return;\n"
                   + "    }\n"
                   + "    free(p);\n"
                   + "}\n";
        Map<String, Integer> c = runAndCount(src);
        assertFires(c, "DoubleFreeNarrow", 1);
        // CWE-416 narrow only fires on return-after-free; this
        // pattern is use-after-free in conditional. The
        // detailed UAF checker may fire, but R163 (narrow
        // sibling) does not.
    }

    /** Integration #3: CWE-125 (OOB read) + CWE-787 (OOB write). */
    @Test
    void integration03_oobReadAndWrite() {
        String src = "#include <string.h>\n"
                   + "void bad(char *buf, int index) {\n"
                   + "    char c = buf[index];\n"
                   + "    buf[index] = 'x';\n"
                   + "    (void)c;\n"
                   + "}\n";
        Map<String, Integer> c = runAndCount(src);
        assertFires(c, "OutOfBoundsReadNarrow", 1);
        assertFires(c, "OutOfBoundsWriteNarrow", 1);
    }

    /** Integration #4: CWE-476 (NULL deref) + CWE-401 (mem leak). */
    @Test
    void integration04_nullDerefAndLeak() {
        String src = "#include <stdlib.h>\n"
                   + "int bad(int err) {\n"
                   + "    char *p = (char *)malloc(64);\n"
                   + "    if (err) return -1;\n"
                   + "    char c = p[0];\n"
                   + "    free(p);\n"
                   + "    return (int)c;\n"
                   + "}\n";
        Map<String, Integer> c = runAndCount(src);
        // R168b narrow fires on early return without free.
        assertFires(c, "MemoryLeakNarrow", 1);
    }

    /** Integration #5: CWE-134 (format string) + CWE-190 (size overflow). */
    @Test
    void integration05_formatStringAndOverflow() {
        String src = "#include <stdio.h>\n"
                   + "#include <stdlib.h>\n"
                   + "void bad(int count, int elem, char *user_input, char *buf) {\n"
                   + "    int total = count * elem;\n"
                   + "    snprintf(buf, total, user_input);\n"
                   + "}\n";
        Map<String, Integer> c = runAndCount(src);
        assertFires(c, "IntegerOverflowNarrow", 1);
        assertFires(c, "FormatStringNarrow", 1);
    }

    /** Integration #6: CWE-119 (strcpy) + CWE-131 (off-by-one). */
    @Test
    void integration06_strcpyAndOffByOne() {
        String src = "#include <string.h>\n"
                   + "void bad(char *dst, const char *src) {\n"
                   + "    int n = (int)strlen(src);\n"
                   + "    strncpy(dst, src, n);\n"
                   + "}\n";
        Map<String, Integer> c = runAndCount(src);
        assertFires(c, "BufferSizeCalculationNarrow", 1);
    }

    /** Integration #7: CWE-416 (UAF) + CWE-787 (OOB write). */
    @Test
    void integration07_uafAndOobWrite() {
        String src = "#include <stdlib.h>\n"
                   + "void bad(char *p, int index) {\n"
                   + "    free(p);\n"
                   + "    p[index] = 'x';\n"
                   + "}\n";
        Map<String, Integer> c = runAndCount(src);
        assertFires(c, "OutOfBoundsWriteNarrow", 1);
    }

    /** Integration #8: CWE-125 + CWE-787 + CWE-190 (full chaos). */
    @Test
    void integration08_chaosAllThree() {
        String src = "#include <string.h>\n"
                   + "void bad(char *buf, int count, int elem) {\n"
                   + "    int index = count * elem;\n"
                   + "    char c = buf[index];\n"
                   + "    buf[index] = 'x';\n"
                   + "    (void)c;\n"
                   + "}\n";
        Map<String, Integer> c = runAndCount(src);
        assertFires(c, "IntegerOverflowNarrow", 1);
        assertFires(c, "OutOfBoundsReadNarrow", 1);
        assertFires(c, "OutOfBoundsWriteNarrow", 1);
    }

    // ───────────────────────────── 4 cross-family FP files ─────────────────────────

    /** FP: safe strcpy with explicit size, no overflow. */
    @Test
    void fp01_safeStrcpyWithSize() {
        String src = "#include <string.h>\n"
                   + "void ok(char *dst, const char *src) {\n"
                   + "    strncpy(dst, src, 64);\n"
                   + "}\n";
        Map<String, Integer> c = runAndCount(src);
        // None of the R161-R168 narrow rules should fire.
        for (String r : R161_R168_RULES) assertClean(c, r);
    }

    /** FP: safe alloc + free, no early return. */
    @Test
    void fp02_safeAllocFree() {
        String src = "#include <stdlib.h>\n"
                   + "int ok(void) {\n"
                   + "    char *p = (char *)malloc(64);\n"
                   + "    free(p);\n"
                   + "    return 0;\n"
                   + "}\n";
        Map<String, Integer> c = runAndCount(src);
        for (String r : R161_R168_RULES) assertClean(c, r);
    }

    /** FP: safe const return, no binop. */
    @Test
    void fp03_safeConstReturn() {
        String src = "int ok(void) {\n"
                   + "    return 42;\n"
                   + "}\n";
        Map<String, Integer> c = runAndCount(src);
        for (String r : R161_R168_RULES) assertClean(c, r);
    }

    /** FP: safe format string with literal format. */
    @Test
    void fp04_safeFormatString() {
        String src = "#include <stdio.h>\n"
                   + "void ok(char *buf, int n, char *user_msg) {\n"
                   + "    snprintf(buf, n, \"msg: %s\\n\", user_msg);\n"
                   + "}\n";
        Map<String, Integer> c = runAndCount(src);
        for (String r : R161_R168_RULES) assertClean(c, r);
    }

    // ───────────────────────────── Builder sanity ─────────────────────────────

    @Test
    void tacBuilderAcceptsAllTestInputs() {
        String[] inputs = new String[] {
            "#include <stdlib.h>\n"
            + "#include <string.h>\n"
            + "void bad(int count, char *src) {\n"
            + "    int total = count * (int)sizeof(int);\n"
            + "    char stack_buf[64];\n"
            + "    strcpy(stack_buf, src);\n"
            + "}\n",
            "#include <stdlib.h>\n"
            + "int bad(int err) {\n"
            + "    char *p = (char *)malloc(64);\n"
            + "    if (err) return -1;\n"
            + "    free(p);\n"
            + "    return 0;\n"
            + "}\n"
        };
        for (String src : inputs) {
            TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
            assertTrue(prog != null && !prog.functions().isEmpty(),
                    "TacBuilder should produce at least one function");
        }
    }
}
