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

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R367: CWE-124/CWE-127 Buffer Underwrite/Underread R49 chain
 * unit tests.
 *
 * <p>The R49 pointer-chain resolution (handle
 * {@code BinaryOp MINUS} in addition to GEP / PLUS) is the
 * prerequisite for firing on the canonical Juliet CWE-124
 * pattern:</p>
 *
 * <pre>{@code
 * char *data;
 * char dataBuffer[100];
 * data = dataBuffer - 8;     // underwrite
 * strcpy(data, source);      // expected to fire (TP)
 * }</pre>
 *
 * <p>The R367 baseline (2026-08-07) shows the engine fires on
 * 0 of the 18 baseline {@code _01-_18} variants and the 4
 * sub-buckets {@code _cpy_/_memcpy_/_memmove_/_ncpy_}, so the
 * chain resolution is silently broken for the
 * declare-allocated + simple-pointer-arith case. These tests
 * document the expected behaviour and pin down the broken
 * layer so a R377 fix has a clear acceptance gate.</p>
 *
 * <p>Same shape for CWE-127 (underread, src-offset fire via
 * R50).</p>
 */
class R367UnderwriteChainTest {

    /**
     * R312: a finding names the <b>detector</b> that produced it, not a
     * weakness token.  The set this test counts is the out-of-bounds
     * checker's path findings - the same set the old "fathom:CWE-121"
     * filter selected - and the producer identifies them without
     * depending on how the finding happens to be named.
     */
    private static final String DETECTOR = "OutOfBounds";

    private static int runAndCountOob(String src) {
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = DefaultCheckerRegistry.outOfBoundsOnly();
        new AnalysisEngine(store, reg, reporter).run();
        int n = 0;
        for (Finding f : reporter.findings()) {
            if (f.kind() == Finding.Kind.SUSPICIOUS_PATH
                    && DETECTOR.equals(f.producerId())) n++;
        }
        return n;
    }

    /**
     * R367 TP candidate 1 — CWE-124 cpy _01 baseline:
     * stack array + offset -8 + strcpy. Should fire (TP).
     * Currently 0 (R367 baseline finding).
     */
    @Test
    void cwe124StackArrayMinus8StrcpyFires() {
        String src = "void bad() {\n"
                   + "    char *data;\n"
                   + "    char dataBuffer[100];\n"
                   + "    data = dataBuffer - 8;\n"
                   + "    char source[100];\n"
                   + "    int i;\n"
                   + "    for (i = 0; i < 99; i++) source[i] = 'A';\n"
                   + "    source[99] = 0;\n"
                   + "    strcpy(data, source);\n"
                   + "}\n";
        int n = runAndCountOob(src);
        assertTrue(n >= 1,
                "CWE-124 cpy _01 (stack array + offset -8 + strcpy) "
                + "should fire at least one CWE_121 finding, got " + n);
    }

    /**
     * R367 TP candidate 2 — CWE-124 cpy _01 baseline with heap
     * allocation (malloc / alloca). Should fire (TP).
     * Currently 0 (R367 baseline finding for `malloc_char_`).
     */
    @Test
    void cwe124MallocMinus8StrcpyFires() {
        String src = "void bad() {\n"
                   + "    char *data;\n"
                   + "    char *dataBuffer = (char *)alloca(100);\n"
                   + "    data = dataBuffer - 8;\n"
                   + "    char source[100];\n"
                   + "    int i;\n"
                   + "    for (i = 0; i < 99; i++) source[i] = 'A';\n"
                   + "    source[99] = 0;\n"
                   + "    strcpy(data, source);\n"
                   + "}\n";
        int n = runAndCountOob(src);
        assertTrue(n >= 1,
                "CWE-124 cpy _01 (heap + offset -8 + strcpy) "
                + "should fire at least one CWE_121 finding, got " + n);
    }

    /**
     * R367 TN control — CWE-124 goodG2B with no offset:
     * `data = dataBuffer; strcpy(data, source);` should NOT fire.
     * Mirrors R43 / R363 memmove pattern.
     */
    @Test
    void cwe124NoOffsetStrcpyDoesNotFire() {
        String src = "void good() {\n"
                   + "    char *data;\n"
                   + "    char dataBuffer[100];\n"
                   + "    data = dataBuffer;\n"
                   + "    char source[100];\n"
                   + "    strcpy(data, source);\n"
                   + "}\n";
        int n = runAndCountOob(src);
        assertTrue(n == 0,
                "CWE-124 goodG2B (no offset + strcpy) "
                + "should NOT fire any CWE_121 finding, got " + n);
    }

    /**
     * R367 TP candidate 3 — CWE-127 cpy _01 (under-read):
     * `data = dataBuffer - 8; strcpy(dest, data);` should fire.
     */
    @Test
    void cwe127StackArrayMinus8StrcpySrcFires() {
        String src = "void bad() {\n"
                   + "    char *data;\n"
                   + "    char dataBuffer[100];\n"
                   + "    data = dataBuffer - 8;\n"
                   + "    int i;\n"
                   + "    for (i = 0; i < 99; i++) data[i] = 'A';\n"
                   + "    data[99] = 0;\n"
                   + "    char dest[200];\n"
                   + "    strcpy(dest, data);\n"
                   + "}\n";
        int n = runAndCountOob(src);
        assertTrue(n >= 1,
                "CWE-127 cpy _01 (under-read source) "
                + "should fire at least one CWE_121 finding, got " + n);
    }

    /**
     * R367 TP candidate 4 — CWE-124 memcpy _01:
     * `data = dataBuffer - 8; memcpy(data, source, 100);` should fire.
     * The memcpy path uses strict `>` (R43), so BAD fires,
     * GOOD (no offset) does not.
     */
    @Test
    void cwe124StackArrayMinus8MemcpyFires() {
        String src = "void bad() {\n"
                   + "    char *data;\n"
                   + "    char dataBuffer[100];\n"
                   + "    data = dataBuffer - 8;\n"
                   + "    char source[100];\n"
                   + "    memcpy(data, source, 100);\n"
                   + "}\n";
        int n = runAndCountOob(src);
        assertTrue(n >= 1,
                "CWE-124 memcpy _01 (stack + offset -8 + memcpy 100) "
                + "should fire at least one CWE_121 finding, got " + n);
    }

    /**
     * R367 TN control — CWE-124 memcpy _01 goodG2B:
     * `data = dataBuffer; memcpy(data, source, 100);` should NOT fire.
     * R43 strict `>` keeps this clean.
     */
    @Test
    void cwe124NoOffsetMemcpyDoesNotFire() {
        String src = "void good() {\n"
                   + "    char *data;\n"
                   + "    char dataBuffer[100];\n"
                   + "    data = dataBuffer;\n"
                   + "    char source[100];\n"
                   + "    memcpy(data, source, 100);\n"
                   + "}\n";
        int n = runAndCountOob(src);
        assertTrue(n == 0,
                "CWE-124 goodG2B memcpy (no offset, size 100 = bound 100) "
                + "should NOT fire any CWE_121 finding, got " + n);
    }
}
