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
package io.github.maijunsec.fathom.dfa.checkers.taint;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * R90-4: pin the cross-domain strict-mode filter contract.
 *
 * <p>The filter is opt-in via the
 * {@code -Dio.github.maijunsec.fathom.dfa.strictMode=true} system property
 * (or {@link TaintChecker#setStrictModeForTest(boolean)} for
 * tests). When strict mode is on, a finding whose source
 * TaintDomain is a single non-STRING domain (NUMERIC or
 * POINTER) and whose sink expects a different domain is
 * suppressed. MIXED and UNKNOWN source domains are kept
 * (they could carry string content); same-domain flows are
 * kept (high confidence).</p>
 *
 * <p>This test only exercises the static
 * {@link TaintChecker#shouldSuppressForStrictMode} helper.
 * End-to-end coverage of the postPass emission path is a
 * future round; the unit-level pinning is enough to lock the
 * cross-domain decision matrix.</p>
 */
class R90StrictModeTest {

    @AfterEach
    void clearStrictMode() {
        TaintChecker.setStrictModeForTest(false);
    }

    // ────────────────────── Default (strict mode off) ──────────────────────

    @Test
    void strictModeOffNeverSuppresses() {
        TaintChecker.setStrictModeForTest(false);
        assertFalse(TaintChecker.shouldSuppressForStrictMode(
                TaintChecker.TaintDomain.NUMERIC,
                TaintChecker.TaintDomain.STRING),
                "strict mode off: never suppress");
        assertFalse(TaintChecker.shouldSuppressForStrictMode(
                TaintChecker.TaintDomain.POINTER,
                TaintChecker.TaintDomain.STRING),
                "strict mode off: never suppress");
        assertFalse(TaintChecker.shouldSuppressForStrictMode(
                TaintChecker.TaintDomain.MIXED,
                TaintChecker.TaintDomain.STRING),
                "strict mode off: never suppress");
        assertFalse(TaintChecker.shouldSuppressForStrictMode(
                TaintChecker.TaintDomain.STRING,
                TaintChecker.TaintDomain.STRING),
                "strict mode off: never suppress (same domain kept)");
    }

    // ────────────────────── Strict mode on ──────────────────────

    @Test
    void strictModeOnSuppressesNumericSourceToStringSink() {
        TaintChecker.setStrictModeForTest(true);
        assertTrue(TaintChecker.shouldSuppressForStrictMode(
                TaintChecker.TaintDomain.NUMERIC,
                TaintChecker.TaintDomain.STRING),
                "NUMERIC source + STRING sink = cross-domain = suppress");
    }

    @Test
    void strictModeOnSuppressesPointerSourceToStringSink() {
        TaintChecker.setStrictModeForTest(true);
        assertTrue(TaintChecker.shouldSuppressForStrictMode(
                TaintChecker.TaintDomain.POINTER,
                TaintChecker.TaintDomain.STRING),
                "POINTER source + STRING sink = cross-domain = suppress");
    }

    @Test
    void strictModeOnKeepsStringSourceToStringSink() {
        TaintChecker.setStrictModeForTest(true);
        assertFalse(TaintChecker.shouldSuppressForStrictMode(
                TaintChecker.TaintDomain.STRING,
                TaintChecker.TaintDomain.STRING),
                "STRING source + STRING sink = same domain = keep");
    }

    @Test
    void strictModeOnKeepsMixedSource() {
        TaintChecker.setStrictModeForTest(true);
        assertFalse(TaintChecker.shouldSuppressForStrictMode(
                TaintChecker.TaintDomain.MIXED,
                TaintChecker.TaintDomain.STRING),
                "MIXED source = keep (could carry string content)");
    }

    @Test
    void strictModeOnKeepsUnknownSource() {
        TaintChecker.setStrictModeForTest(true);
        assertFalse(TaintChecker.shouldSuppressForStrictMode(
                TaintChecker.TaintDomain.UNKNOWN,
                TaintChecker.TaintDomain.STRING),
                "UNKNOWN source = keep (no info to suppress on)");
    }

    @Test
    void strictModeOnKeepsNulls() {
        TaintChecker.setStrictModeForTest(true);
        assertFalse(TaintChecker.shouldSuppressForStrictMode(
                null, TaintChecker.TaintDomain.STRING),
                "null source = keep (defensive)");
        assertFalse(TaintChecker.shouldSuppressForStrictMode(
                TaintChecker.TaintDomain.NUMERIC, null),
                "null sink = keep (defensive)");
    }

    // ────────────────────── classifySinkDomain ──────────────────────

    @Test
    void classifySinkDomainCoversKnownStringSinks() {
        assertEquals(TaintChecker.TaintDomain.STRING,
                TaintChecker.classifySinkDomain("system"));
        assertEquals(TaintChecker.TaintDomain.STRING,
                TaintChecker.classifySinkDomain("popen"));
        assertEquals(TaintChecker.TaintDomain.STRING,
                TaintChecker.classifySinkDomain("execv"));
        assertEquals(TaintChecker.TaintDomain.STRING,
                TaintChecker.classifySinkDomain("execlp"));
        assertEquals(TaintChecker.TaintDomain.STRING,
                TaintChecker.classifySinkDomain("printf"));
        assertEquals(TaintChecker.TaintDomain.STRING,
                TaintChecker.classifySinkDomain("fprintf"));
        assertEquals(TaintChecker.TaintDomain.STRING,
                TaintChecker.classifySinkDomain("sprintf"));
        assertEquals(TaintChecker.TaintDomain.STRING,
                TaintChecker.classifySinkDomain("snprintf"));
        assertEquals(TaintChecker.TaintDomain.STRING,
                TaintChecker.classifySinkDomain("syslog"));
    }

    @Test
    void classifySinkDomainCaseInsensitive() {
        assertEquals(TaintChecker.TaintDomain.STRING,
                TaintChecker.classifySinkDomain("SYSTEM"));
        assertEquals(TaintChecker.TaintDomain.STRING,
                TaintChecker.classifySinkDomain("Printf"));
    }

    @Test
    void classifySinkDomainUnknownForUnrecognizedNames() {
        assertEquals(TaintChecker.TaintDomain.UNKNOWN,
                TaintChecker.classifySinkDomain("foo"));
        assertEquals(TaintChecker.TaintDomain.UNKNOWN,
                TaintChecker.classifySinkDomain(null));
    }
}
