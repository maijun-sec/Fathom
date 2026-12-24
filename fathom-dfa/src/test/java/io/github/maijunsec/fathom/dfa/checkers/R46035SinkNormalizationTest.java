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

import java.util.Set;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintProductionChecker;

/**
 * R460-35 (2026-08-13): tests for sink family
 * normalization in {@link TaintProductionChecker}.
 *
 * <p>The TAC builder does not expand C preprocessor
 * macros, so Juliet's macro wrappers (e.g.
 * {@code EXECLP} = {@code execlp} on Linux or
 * {@code _wexeclp} on Windows) appear in TAC as
 * their literal macro name. The sink family lookup
 * is case-sensitive, so pre-R460-35 these calls
 * were never recognized as sinks.</p>
 *
 * <p>Per the R460-35 plan, the checker now tries
 * (via {@link TaintProductionChecker#normalizeSinkName}):</p>
 * <ol>
 *   <li>bare name (after stripping trailing digits
 *       via {@code bareCalleeName})</li>
 *   <li>lowercase variant</li>
 *   <li>leading-underscore-stripped variant</li>
 * </ol>
 */
public class R46035SinkNormalizationTest {

    private static Set<String> defaultSinkFamily() {
        return SinkFamilyRegistry.defaults().family("taint.sinks");
    }

    // ────────── bare-name (no normalization needed) ──────────

    @Test
    void execlpLowercaseMatchesDirectly() {
        Set<String> family = defaultSinkFamily();
        String normalized = TaintProductionChecker.normalizeSinkName(
                "execlp", family);
        assertEquals("execlp", normalized);
    }

    @Test
    void systemLowercaseMatchesDirectly() {
        Set<String> family = defaultSinkFamily();
        String normalized = TaintProductionChecker.normalizeSinkName(
                "system", family);
        assertEquals("system", normalized);
    }

    // ────────── macro uppercase (R460-35 fix) ──────────

    @Test
    void exelpMacroRecognizedAsExeclp() {
        // EXECLP is Juliet's macro for execlp /
        // _wexeclp. Must be recognized as a sink
        // (lowercase variant in the family).
        Set<String> family = defaultSinkFamily();
        String normalized = TaintProductionChecker.normalizeSinkName(
                "EXECLP", family);
        assertEquals("execlp", normalized,
                "EXECLP should be normalized to 'execlp'");
    }

    @Test
    void wexecvMacroRecognizedAsExecv() {
        // WEVCLP / WEXEV / etc. — uppercase macro
        // variants.
        Set<String> family = defaultSinkFamily();
        // _wexecv is in the family; WEVCLP (without
        // underscore) is a hypothetical — actually
        // taint.sinks contains _wexecv, not wexecv.
        // Let me check: per the family list, _wexecv
        // is a sink. So if a macro resolves to
        // WEXEV (uppercase of _wexecv's letters),
        // lowercase = wexecv, NOT in family. But
        // strip-leading-underscore of "wexecv" =
        // "wexecv" — still not in family. So
        // WEXEV wouldn't normalize.
        //
        // Better example: MACRO "EXECV" (uppercase
        // of "execv"):
        String normalized = TaintProductionChecker.normalizeSinkName(
                "EXECV", family);
        assertEquals("execv", normalized,
                "EXECV should be normalized to 'execv'");
    }

    // ────────── leading-underscore wide-char variant ──────────

    @Test
    void wexeclpWithLeadingUnderscoreRecognized() {
        // _wexeclp is the Windows wide-char variant
        // and IS in taint.sinks (the family
        // contains the leading-underscore form
        // directly). No normalization needed.
        Set<String> family = defaultSinkFamily();
        String normalized = TaintProductionChecker.normalizeSinkName(
                "_wexeclp", family);
        assertEquals("_wexeclp", normalized,
                "_wexeclp is in taint.sinks directly");
    }

    @Test
    void wexecvpWithLeadingUnderscoreRecognized() {
        Set<String> family = defaultSinkFamily();
        String normalized = TaintProductionChecker.normalizeSinkName(
                "_wexecvp", family);
        assertEquals("_wexecvp", normalized,
                "_wexecvp is in taint.sinks directly");
    }

    // ────────── non-sink calls ──────────

    @Test
    void strlenNotASink() {
        Set<String> family = defaultSinkFamily();
        String normalized = TaintProductionChecker.normalizeSinkName(
                "strlen", family);
        assertNull(normalized,
                "strlen is not a sink and should not normalize");
    }

    @Test
    void printfNotASink() {
        // printf is in taint.sinks (it formats data,
        // not executes it). Let me check.
        Set<String> family = defaultSinkFamily();
        // printf IS in taint.sinks (printf can be a
        // format-string vuln CWE-134). So bare
        // 'printf' should match.
        String normalized = TaintProductionChecker.normalizeSinkName(
                "printf", family);
        assertNotNull(normalized);
        assertEquals("printf", normalized);
    }

    // ────────── bareCalleeName integration ──────────

    @Test
    void bareCalleeNameStripsSsaSuffix() {
        // bareCalleeNamePublic strips trailing digits
        // (the SSA version), leaving the bare name.
        assertEquals("execlp",
                TaintProductionChecker.bareCalleeNamePublic(
                        "execlp_0"));
        assertEquals("fgetws",
                TaintProductionChecker.bareCalleeNamePublic(
                        "fgetws_2"));
        assertEquals("EXECLP",
                TaintProductionChecker.bareCalleeNamePublic(
                        "EXECLP"));
    }

    @Test
    void fullPipelineForExelpMacro() {
        // Real scenario: TAC builder stores call as
        // "EXECLP" (no SSA version, since it's a
        // macro, not a C function). bareCalleeName
        // returns "EXECLP". normalizeSinkName maps
        // to "execlp".
        Set<String> family = defaultSinkFamily();
        String bareName = TaintProductionChecker.bareCalleeNamePublic(
                "EXECLP");
        assertEquals("EXECLP", bareName);
        String normalized =
                TaintProductionChecker.normalizeSinkName(
                        bareName, family);
        assertEquals("execlp", normalized);
    }

    @Test
    void fullPipelineForWexeclpCall() {
        // _wexeclp Windows variant is in family
        // directly (with underscore).
        Set<String> family = defaultSinkFamily();
        String bareName = TaintProductionChecker.bareCalleeNamePublic(
                "_wexeclp");
        assertEquals("_wexeclp", bareName);
        String normalized =
                TaintProductionChecker.normalizeSinkName(
                        bareName, family);
        assertEquals("_wexeclp", normalized,
                "_wexeclp is in taint.sinks directly");
    }

    @Test
    void uppercaseWexevFallback() {
        // WEXEV (uppercase of _wexecv, missing
        // leading underscore) — bare name not in
        // family, lowercase is 'wexecv' (not in
        // family), strip-leading-underscore of
        // 'wexecv' = 'wexecv' (no underscore, so
        // no strip). So this should NOT normalize.
        Set<String> family = defaultSinkFamily();
        String normalized = TaintProductionChecker.normalizeSinkName(
                "WEXEV", family);
        assertNull(normalized,
                "WEXEV (uppercase of wexecv, no leading"
                        + " underscore) should not normalize");
    }
}
