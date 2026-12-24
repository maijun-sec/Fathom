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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.analyze.ReverseTaintWalker;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * R267 gate: the three seams the variadic-forwarder and
 * write-through-reference work rests on.
 *
 * <ol>
 *   <li><b>Format position.</b> The callee name reaches the sink
 *       logic with its leading underscore already removed, so the
 *       Windows CRT spellings have to be recognized in their
 *       stripped form. Before this, {@code _vsnwprintf} matched
 *       neither the sink list nor the format-position list: a
 *       variadic forwarder whose sink uses a literal format string
 *       was reported as a format-string exposure.</li>
 *   <li><b>Exposure chain.</b> The summary records the function the
 *       value flows <em>into</em>, one level down - which is not
 *       necessarily a sink. The chain has to be walked down to the
 *       sink it finally reaches; a chain that dead-ends never
 *       reaches a sink and must not be reported.</li>
 *   <li><b>Write through a reference parameter.</b> The reverse
 *       taint walker has to see that a callee filled the caller's
 *       variable with tainted bytes - the C++ reference-parameter
 *       pattern the Juliet "62" flow variants use.</li>
 * </ol>
 */
@DisplayName("R267: format position, exposure chain, write-through reference")
class R267FormatPositionAndExposureChainTest {

    /** The sink family the chain resolution is measured against. */
    private static final Set<String> SINKS = Set.of(
            "printf", "fprintf", "vfprintf", "vsnprintf", "vsnwprintf",
            "sprintf", "snprintf", "execlp", "system");

    private Map<String, TacFunction> programFunctions;

    @BeforeEach
    void setUp() {
        programFunctions = new HashMap<>();
        ReverseTaintWalker.setCalleeResolver(name -> programFunctions.get(name));
    }

    @AfterEach
    void tearDown() {
        ReverseTaintWalker.setCalleeResolver(null);
    }

    // ─────────────────────── 1. format position ───────────────────────

    @Test
    @DisplayName("the stripped Windows CRT spellings are format sinks")
    void strippedCrtSpellingsAreFormatSinks() {
        // The snprintf family takes (buf, size, format, ...).
        for (String name : List.of("vsnwprintf", "vsnprintf", "wvsnprintf",
                                   "snwprintf_l", "vswprintf_l",
                                   "vsnwprintf_l")) {
            assertTrue(TaintChecker.isFormatFamilySink(name),
                    name + " should be recognized as a format sink");
            assertEquals(2, TaintChecker.formatArgPosition(name),
                    name + " takes its format string at argument 2");
        }
        // The printf family takes (format, ...).
        for (String name : List.of("wprintf_l")) {
            assertTrue(TaintChecker.isFormatFamilySink(name),
                    name + " should be recognized as a format sink");
            assertEquals(0, TaintChecker.formatArgPosition(name),
                    name + " takes its format string at argument 0");
        }
    }

    @Test
    @DisplayName("the format position of the other families is unchanged")
    void otherFormatFamiliesKeepTheirPosition() {
        assertEquals(0, TaintChecker.formatArgPosition("printf"));
        assertEquals(0, TaintChecker.formatArgPosition("wprintf"));
        assertEquals(1, TaintChecker.formatArgPosition("fprintf"));
        assertEquals(1, TaintChecker.formatArgPosition("vfprintf"));
        assertEquals(1, TaintChecker.formatArgPosition("sprintf"));
        assertEquals(2, TaintChecker.formatArgPosition("snprintf"));
        assertEquals(-1, TaintChecker.formatArgPosition("system"));
        assertFalse(TaintChecker.isFormatFamilySink("system"));
    }

    @Test
    @DisplayName("the wide and sized variants take their format string where the signature says")
    void wideAndSizedVariantsUseTheSignaturePosition() {
        // These four were the reason a whole set of true positives
        // disappeared. Each of them takes arguments before the
        // format string, so the old table pointed at the wrong slot:
        // the FILE* handle for vfwprintf, the size for swprintf /
        // vswprintf / wprintf_s. A slot that never traces back to a
        // formal parameter means the exposure for the real sink is
        // never registered - the finding then survives only through
        // some other pseudo-exposure in the same list.
        //
        //   vfwprintf(FILE *stream, const wchar_t *format, va_list arg)
        //   swprintf(wchar_t *buf, size_t n, const wchar_t *format, ...)
        //   vswprintf(wchar_t *buf, size_t n, const wchar_t *format, va_list)
        //   wprintf_s(wchar_t *buf, rsize_t n, const wchar_t *format, ...)
        assertTrue(TaintChecker.isFormatFamilySink("vfwprintf"));
        assertEquals(1, TaintChecker.formatArgPosition("vfwprintf"),
                "vfwprintf takes the FILE* handle first");
        assertTrue(TaintChecker.isFormatFamilySink("swprintf"));
        assertEquals(2, TaintChecker.formatArgPosition("swprintf"),
                "swprintf takes the buffer and the size first");
        assertTrue(TaintChecker.isFormatFamilySink("vswprintf"));
        assertEquals(2, TaintChecker.formatArgPosition("vswprintf"),
                "vswprintf takes the buffer and the size first");
        assertTrue(TaintChecker.isFormatFamilySink("wprintf_s"));
        assertEquals(2, TaintChecker.formatArgPosition("wprintf_s"),
                "wprintf_s takes the buffer and the size first");
    }

    @Test
    @DisplayName("the callee name arrives with the underscore already removed")
    void calleeNameArrivesStripped() {
        // This is why the lists above carry the stripped spelling:
        // the underscore forms never reach the sink logic.
        TacOperand.TacConst op = new TacOperand.TacConst(
                "_vsnwprintf", io.github.maijunsec.fathom.tac.ir.TacType.UNKNOWN);
        assertEquals("vsnwprintf", TaintChecker.calleeOperandName(op));
        assertTrue(TaintChecker.isFormatFamilySink(
                TaintChecker.calleeOperandName(op)));
    }

    // ─────────────────────── 2. exposure chain ───────────────────────

    private static Map<String, List<TaintChecker.SinkExposure>> exposures(
            Object... pairs) {
        Map<String, List<TaintChecker.SinkExposure>> m = new HashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            String name = (String) pairs[i];
            @SuppressWarnings("unchecked")
            List<TaintChecker.SinkExposure> list =
                    (List<TaintChecker.SinkExposure>) pairs[i + 1];
            m.put(name, list);
        }
        return m;
    }

    @Test
    @DisplayName("a chain that reaches a sink resolves to that sink")
    void chainResolvesToTheSink() {
        Map<String, List<TaintChecker.SinkExposure>> ex = exposures(
                "action", List.of(new TaintChecker.SinkExposure(0, "badVaSink")),
                "badVaSink", List.of(
                        new TaintChecker.SinkExposure(0, "vsnwprintf")));
        assertEquals("vsnwprintf",
                TaintChecker.resolveTerminalSink(ex, SINKS, "action", 0, 0));
    }

    @Test
    @DisplayName("a chain that dead-ends reaches no sink")
    void deadEndChainResolvesToNothing() {
        // The helper's own sink call uses a literal format string, so
        // its summary is empty: the flow stops there.
        Map<String, List<TaintChecker.SinkExposure>> ex = exposures(
                "action", List.of(
                        new TaintChecker.SinkExposure(0, "goodB2GVaSink")),
                "goodB2GVaSink", List.of());
        assertNull(TaintChecker.resolveTerminalSink(ex, SINKS, "action", 0, 0));
    }

    @Test
    @DisplayName("a chain that only reaches a non-sink reaches no sink")
    void chainToNonSinkResolvesToNothing() {
        // `va_start` is not a sink and has no summary of its own.
        Map<String, List<TaintChecker.SinkExposure>> ex = exposures(
                "action", List.of(
                        new TaintChecker.SinkExposure(0, "goodB2GVaSink")),
                "goodB2GVaSink", List.of(
                        new TaintChecker.SinkExposure(0, "va_start")));
        assertNull(TaintChecker.resolveTerminalSink(ex, SINKS, "action", 0, 0));
    }

    @Test
    @DisplayName("the chain follows the parameter it was asked about")
    void chainFollowsTheParameterIndex() {
        Map<String, List<TaintChecker.SinkExposure>> ex = exposures(
                "action", List.of(new TaintChecker.SinkExposure(1, "badVaSink")),
                "badVaSink", List.of(
                        new TaintChecker.SinkExposure(1, "vsnwprintf")));
        assertNull(TaintChecker.resolveTerminalSink(ex, SINKS, "action", 0, 0));
        assertEquals("vsnwprintf",
                TaintChecker.resolveTerminalSink(ex, SINKS, "action", 1, 0));
    }

    @Test
    @DisplayName("a cyclic chain terminates")
    void cyclicChainTerminates() {
        Map<String, List<TaintChecker.SinkExposure>> ex = exposures(
                "a", List.of(new TaintChecker.SinkExposure(0, "b")),
                "b", List.of(new TaintChecker.SinkExposure(0, "a")));
        assertNull(TaintChecker.resolveTerminalSink(ex, SINKS, "a", 0, 0));
    }

    @Test
    @DisplayName("a chain longer than the old hop budget still reaches its sink")
    void longChainStillReachesItsSink() {
        // The walk used to stop after eight hops, so a chain of nine
        // was already "reaches no sink" and the flow was never
        // reported.  Twenty links must still land on the sink.
        Map<String, List<TaintChecker.SinkExposure>> ex = exposures();
        for (int i = 0; i < 20; i++) {
            ex.put("hop" + i, List.of(
                    new TaintChecker.SinkExposure(0, "hop" + (i + 1))));
        }
        ex.put("hop20", List.of(new TaintChecker.SinkExposure(0, "system")));
        assertEquals("system",
                TaintChecker.resolveTerminalSink(ex, SINKS, "hop0", 0, 0));
    }

    @Test
    @DisplayName("a diamond of branches still reaches its sink")
    void diamondStillReachesItsSink() {
        // Two branches per layer, both leading on.  The number of
        // paths doubles every layer, so this is the shape that shows
        // the cost of a walk without a memo of the dead ends.
        Map<String, List<TaintChecker.SinkExposure>> ex = exposures();
        for (int i = 0; i < 24; i++) {
            ex.put("d" + i + "a", List.of(
                    new TaintChecker.SinkExposure(0, "d" + (i + 1) + "a"),
                    new TaintChecker.SinkExposure(0, "d" + (i + 1) + "b")));
            ex.put("d" + i + "b", List.of(
                    new TaintChecker.SinkExposure(0, "d" + (i + 1) + "a"),
                    new TaintChecker.SinkExposure(0, "d" + (i + 1) + "b")));
        }
        ex.put("d24a", List.of(new TaintChecker.SinkExposure(0, "system")));
        ex.put("d24b", List.of(new TaintChecker.SinkExposure(0, "system")));
        assertEquals("system",
                TaintChecker.resolveTerminalSink(ex, SINKS, "d0a", 0, 0));
    }


    @Test
    @DisplayName("the sink test does not depend on which family the sink belongs to")
    void sinkTestIsFamilyIndependent() {
        // The exposure summary is family-independent (R147), so the
        // chain has to be too. `CreateFile` is a sink of the
        // path-traversal family, not of the taint family the
        // monolithic checker reports on - resolving the chain against
        // one family alone dropped 240 true positives of the
        // path-traversal families.
        Set<String> otherFamily = Set.of("CreateFile");
        Map<String, List<TaintChecker.SinkExposure>> ex = exposures(
                "badSink", List.of(
                        new TaintChecker.SinkExposure(0, "CreateFile")));
        assertEquals("CreateFile",
                TaintChecker.resolveTerminalSink(ex, otherFamily, "badSink", 0, 0));
        // ... and a source is not a sink, whichever family it is in:
        // `recv` sits in the scalar-sink family as well as in the
        // source family, and letting it end a chain would report
        // "tainted value flows into recv".
        Map<String, List<TaintChecker.SinkExposure>> src = exposures(
                "badSource", List.of(
                        new TaintChecker.SinkExposure(0, "recv")));
        assertNull(TaintChecker.resolveTerminalSink(src, SINKS, "badSource", 0, 0));
    }

    @Test
    @DisplayName("the sink names of the checker cover every registered family")
    void sinkNamesCoverEveryFamily() {
        // The union the chain uses has to contain a sink of every
        // family, and must not contain a source.
        Set<String> names = TaintChecker.sinkNamesForTest();
        assertTrue(names.contains("vsnwprintf"), "taint sink");
        assertTrue(names.contains("CreateFile"), "path-traversal sink");
        assertTrue(names.contains("execvp"), "command sink");
        assertFalse(names.contains("recv"), "a source is not a sink");
        assertFalse(names.contains("va_start"),
                "va_start is in no family and is not a sink");
    }

    // ─────────────── 3. write through a reference parameter ───────────────

    private static final String DECLS =
            "extern int recv(int, char *, int, int);\n"
            + "extern char *strcpy(char *, const char *);\n"
            + "extern void sink(char *);\n";

    private List<TacFunction> build(String body) {
        IASTTranslationUnit tu = TacDemo.parse(DECLS + body);
        TacProgram prog = new TacBuilder().build(tu);
        assertNotNull(prog);
        for (TacFunction fn : prog.functions()) {
            programFunctions.put(fn.name(), fn);
        }
        return prog.functions();
    }

    private static TacInstruction.Call findCall(TacFunction fn, String callee) {
        for (var block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c
                        && calleeName(c).equals(callee)) {
                    return c;
                }
            }
        }
        throw new AssertionError("expected call '" + callee + "' in " + fn.name());
    }

    private static String calleeName(TacInstruction.Call c) {
        TacOperand op = c.function();
        if (op instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) {
            return s.startsWith("_") ? s.substring(1) : s;
        }
        if (op instanceof TacOperand.TacVar tv) {
            String n = tv.name();
            int idx = n.lastIndexOf('_');
            if (idx > 0) {
                String tail = n.substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    n = n.substring(0, idx);
                }
            }
            return n.startsWith("_") ? n.substring(1) : n;
        }
        return null;
    }

    @Test
    @DisplayName("a callee that reads into the reference parameter is seen")
    void calleeWritesTaintedThroughTheReference() {
        List<TacFunction> fns = build("""
                void badSource(char * &data) {
                    recv(0, (char *)(data + 0), 10, 0);
                }
                """);
        TacFunction badSource = null;
        for (TacFunction fn : fns) {
            if ("badSource".equals(fn.name())) badSource = fn;
        }
        assertNotNull(badSource, "badSource was not lowered: "
                + fns.stream().map(TacFunction::name).toList());
        assertTrue(ReverseTaintWalker.calleeWritesTaintedThrough(
                        badSource, 0, Set.of("recv")),
                "the recv buffer derives from the reference parameter");
    }

    @Test
    @DisplayName("a callee that copies a constant into it is not a source")
    void calleeThatOnlyCopiesIsNotASource() {
        List<TacFunction> fns = build("""
                void goodG2BSource(char * &data) {
                    strcpy(data, "fixedstringtest");
                }
                """);
        TacFunction good = null;
        for (TacFunction fn : fns) {
            if ("goodG2BSource".equals(fn.name())) good = fn;
        }
        assertNotNull(good, "goodG2BSource was not lowered: "
                + fns.stream().map(TacFunction::name).toList());
        assertFalse(ReverseTaintWalker.calleeWritesTaintedThrough(
                        good, 0, Set.of("recv")),
                "a constant copy is not a taint source");
    }

    @Test
    @DisplayName("the walker sees the taint the callee wrote through the reference")
    void walkerSeesTheWriteThrough() {
        build("""
                void badSource(char * &data) {
                    recv(0, (char *)(data + 0), 10, 0);
                }
                void f() {
                    char buffer[10];
                    char *data = buffer;
                    badSource(data);
                    sink(data);
                }
                """);
        TacFunction caller = programFunctions.get("f");
        assertNotNull(caller);
        TacInstruction.Call sinkCall = findCall(caller, "sink");
        List<ReverseTaintWalker.ReversePath> paths =
                ReverseTaintWalker.walkAtCallSite(
                        caller, sinkCall, 0, Set.of("recv"));
        assertEquals(1, paths.size(),
                "expected one reverse path through the write-through callee, got: "
                        + paths);
        assertTrue(paths.get(0).sourceName().startsWith("write-through-"),
                "the path should name the writing callee, got: "
                        + paths.get(0).sourceName());
    }

    @Test
    @DisplayName("a constant copy through the reference is not a taint source")
    void constantCopyThroughTheReferenceIsNotASource() {
        build("""
                void goodG2BSource(char * &data) {
                    strcpy(data, "fixedstringtest");
                }
                void g() {
                    char buffer[10];
                    char *data = buffer;
                    goodG2BSource(data);
                    sink(data);
                }
                """);
        TacFunction caller = programFunctions.get("g");
        assertNotNull(caller);
        TacInstruction.Call sinkCall = findCall(caller, "sink");
        List<ReverseTaintWalker.ReversePath> paths =
                ReverseTaintWalker.walkAtCallSite(
                        caller, sinkCall, 0, Set.of("recv"));
        assertEquals(0, paths.size(),
                "expected no reverse path for a constant copy, got: " + paths);
    }

    @Test
    @DisplayName("a write that happens after the call site does not count")
    void writeAfterTheCallSiteDoesNotCount() {
        build("""
                void badSource(char * &data) {
                    recv(0, (char *)(data + 0), 10, 0);
                }
                void h() {
                    char buffer[10];
                    char *data = buffer;
                    sink(data);
                    badSource(data);
                }
                """);
        TacFunction caller = programFunctions.get("h");
        assertNotNull(caller);
        TacInstruction.Call sinkCall = findCall(caller, "sink");
        List<ReverseTaintWalker.ReversePath> paths =
                ReverseTaintWalker.walkAtCallSite(
                        caller, sinkCall, 0, Set.of("recv"));
        assertEquals(0, paths.size(),
                "the value at the sink is not tainted yet, got: " + paths);
    }
}
