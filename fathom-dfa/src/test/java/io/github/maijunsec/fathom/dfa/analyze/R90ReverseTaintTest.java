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
package io.github.maijunsec.fathom.dfa.analyze;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R90-1: Z3-based reverse taint walker (intra-procedural).
 *
 * <p>These tests pin the contract of
 * {@link ReverseTaintWalker#walk} on small synthetic
 * snippets. The walker should:</p>
 * <ol>
 *   <li>find every reachable taint source call (matched by
 *       callee-name prefix) inside the function containing
 *       the sink;</li>
 *   <li>collect the branch conditions that must hold for
 *       execution to flow from source to sink;</li>
 *   <li>ask Z3 (or the local solver fallback) whether the
 *       combined path is feasible, and drop the path if
 *       the answer is UNSAT / UNKNOWN.</li>
 * </ol>
 *
 * <p>The tests intentionally avoid any Juliet-specific
 * naming (no {@code goodG2BSink} / {@code badSink} /
 * {@code goodB2G}) so they remain a general-purpose
 * capability test, not a corpus regression test.</p>
 */
class R90ReverseTaintTest {

    /** recv-like source: a function that just returns an int. The
     *  walker only cares about the callee name on a Call, not the
     *  actual ABI, so an extern declaration is enough. */
    private static final String SOURCE_DECL =
            "extern int recv(int, char *, int);\n" +
            "extern char *fgets(char *, int, void *);\n" +
            "extern void *stdin;\n";

    /** Sink: a function that takes a {@code char *}. Like the
     *  source, only the callee name matters. */
    private static final String SINK_DECL =
            "extern void sink(char *);\n" +
            "extern void sink_int(int);\n";

    /** R90-2: the 65-family Juliet "tunnel helper" is just a
     *  function that takes a {@code char * data} and forwards it
     *  to {@code sink}. We model the helper as a separate
     *  function so the caller / callee split is real. */
    private static final String HELPER_DECL =
            "extern void tunnel_helper(char *);\n";

    /** Build the first function of a snippet. The snippet is
     *  wrapped with the standard source / sink declarations. */
    private static TacFunction buildFunction(String body) {
        String program = SOURCE_DECL + SINK_DECL + body;
        IASTTranslationUnit tu = TacDemo.parse(program);
        TacProgram prog = new TacBuilder().build(tu);
        assertEquals(1, prog.functions().size(),
                "expected exactly one function, got: "
                        + prog.functions().stream()
                                .map(TacFunction::name).toList());
        return prog.functions().get(0);
    }

    /** Find the first {@link TacInstruction.Call} inside {@code fn}
     *  whose callee name equals {@code callee}. Throws if not found,
     *  listing every reachable callee so a test failure points at
     *  the actual IR encoding (TAC may lower the callee to a
     *  {@code TacVar} with an SSA version suffix). */
    private static TacInstruction.Call findCall(TacFunction fn, String callee) {
        java.util.List<String> seen = new java.util.ArrayList<>();
        for (var block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c) {
                    String name = calleeName(c);
                    if (name != null) seen.add(name);
                    if (callee.equals(name)) return c;
                }
            }
        }
        throw new AssertionError(
                "expected to find sink call '" + callee + "', but function "
                        + fn.name() + " contains: " + seen
                        + " (instructions: "
                        + fn.blocks().stream()
                                .flatMap(b -> b.instructions().stream())
                                .map(Object::toString)
                                .toList()
                        + ")");
    }

    private static String calleeName(TacInstruction.Call c) {
        TacOperand op = c.function();
        if (op instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) {
            return s.startsWith("_") ? s.substring(1) : s;
        }
        // TAC builder may lower the callee to a TacVar with the
        // function name + SSA version (e.g. {@code recv_0}).
        // Strip the trailing {@code _N} so {@code recv_0} resolves
        // to {@code recv}.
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

    // ───────────────────── Test cases ─────────────────────

    /**
     * Direct source-to-sink: the function calls {@code recv(buf)}
     * then {@code sink(buf)}. The walker should find one path
     * with the {@code recv} source and no branch conditions.
     */
    @Test
    void directSourceToSinkFindsOnePath() {
        TacFunction fn = buildFunction("""
                void f() {
                    char buf[16];
                    recv(0, buf, 16);
                    sink(buf);
                }
                """);
        TacInstruction.Call sink = findCall(fn, "sink");
        assertNotNull(sink, "expected to find sink call");

        List<ReverseTaintWalker.ReversePath> paths = ReverseTaintWalker.walk(
                fn, sink, 0, Set.of("recv"));
        assertEquals(1, paths.size(), "expected exactly one path");
        assertEquals("recv", paths.get(0).sourceName());
        assertTrue(paths.get(0).pathConditions().isEmpty(),
                "expected no branch conditions, got: "
                        + paths.get(0).pathConditions());
    }

    /**
     * No source in body: the function calls {@code sink(data)}
     * with no taint source anywhere. The walker should return
     * an empty list &mdash; the function is purely a sink, with
     * no source of taint in scope.
     */
    @Test
    void noSourceInBodyReturnsEmpty() {
        TacFunction fn = buildFunction("""
                void f() {
                    sink("constant");
                }
                """);
        TacInstruction.Call sink = findCall(fn, "sink");
        assertNotNull(sink);

        List<ReverseTaintWalker.ReversePath> paths = ReverseTaintWalker.walk(
                fn, sink, 0, Set.of("recv"));
        assertEquals(0, paths.size(),
                "expected no paths, got: " + paths);
    }

    /**
     * Source on a feasible branch: the function calls
     * {@code recv(buf)} then {@code sink(buf)} under
     * {@code if (x > 0)}. The walker should find one path
     * and record the {@code (x > 0)} branch condition. Z3
     * should confirm the path is feasible (x is a free
     * variable, so {@code x > 0} is satisfiable).
     */
    @Test
    void sourceOnFeasibleBranchFindsOnePath() {
        TacFunction fn = buildFunction("""
                void f(int x) {
                    char buf[16];
                    recv(0, buf, 16);
                    if (x > 0) {
                        sink(buf);
                    }
                }
                """);
        TacInstruction.Call sink = findCall(fn, "sink");
        assertNotNull(sink);

        List<ReverseTaintWalker.ReversePath> paths = ReverseTaintWalker.walk(
                fn, sink, 0, Set.of("recv"));
        assertEquals(1, paths.size(),
                "expected one feasible path, got: " + paths);
        assertEquals("recv", paths.get(0).sourceName());
        // The branch is x > 0, encoded as (x, GT, 0).
        // We don't pin the SSA version, just the operator and rhs.
        assertEquals(1, paths.get(0).pathConditions().size());
        SuspiciousPath.PathCondition pc = paths.get(0).pathConditions().get(0);
        assertEquals(Condition.Operation.GT, pc.op());
        assertEquals(0L, pc.rhs());
    }

    /**
     * Source on an infeasible branch: the function calls
     * {@code recv(buf)} then {@code sink(buf)} under
     * {@code if (1 == 0)}. The walker should drop the
     * path because Z3 returns UNSAT for the conjunction
     * &mdash; there is no value of any free variable for
     * which {@code 1 == 0} holds.
     */
    @Test
    void sourceOnInfeasibleBranchDropsPath() {
        TacFunction fn = buildFunction("""
                void f() {
                    char buf[16];
                    recv(0, buf, 16);
                    if (1 == 0) {
                        sink(buf);
                    }
                }
                """);
        TacInstruction.Call sink = findCall(fn, "sink");
        assertNotNull(sink);

        List<ReverseTaintWalker.ReversePath> paths = ReverseTaintWalker.walk(
                fn, sink, 0, Set.of("recv"));
        assertEquals(0, paths.size(),
                "expected no paths (1==0 is UNSAT), got: " + paths);
    }

    /**
     * Source on the false branch: the function calls
     * {@code recv(buf)} then {@code sink(buf)} inside
     * the {@code else} arm of {@code if (x > 0)}. The
     * walker should find one path and record the
     * NEGATED branch condition {@code (x <= 0)} as
     * what must hold for execution to reach the sink.
     */
    @Test
    void sourceOnFalseBranchEncodesNegation() {
        TacFunction fn = buildFunction("""
                void f(int x) {
                    char buf[16];
                    recv(0, buf, 16);
                    if (x > 0) {
                        /* not the sink */
                    } else {
                        sink(buf);
                    }
                }
                """);
        TacInstruction.Call sink = findCall(fn, "sink");
        assertNotNull(sink);

        List<ReverseTaintWalker.ReversePath> paths = ReverseTaintWalker.walk(
                fn, sink, 0, Set.of("recv"));
        assertEquals(1, paths.size(),
                "expected one feasible path, got: " + paths);
        assertEquals(1, paths.get(0).pathConditions().size());
        SuspiciousPath.PathCondition pc = paths.get(0).pathConditions().get(0);
        // !(x > 0)  ==  (x <= 0)
        assertEquals(Condition.Operation.LE, pc.op());
        assertEquals(0L, pc.rhs());
    }

    /**
     * Multiple sources in the same function: one path per
     * source, regardless of which arg of the source matches
     * the sink's data argument. R90-1 reports all reachable
     * source calls; def-use tracking (R90-2) will narrow this.
     */
    @Test
    void multipleSourcesProduceMultiplePaths() {
        TacFunction fn = buildFunction("""
                void f() {
                    char buf1[16];
                    char buf2[16];
                    recv(0, buf1, 16);
                    fgets(buf2, 16, stdin);
                    sink(buf1);
                }
                """);
        TacInstruction.Call sink = findCall(fn, "sink");
        assertNotNull(sink);

        List<ReverseTaintWalker.ReversePath> paths = ReverseTaintWalker.walk(
                fn, sink, 0, Set.of("recv", "fgets"));
        assertEquals(2, paths.size(),
                "expected two reachable sources, got: " + paths);
        Set<String> sourceNames = new java.util.HashSet<>();
        for (ReverseTaintWalker.ReversePath p : paths) sourceNames.add(p.sourceName());
        assertTrue(sourceNames.contains("recv"));
        assertTrue(sourceNames.contains("fgets"));
    }

    // ──────────────────── R90-2: cross-procedural ────────────────────

    /** Build a multi-function program. The snippet is wrapped with
     *  source + sink + helper declarations so it parses standalone. */
    private static TacProgram buildProgram(String body) {
        String program = SOURCE_DECL + SINK_DECL + HELPER_DECL + body;
        IASTTranslationUnit tu = TacDemo.parse(program);
        return new TacBuilder().build(tu);
    }

    /** Find a function by its bare name in the program. */
    private static TacFunction findFn(TacProgram prog, String name) {
        for (TacFunction f : prog.functions()) {
            if (name.equals(f.name())) return f;
        }
        throw new AssertionError("function '" + name + "' not found; have: "
                + prog.functions().stream().map(TacFunction::name).toList());
    }

    /**
     * R90-2: the 65-family "bad" pattern. The caller reads into
     * {@code data}, then passes it to a helper that forwards it to
     * a sink. The walker at the call site should find the {@code recv}
     * source in the caller and report one feasible path &mdash;
     * matching the cross-function TaintChecker R5 in-pass that
     * keeps the TP for the bad case.
     */
    @Test
    void walkAtCallSiteFindsSourceInBadCaller() {
        TacProgram prog = buildProgram("""
                void badSink(char * data) {
                    sink(data);
                }
                void bad() {
                    char data[16];
                    recv(0, data, 16);
                    tunnel_helper(data);
                }
                """);
        TacFunction bad = findFn(prog, "bad");
        TacInstruction.Call call = findCall(bad, "tunnel_helper");
        assertNotNull(call);

        List<ReverseTaintWalker.ReversePath> paths =
                ReverseTaintWalker.walkAtCallSite(
                        bad, call, 0, Set.of("recv"));
        assertEquals(1, paths.size(),
                "bad caller should have one reachable source (recv), got: "
                        + paths);
        assertEquals("recv", paths.get(0).sourceName());
    }

    /**
     * R90-2: the 65-family "goodG2B" pattern. The caller binds
     * {@code data} to a string literal and then passes it to the
     * helper. The walker at the call site should find no reachable
     * source in the caller &mdash; matching the cross-function
     * TaintChecker R5 in-pass that suppresses the FP for the
     * goodG2B case (the helper is reached with an un-tainted arg).
     */
    @Test
    void walkAtCallSiteFindsNoSourceInGoodG2BCaller() {
        TacProgram prog = buildProgram("""
                void tunnel_helper(char * data) {
                    sink(data);
                }
                void goodG2B() {
                    char * data = "constant";
                    tunnel_helper(data);
                }
                """);
        TacFunction goodG2B = findFn(prog, "goodG2B");
        TacInstruction.Call call = findCall(goodG2B, "tunnel_helper");
        assertNotNull(call);

        List<ReverseTaintWalker.ReversePath> paths =
                ReverseTaintWalker.walkAtCallSite(
                        goodG2B, call, 0, Set.of("recv"));
        assertEquals(0, paths.size(),
                "goodG2B caller has no source; expected 0 paths, got: "
                        + paths);
    }

    /**
     * R90-2: the 65-family "goodB2G" pattern is symmetric to
     * goodG2B &mdash; the data is bound to a literal before the
     * helper call, so the walker should also report zero reachable
     * sources. This pin ensures the walker doesn't accidentally
     * over-report when the source name is the same as the bad
     * case (recv is defined nowhere in the function).
     */
    @Test
    void walkAtCallSiteFindsNoSourceWhenSourceAbsent() {
        TacProgram prog = buildProgram("""
                void tunnel_helper(char * data) {
                    sink(data);
                }
                void goodB2G() {
                    char * data = "literal-b2g";
                    tunnel_helper(data);
                }
                """);
        TacFunction goodB2G = findFn(prog, "goodB2G");
        TacInstruction.Call call = findCall(goodB2G, "tunnel_helper");
        assertNotNull(call);

        List<ReverseTaintWalker.ReversePath> paths =
                ReverseTaintWalker.walkAtCallSite(
                        goodB2G, call, 0, Set.of("recv"));
        assertEquals(0, paths.size(),
                "no source pattern matched anything; expected 0 paths, got: "
                        + paths);
    }

    /**
     * R90-2: when the caller has a branch gating the call site,
     * the walker records the branch condition. This mirrors the
     * intra-procedural R90-1 behaviour but applied to the call
     * site in the caller.
     */
    @Test
    void walkAtCallSiteEncodesBranchCondition() {
        TacProgram prog = buildProgram("""
                void tunnel_helper(char * data) {
                    sink(data);
                }
                void caller(int x) {
                    char data[16];
                    recv(0, data, 16);
                    if (x > 0) {
                        tunnel_helper(data);
                    }
                }
                """);
        TacFunction caller = findFn(prog, "caller");
        TacInstruction.Call call = findCall(caller, "tunnel_helper");
        assertNotNull(call);

        List<ReverseTaintWalker.ReversePath> paths =
                ReverseTaintWalker.walkAtCallSite(
                        caller, call, 0, Set.of("recv"));
        assertEquals(1, paths.size(),
                "expected one path under the (x > 0) branch, got: " + paths);
        assertEquals("recv", paths.get(0).sourceName());
        assertEquals(1, paths.get(0).pathConditions().size());
        SuspiciousPath.PathCondition pc = paths.get(0).pathConditions().get(0);
        assertEquals(Condition.Operation.GT, pc.op());
        assertEquals(0L, pc.rhs());
    }
}
