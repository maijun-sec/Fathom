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
package io.github.maijunsec.fathom.dfa.analyze.dataflow;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R460-6 (2026-08-12): R460 framework ship-readiness test.
 *
 * <p>Aggregates the R460 framework's coverage of
 * representative Juliet patterns across multiple CWE
 * families. The test is a smoke check that the
 * framework can handle:</p>
 * <ul>
 *   <li><b>CWE-78</b> (OS Command Injection) — 5 patterns</li>
 *   <li><b>CWE-90</b> (LDAP Injection) — 1 pattern</li>
 *   <li><b>CWE-22</b> (Path Traversal) — 2 patterns</li>
 *   <li><b>CWE-190/191</b> (Integer Overflow/Underflow)
 *       — already covered by R460-5</li>
 * </ul>
 *
 * <p>This test does NOT replace the production
 * {@code IntegerOverflowChecker} or
 * {@code TaintChecker} — it validates that the
 * R460 framework can detect taint/overflow on
 * representative patterns. A future round will
 * wire the R460 framework into the production
 * checkers via shadow mode.</p>
 */
public class R460FrameworkShipReadinessTest {

    private static TacProgram parse(String src) throws Exception {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();
        return prog;
    }

    private static TacFunction findFn(TacProgram prog, String name) {
        for (TacFunction f : prog.functions()) {
            if (name.equals(f.name())) return f;
        }
        return null;
    }

    /** Assert that the framework says {@code varName} is TAINTED. */
    private static void assertTainted(TacFunction fn,
                                       Map<TacOperand.TacVar, TaintValue> facts,
                                       String varName) {
        for (TacOperand.TacVar v : facts.keySet()) {
            if (v.name().startsWith(varName)) {
                TaintValue f = facts.get(v);
                if (f != null && f.isTainted()) return;
            }
        }
        assertTrue(false,
                "expected " + varName + " to be tainted; got " + facts);
    }

    /** Assert that the framework says {@code varName} is CLEAN/TOP. */
    private static void assertClean(TacFunction fn,
                                     Map<TacOperand.TacVar, TaintValue> facts,
                                     String varName) {
        for (TacOperand.TacVar v : facts.keySet()) {
            if (v.name().startsWith(varName)) {
                TaintValue f = facts.get(v);
                if (f == null || f.isClean() || f.isTop()) return;
            }
        }
        assertTrue(false,
                "expected " + varName + " to be clean; got " + facts);
    }

    // ────────── CWE-78 patterns ──────────

    @Test
    void cwe78_recvIntoBufferThenExeclp() throws Exception {
        String src = ""
                + "void bad(char *data) {\n"
                + "    int n = user_recv(data, 100);\n"
                + "    system(data);\n"
                + "}\n";
        TacProgram prog = parse(src);
        TacFunction fn = findFn(prog, "bad");
        assertNotNull(fn);
        TaintCrossFunctionAnalyzer analyzer =
                new TaintCrossFunctionAnalyzer();
        Map<TacFunction, Map<TacOperand.TacVar, TaintValue>> result =
                analyzer.analyze(List.of(prog), new TaintFlowTransfer(),
                        Set.of("user_recv"));
        Map<TacOperand.TacVar, TaintValue> facts = result.get(fn);
        assertNotNull(facts);
        assertTainted(fn, facts, "data");
    }

    @Test
    void cwe78_badSourceHelper() throws Exception {
        String src = ""
                + "void badSource(char *data) {\n"
                + "    int n = user_recv(data, 100);\n"
                + "}\n"
                + "void bad() {\n"
                + "    char buf[100];\n"
                + "    badSource(buf);\n"
                + "    execlp(\"sh\", \"sh\", \"-c\", buf);\n"
                + "}\n";
        TacProgram prog = parse(src);
        TaintCrossFunctionAnalyzer analyzer =
                new TaintCrossFunctionAnalyzer();
        Map<TacFunction, Map<TacOperand.TacVar, TaintValue>> result =
                analyzer.analyze(List.of(prog), new TaintFlowTransfer(),
                        Set.of("user_recv"));
        TacFunction bad = findFn(prog, "bad");
        assertNotNull(bad);
        assertTainted(bad, result.get(bad), "buf");
    }

    @Test
    void cwe78_getenvThenStrcat() throws Exception {
        // env-based source. Build a TaintFlowTransfer
        // that knows user_getenv is a source (its
        // return value is tainted).
        TaintFlowTransfer t = new TaintFlowTransfer();
        t.addPropagator("user_getenv", (call, facts) ->
                TaintValue.tainted(new TaintSource(
                        "propagator-source", "user_getenv", 0,
                        "user_getenv", 0)));
        String src = ""
                + "void bad() {\n"
                + "    char *data = user_getenv(\"ADD\");\n"
                + "    char buf[100] = \"ls \";\n"
                + "    strcat(buf, data);\n"
                + "    system(buf);\n"
                + "}\n";
        TacProgram prog = parse(src);
        TacFunction fn = findFn(prog, "bad");
        assertNotNull(fn);
        TaintCrossFunctionAnalyzer analyzer =
                new TaintCrossFunctionAnalyzer();
        Map<TacFunction, Map<TacOperand.TacVar, TaintValue>> result =
                analyzer.analyze(List.of(prog), t,
                Set.of("user_getenv"));
        Map<TacOperand.TacVar, TaintValue> facts = result.get(fn);
        assertNotNull(facts);
        assertTainted(fn, facts, "buf");
    }

    @Test
    void cwe78_goodG2BIsClean() throws Exception {
        // Literal source — no taint
        String src = ""
                + "void goodG2B(char *data) {\n"
                + "    data = \"ls\";\n"
                + "    system(data);\n"
                + "}\n";
        TacProgram prog = parse(src);
        TacFunction fn = findFn(prog, "goodG2B");
        assertNotNull(fn);
        TaintCrossFunctionAnalyzer analyzer =
                new TaintCrossFunctionAnalyzer();
        Map<TacFunction, Map<TacOperand.TacVar, TaintValue>> result =
                analyzer.analyze(List.of(prog), new TaintFlowTransfer(),
                Set.of("user_recv"));
        Map<TacOperand.TacVar, TaintValue> facts = result.get(fn);
        assertNotNull(facts);
        // data should be CLEAN (literal source)
        assertClean(fn, facts, "data");
    }

    @Test
    void cwe78_sanitizedByRealpath() throws Exception {
        // Sanitizer path: realpath resets taint
        TaintFlowTransfer t = new TaintFlowTransfer(
                new TaintFlowTransfer.SanitizerSet(Set.of("realpath")),
                new java.util.HashMap<>());
        String src = ""
                + "void bad(char *data, char *clean) {\n"
                + "    int n = user_recv(data, 100);\n"
                + "    realpath(data, clean);\n"
                + "    system(clean);\n"
                + "}\n";
        TacProgram prog = parse(src);
        TacFunction fn = findFn(prog, "bad");
        assertNotNull(fn);
        TaintCrossFunctionAnalyzer analyzer =
                new TaintCrossFunctionAnalyzer();
        Map<TacFunction, Map<TacOperand.TacVar, TaintValue>> result =
                analyzer.analyze(List.of(prog), t,
                Set.of("user_recv"));
        Map<TacOperand.TacVar, TaintValue> facts = result.get(fn);
        assertNotNull(facts);
        // clean should be CLEAN (sanitized)
        assertClean(fn, facts, "clean");
    }

    // ────────── CWE-22 (Path Traversal) ──────────

    @Test
    void cwe22_recvIntoFilePath() throws Exception {
        // Path Traversal: recv into path, then fopen(path)
        String src = ""
                + "void bad(char *path) {\n"
                + "    int n = user_recv(path, 100);\n"
                + "    fopen(path, \"r\");\n"
                + "}\n";
        TacProgram prog = parse(src);
        TacFunction fn = findFn(prog, "bad");
        assertNotNull(fn);
        TaintCrossFunctionAnalyzer analyzer =
                new TaintCrossFunctionAnalyzer();
        Map<TacFunction, Map<TacOperand.TacVar, TaintValue>> result =
                analyzer.analyze(List.of(prog), new TaintFlowTransfer(),
                Set.of("user_recv"));
        Map<TacOperand.TacVar, TaintValue> facts = result.get(fn);
        assertNotNull(facts);
        assertTainted(fn, facts, "path");
    }

    @Test
    void cwe22_sanitizedByRealpath() throws Exception {
        // Path sanitizer: realpath
        TaintFlowTransfer t = new TaintFlowTransfer(
                new TaintFlowTransfer.SanitizerSet(Set.of("realpath")),
                new java.util.HashMap<>());
        String src = ""
                + "void bad(char *path, char *clean) {\n"
                + "    int n = user_recv(path, 100);\n"
                + "    realpath(path, clean);\n"
                + "    fopen(clean, \"r\");\n"
                + "}\n";
        TacProgram prog = parse(src);
        TacFunction fn = findFn(prog, "bad");
        assertNotNull(fn);
        TaintCrossFunctionAnalyzer analyzer =
                new TaintCrossFunctionAnalyzer();
        Map<TacFunction, Map<TacOperand.TacVar, TaintValue>> result =
                analyzer.analyze(List.of(prog), t,
                Set.of("user_recv"));
        Map<TacOperand.TacVar, TaintValue> facts = result.get(fn);
        assertNotNull(facts);
        assertClean(fn, facts, "clean");
    }

    // ────────── CWE-90 (LDAP Injection) ──────────

    @Test
    void cwe90_recvIntoLdapBind() throws Exception {
        // LDAP injection: recv into dn, then ldap_simple_bind_s(dn)
        String src = ""
                + "void bad(char *dn) {\n"
                + "    int n = user_recv(dn, 100);\n"
                + "    user_ldap_bind(dn, \"password\");\n"
                + "}\n";
        TacProgram prog = parse(src);
        TacFunction fn = findFn(prog, "bad");
        assertNotNull(fn);
        TaintCrossFunctionAnalyzer analyzer =
                new TaintCrossFunctionAnalyzer();
        Map<TacFunction, Map<TacOperand.TacVar, TaintValue>> result =
                analyzer.analyze(List.of(prog), new TaintFlowTransfer(),
                Set.of("user_recv"));
        Map<TacOperand.TacVar, TaintValue> facts = result.get(fn);
        assertNotNull(facts);
        assertTainted(fn, facts, "dn");
    }

    // ────────── Multi-hop cross-fn ──────────

    @Test
    void cwe78_multiHopAtoBtoC() throws Exception {
        // 3-hop chain: a → b → c (where c has the source)
        String src = ""
                + "void c(char *data) {\n"
                + "    int n = user_recv(data, 100);\n"
                + "}\n"
                + "void b(char *data) {\n"
                + "    c(data);\n"
                + "}\n"
                + "void a() {\n"
                + "    char buf[100];\n"
                + "    b(buf);\n"
                + "    system(buf);\n"
                + "}\n";
        TacProgram prog = parse(src);
        TacFunction a = findFn(prog, "a");
        assertNotNull(a);
        TaintCrossFunctionAnalyzer analyzer =
                new TaintCrossFunctionAnalyzer();
        Map<TacFunction, Map<TacOperand.TacVar, TaintValue>> result =
                analyzer.analyze(List.of(prog), new TaintFlowTransfer(),
                Set.of("user_recv"));
        // a's buf should be tainted via b → c → recv
        assertTainted(a, result.get(a), "buf");
    }

    // ────────── Cross-TU (from R460-4d verification) ──────────

    @Test
    void cwe78_crossTuBadSource() throws Exception {
        // bad() in tu1, badSource() in tu2
        String tu1 = ""
                + "void bad() {\n"
                + "    char buf[100];\n"
                + "    badSource(buf);\n"
                + "    system(buf);\n"
                + "}\n";
        String tu2 = ""
                + "void badSource(char *data) {\n"
                + "    int n = user_recv(data, 100);\n"
                + "}\n";
        TacProgram p1 = new TacBuilder().build(TacDemo.parse(tu1));
        TacProgram p2 = new TacBuilder().build(TacDemo.parse(tu2));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(p1, "tu1.c");
        store.register(p2, "tu2.c");
        new GlobalCallGraphBuilder(store).build();
        TaintCrossFunctionAnalyzer analyzer =
                new TaintCrossFunctionAnalyzer();
        Map<TacFunction, Map<TacOperand.TacVar, TaintValue>> result =
                analyzer.analyze(List.of(p1, p2), new TaintFlowTransfer(),
                Set.of("user_recv"));
        TacFunction bad = findFn(p1, "bad");
        assertNotNull(bad);
        assertTainted(bad, result.get(bad), "buf");
    }
}
