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

import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.analyze.constant.ConstantPropagation;
import io.github.maijunsec.fathom.dfa.analyze.constant.CrossFunctionConstantPropagation;

/**
 * R91-2: pin the cross-function constant propagation
 * contract. The pass walks every call site, looks up the
 * caller's arg value (from the R91-1 intra map), and
 * records the callee's parameter as having that value.
 *
 * <p>Conflict handling: when a callee has multiple call
 * sites with conflicting constants, the result is
 * {@link ConstantPropagation.ConstantValue#UNKNOWN} (the
 * conservative join).</p>
 */
class R91CrossFunctionConstantPropagationTest {

    private static final String SOURCE_DECL =
            "extern int recv(int, char *, int);\n" +
            "extern void *stdin;\n" +
            "extern char *fgets(char *, int, void *);\n" +
            "extern int scanf(const char *, ...);\n" +
            "extern int printf(const char *, ...);\n";

    private static TacProgram buildProgram(String body) {
        String program = SOURCE_DECL + body;
        IASTTranslationUnit tu = TacDemo.parse(program);
        return new TacBuilder().build(tu);
    }

    private static TacFunction findFn(TacProgram prog, String name) {
        for (TacFunction f : prog.functions()) {
            if (name.equals(f.name())) return f;
        }
        throw new AssertionError("function '" + name + "' not found; have: "
                + prog.functions().stream()
                        .map(TacFunction::name).toList());
    }

    private static ConstantPropagation.ConstantValue constOf(
            Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env,
            String varName) {
        TacOperand.TacVar key = null;
        for (TacOperand.TacVar v : env.keySet()) {
            if (v.name().equals(varName)) {
                key = v;
                break;
            }
        }
        assertNotNull(key, "var '" + varName + "' not in env; have: "
                + env.keySet().stream()
                        .map(TacOperand.TacVar::name).toList());
        return env.get(key);
    }

    // ────────────────────── Direct call-site propagation ──────────────────────

    @Test
    void intConstantPropagatesToCalleeParam() {
        TacProgram prog = buildProgram("""
                void g(int p) {}
                void f() {
                    int x = 5;
                    g(x);
                }
                """);
        TacFunction g = findFn(prog, "g");
        Map<TacFunction, Map<TacOperand.TacVar,
                ConstantPropagation.ConstantValue>> map =
                CrossFunctionConstantPropagation.compute(prog);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue>
                gEnv = map.get(g);
        assertNotNull(gEnv, "callee g not in result");
        assertEquals(ConstantPropagation.ConstantValue.intValue(5),
                constOf(gEnv, "p"));
    }

    @Test
    void stringConstantPropagatesToCalleeParam() {
        TacProgram prog = buildProgram("""
                void g(char * p) {}
                void f() {
                    char * s = "hello";
                    g(s);
                }
                """);
        TacFunction g = findFn(prog, "g");
        Map<TacFunction, Map<TacOperand.TacVar,
                ConstantPropagation.ConstantValue>> map =
                CrossFunctionConstantPropagation.compute(prog);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue>
                gEnv = map.get(g);
        assertNotNull(gEnv);
        assertEquals(ConstantPropagation.ConstantValue.stringValue("hello"),
                constOf(gEnv, "p"));
    }

    @Test
    void unknownArgLeavesCalleeParamUnknown() {
        TacProgram prog = buildProgram("""
                void g(int p) {}
                void f() {
                    int x;
                    scanf("%d", &x);
                    g(x);
                }
                """);
        TacFunction g = findFn(prog, "g");
        Map<TacFunction, Map<TacOperand.TacVar,
                ConstantPropagation.ConstantValue>> map =
                CrossFunctionConstantPropagation.compute(prog);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue>
                gEnv = map.get(g);
        assertNotNull(gEnv);
        // x is UNKNOWN (scanf has side effects); the
        // callee's p is therefore UNKNOWN.
        assertEquals(ConstantPropagation.ConstantValue.UNKNOWN,
                constOf(gEnv, "p"));
    }

    // ────────────────────── Conflicting call sites ──────────────────────

    @Test
    void conflictingCallSitesCollapseToUnknown() {
        TacProgram prog = buildProgram("""
                void g(int p) {}
                void f1() {
                    g(5);
                }
                void f2() {
                    g(7);
                }
                """);
        TacFunction g = findFn(prog, "g");
        Map<TacFunction, Map<TacOperand.TacVar,
                ConstantPropagation.ConstantValue>> map =
                CrossFunctionConstantPropagation.compute(prog);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue>
                gEnv = map.get(g);
        assertNotNull(gEnv);
        // f1 passes 5, f2 passes 7: conflicting &rarr;
        // UNKNOWN.
        assertEquals(ConstantPropagation.ConstantValue.UNKNOWN,
                constOf(gEnv, "p"));
    }

    @Test
    void sameCallSitesKeepConstant() {
        TacProgram prog = buildProgram("""
                void g(int p) {}
                void f1() {
                    g(5);
                }
                void f2() {
                    g(5);
                }
                """);
        TacFunction g = findFn(prog, "g");
        Map<TacFunction, Map<TacOperand.TacVar,
                ConstantPropagation.ConstantValue>> map =
                CrossFunctionConstantPropagation.compute(prog);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue>
                gEnv = map.get(g);
        assertNotNull(gEnv);
        // Both sites pass 5: same &rarr; INT(5).
        assertEquals(ConstantPropagation.ConstantValue.intValue(5),
                constOf(gEnv, "p"));
    }

    // ────────────────────── 65-family Juliet pattern ──────────────────────

    @Test
    void goodG2BDataPropagatesToHelper() {
        // The 65-family goodG2B body: a literal assigned
        // to a buffer, then passed to a helper. R91-2
        // should propagate the literal value to the
        // helper's parameter &mdash; the foundation R91-3
        // will use to skip the forward taint's auto-taint.
        TacProgram prog = buildProgram("""
                void tunnel_helper(char * data) {}
                void goodG2B() {
                    char * data = "constant";
                    tunnel_helper(data);
                }
                """);
        TacFunction helper = findFn(prog, "tunnel_helper");
        Map<TacFunction, Map<TacOperand.TacVar,
                ConstantPropagation.ConstantValue>> map =
                CrossFunctionConstantPropagation.compute(prog);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue>
                helperEnv = map.get(helper);
        assertNotNull(helperEnv);
        assertEquals(
                ConstantPropagation.ConstantValue.stringValue("constant"),
                constOf(helperEnv, "data"));
    }

    @Test
    void badDataLeavesHelperParamUnknown() {
        // The 65-family bad body: a recv-tainted buffer.
        // R91-2 should leave the helper's param as UNKNOWN
        // (recv result is UNKNOWN in R91-1's view) so the
        // forward taint keeps the auto-taint step.
        TacProgram prog = buildProgram("""
                void tunnel_helper(char * data) {}
                void bad() {
                    char data[16];
                    recv(0, data, 16);
                    tunnel_helper(data);
                }
                """);
        TacFunction helper = findFn(prog, "tunnel_helper");
        Map<TacFunction, Map<TacOperand.TacVar,
                ConstantPropagation.ConstantValue>> map =
                CrossFunctionConstantPropagation.compute(prog);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue>
                helperEnv = map.get(helper);
        assertNotNull(helperEnv);
        assertEquals(ConstantPropagation.ConstantValue.UNKNOWN,
                constOf(helperEnv, "data"));
    }

    // ────────────────────── Result shape ──────────────────────

    @Test
    void everyFunctionAppearsInResult() {
        TacProgram prog = buildProgram("""
                void g() {}
                void f() {
                    g();
                }
                """);
        Map<TacFunction, Map<TacOperand.TacVar,
                ConstantPropagation.ConstantValue>> map =
                CrossFunctionConstantPropagation.compute(prog);
        // Every function should have an entry, even if its
        // per-var map is empty (no parameters or all
        // parameters are UNKNOWN).
        assertTrue(map.containsKey(findFn(prog, "f")));
        assertTrue(map.containsKey(findFn(prog, "g")));
    }

    // ────────────────────── R102: return value propagation ──────────────────────

    @Test
    void r102ReturnValuePropagatesToCallerTarget() {
        // R102: cross-function return-value
        // propagation. The CWE-369 42-family
        // goodG2B body
        //   data = goodG2BSource(data);
        // expects data to be FLOAT(2.0) (the
        // helper's return value), not UNKNOWN
        // (the Call result default).
        // goodG2BSource: data = 2.0F; return data;
        // After R102, the pre-scan should report
        // the caller's data as FLOAT(2.0).
        TacProgram prog = buildProgram("""
                void goodG2B() {
                    float data;
                    data = 0.0F;
                    data = goodG2BSource(data);
                }
                float goodG2BSource(float data) {
                    data = 2.0F;
                    return data;
                }
                """);
        // Use the cross-TU pre-scan.
        io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore store =
                new io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore();
        store.register(prog, "src.c");
        CrossFunctionConstantPropagation.resetForTest();
        var r92 = CrossFunctionConstantPropagation.ensurePrescanned(store);
        TacFunction callerFn = findFn(prog, "goodG2B");
        TacFunction helperFn = findFn(prog, "goodG2BSource");
        assertNotNull(callerFn, "goodG2B not in r92");
        assertNotNull(helperFn, "goodG2BSource not in r92");
        // The caller's `call` (the call target)
        // should be FLOAT(2.0).
        boolean foundF2 = false;
        for (var e : r92.get(callerFn).entrySet()) {
            if (e.getKey().name().equals("call")) {
                assertEquals(
                        ConstantPropagation.ConstantValue.floatValue(2.0),
                        e.getValue(),
                        "expected call_0 = FLOAT(2.0) for R102 return propagation");
                foundF2 = true;
            }
        }
        assertTrue(foundF2, "expected a call entry in caller's cross view");
    }

    @Test
    void r102ReturnValueDemotedForAddressTakenCall() {
        // R102: the CWE-369 42-family badSource
        // pattern
        //   static int badSource(int data) {
        //       fscanf(stdin, "%d", &data);
        //       return data;
        //   }
        // has fscanf with &data (R93.2
        // address-taken). The function's return
        // value MUST be demoted to UNKNOWN even
        // though the return expression is the
        // param's name. Without the demotion,
        // R102 would propagate the param's
        // seeded value to the caller's call
        // target, suppressing the real bad()
        // finding.
        TacProgram prog = buildProgram("""
                int badSource(int data) {
                    fscanf(stdin, "%d", &data);
                    return data;
                }
                """);
        io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore store =
                new io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore();
        store.register(prog, "src.c");
        CrossFunctionConstantPropagation.resetForTest();
        var r92 = CrossFunctionConstantPropagation.ensurePrescanned(store);
        TacFunction helperFn = findFn(prog, "badSource");
        assertNotNull(helperFn);
        // data_0 (the param) is in the cross view.
        // The demotion should have set it to
        // UNKNOWN because the function's body has
        // fscanf with &data.
        boolean foundD0 = false;
        for (var e : r92.get(helperFn).entrySet()) {
            if (e.getKey().name().equals("data")
                    && e.getKey().version() == 0) {
                assertEquals(ConstantPropagation.ConstantValue.UNKNOWN,
                        e.getValue(),
                        "expected data_0 = UNKNOWN after R102 demotion");
                foundD0 = true;
            }
        }
        assertTrue(foundD0, "expected data_0 in helper's cross view");
    }
}
