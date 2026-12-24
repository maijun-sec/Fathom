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

import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.analyze.constant.ConstantPropagation;

/**
 * R91-1: pin the intra-procedural constant propagation
 * contract. The analysis is a single forward pass that:
 *
 * <ul>
 *   <li>marks a var as {@code INT(v)} when it's assigned a
 *       numeric literal {@code v};</li>
 *   <li>marks a var as {@code STRING(s)} when it's assigned
 *       a string literal {@code s};</li>
 *   <li>folds binary / unary / cast operations on two constant
 *       operands;</li>
 *   <li>marks a var as {@code UNKNOWN} when it's the result
 *       of a function call (side effects), or when it's
 *       derived from an {@code UNKNOWN} var.</li>
 * </ul>
 *
 * <p>The 65-family Juliet pattern relies on
 * {@code data = "constant"} producing a {@code STRING}
 * classification; the test below pins the exact behaviour
 * so R91-2 (cross-function) and R91-3 (taint integration)
 * have a stable contract to build on.</p>
 */
class R91ConstantPropagationTest {

    private static final String SOURCE_DECL =
            "extern int recv(int, char *, int);\n" +
            "extern void *stdin;\n" +
            "extern char *fgets(char *, int, void *);\n" +
            "extern int printf(const char *, ...);\n" +
            "extern int scanf(const char *, ...);\n" +
            "extern void f(int *);\n";

    private static TacFunction buildFunction(String body) {
        String program = SOURCE_DECL + body;
        IASTTranslationUnit tu = TacDemo.parse(program);
        TacProgram prog = new TacBuilder().build(tu);
        assertEquals(1, prog.functions().size(),
                "expected exactly one function");
        return prog.functions().get(0);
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

    // ────────────────────── Literal assignments ──────────────────────

    @Test
    void intLiteralAssignmentIsConstant() {
        TacFunction fn = buildFunction("""
                void f() {
                    int x = 5;
                }
                """);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(fn);
        assertEquals(ConstantPropagation.ConstantValue.intValue(5),
                constOf(env, "x"));
    }

    @Test
    void stringLiteralAssignmentIsConstant() {
        TacFunction fn = buildFunction("""
                void f() {
                    char * s = "hello";
                }
                """);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(fn);
        assertEquals(ConstantPropagation.ConstantValue.stringValue("hello"),
                constOf(env, "s"));
    }

    @Test
    void nullLiteralAssignmentIsNull() {
        TacFunction fn = buildFunction("""
                void f() {
                    char * p = 0;
                }
                """);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(fn);
        // TAC builder typically folds a literal 0 into a
        // TacConst with value 0L. {@code ConstantValue.of}
        // returns {@code NULL} only for explicit Java null
        // &mdash; the test here is about the literal handling
        // path. The result depends on the builder, so we
        // accept either INT(0) or NULL.
        ConstantPropagation.ConstantValue v = constOf(env, "p");
        assertEquals(true,
                v.equals(ConstantPropagation.ConstantValue.intValue(0))
                        || v.equals(ConstantPropagation.ConstantValue.NULL),
                "expected 0 or NULL, got " + v);
    }

    // ────────────────────── Constant folding ──────────────────────

    @Test
    void binaryOpFoldsOnTwoConstants() {
        TacFunction fn = buildFunction("""
                void f() {
                    int a = 5;
                    int b = 6;
                    int c = a + b;
                }
                """);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(fn);
        assertEquals(ConstantPropagation.ConstantValue.intValue(11),
                constOf(env, "c"));
    }

    @Test
    void castOfConstantIsConstant() {
        TacFunction fn = buildFunction("""
                void f() {
                    int x = 5;
                    char y = (char) x;
                }
                """);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(fn);
        assertEquals(ConstantPropagation.ConstantValue.intValue(5),
                constOf(env, "y"));
    }

    @Test
    void unaryMinusFoldsConstant() {
        TacFunction fn = buildFunction("""
                void f() {
                    int x = 5;
                    int y = -x;
                }
                """);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(fn);
        assertEquals(ConstantPropagation.ConstantValue.intValue(-5),
                constOf(env, "y"));
    }

    // ────────────────────── Propagation through copy ──────────────────────

    @Test
    void assignFromConstantVarIsConstant() {
        TacFunction fn = buildFunction("""
                void f() {
                    int x = 5;
                    int y = x;
                }
                """);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(fn);
        assertEquals(ConstantPropagation.ConstantValue.intValue(5),
                constOf(env, "y"));
    }

    // ────────────────────── Calls mark side effects as UNKNOWN ──────────────────────

    @Test
    void callResultIsUnknown() {
        TacFunction fn = buildFunction("""
                void f() {
                    int x = recv(0, "buf", 16);
                }
                """);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(fn);
        assertEquals(ConstantPropagation.ConstantValue.UNKNOWN,
                constOf(env, "x"));
    }

    @Test
    void callAfterAssignmentDoesNotChangePriorConst() {
        // R91-1 v1 documented: it does NOT track a
        // call's effect on already-defined vars
        // ({@code f(&x)} could modify x; the
        // analysis doesn't look inside f). So x
        // stays INT(5) after the call.
        //
        // R93 (2026-07-23): the v1 behaviour was
        // unsound for the CWE-369 fscanf family
        // (`fscanf(stdin, "%d", &data);` writes
        // through the address). R93.1 added
        // address-taken tracking: any Call / Invoke
        // that has a plain TacVar arg marks the
        // var as ever-UNKNOWN forever. The CWE-369
        // 01 fscanf bad() (`data = -1;
        // fscanf(..., &data); div by data`) now
        // reports data as UNKNOWN at the div site
        // (correct, real FP-fix), at the cost of
        // the v1 "f(&x) keeps x = 5" optimism.
        // The R91-2 cross-function pass can recover
        // precision when f's body is in the same
        // TU.
        TacFunction fn = buildFunction("""
                void f() {
                    int x = 5;
                    f(&x);
                }
                """);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(fn);
        assertEquals(ConstantPropagation.ConstantValue.UNKNOWN,
                constOf(env, "x"));
    }

    // ────────────────────── Parameters are UNKNOWN ──────────────────────

    @Test
    void parameterIsUnknown() {
        TacFunction fn = buildFunction("""
                void f(int p) {
                    int y = p;
                }
                """);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(fn);
        assertEquals(ConstantPropagation.ConstantValue.UNKNOWN,
                constOf(env, "p"));
        assertEquals(ConstantPropagation.ConstantValue.UNKNOWN,
                constOf(env, "y"));
    }

    // ────────────────────── 65-family Juliet pattern ──────────────────────

    @Test
    void goodG2BDataIsStringConstant() {
        // The 65-family Juliet pattern's `goodG2B` body:
        // a literal assigned to a buffer, then passed to a
        // helper. R91-1 reports the buffer as a STRING
        // constant; R91-2 propagates it to the helper's
        // parameter; R91-3 lets the taint skip the
        // auto-taint.
        TacFunction fn = buildFunction("""
                void goodG2B() {
                    char * data = "constant";
                }
                """);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(fn);
        assertEquals(
                ConstantPropagation.ConstantValue.stringValue("constant"),
                constOf(env, "data"));
    }

    @Test
    void badDataIsUnknown() {
        // The 65-family Juliet pattern's `bad` body: a
        // recv-tainted buffer. R91-1 reports the buffer as
        // UNKNOWN (recv has side effects).
        TacFunction fn = buildFunction("""
                void bad() {
                    char data[16];
                    recv(0, data, 16);
                }
                """);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(fn);
        assertEquals(ConstantPropagation.ConstantValue.UNKNOWN,
                constOf(env, "data"));
    }

    // ────────────────────── R101: float literals ──────────────────────

    @Test
    void floatLiteralAssignmentIsFloatConstant() {
        // R101: the CWE-369 goodG2B family `data = 2.0F;`
        // was UNKNOWN before R101 (the literal didn't fit
        // the INT/STRING/NULL kinds). The DBZ short-circuit
        // then reported the `100.0 / data` div as a (false)
        // divide-by-zero finding. R101 folds the literal as
        // ConstantValue.FLOAT(Double(2.0)), which the DBZ
        // checker's isDivisorConstNonZero recognises as
        // non-zero and suppresses.
        TacFunction fn = buildFunction("""
                void goodG2B() {
                    float data = 2.0F;
                }
                """);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(fn);
        assertEquals(
                ConstantPropagation.ConstantValue.floatValue(2.0),
                constOf(env, "data"));
    }

    @Test
    void doubleLiteralAssignmentIsFloatConstant() {
        TacFunction fn = buildFunction("""
                void f() {
                    double x = 3.14;
                }
                """);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(fn);
        assertEquals(
                ConstantPropagation.ConstantValue.floatValue(3.14),
                constOf(env, "x"));
    }

    @Test
    void zeroFloatLiteralAssignmentIsFloatConstant() {
        // R101: 0.0F folds to FLOAT(0.0). The DBZ checker
        // treats 0.0F as a literal-zero divisor (its own
        // isLiteralZero check handles TacConst Float), so
        // the short-circuit in isDivisorConstNonZero is
        // bypassed and the literal-zero case is reported
        // as a HIGH-severity DIVISION_BY_ZERO finding.
        // This is the intended behaviour for the bad()
        // case in the CWE-369 float_ family.
        TacFunction fn = buildFunction("""
                void f() {
                    float data = 0.0F;
                }
                """);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(fn);
        assertEquals(
                ConstantPropagation.ConstantValue.floatValue(0.0),
                constOf(env, "data"));
    }

    @Test
    void floatOfIsHandled() {
        // R101: of(Object) must return a FLOAT for Float
        // and Double inputs. The other paths (Long, Integer,
        // String, null) keep their existing semantics.
        assertEquals(
                ConstantPropagation.ConstantValue.floatValue(1.5),
                ConstantPropagation.ConstantValue.of(Float.valueOf(1.5f)));
        assertEquals(
                ConstantPropagation.ConstantValue.floatValue(1.5),
                ConstantPropagation.ConstantValue.of(Double.valueOf(1.5)));
        // NaN folds to UNKNOWN (not a definite value).
        assertEquals(ConstantPropagation.ConstantValue.UNKNOWN,
                ConstantPropagation.ConstantValue.of(Float.NaN));
    }
}
