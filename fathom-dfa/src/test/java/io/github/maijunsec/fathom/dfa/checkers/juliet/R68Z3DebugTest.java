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
package io.github.maijunsec.fathom.dfa.checkers.juliet;

import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.solver.Z3Solver;

/**
 * R68 debug: directly check if the outOfRange Z3 query
 * for the BAD `data = fscanf; data + 1` pattern returns SAT.
 */
public class R68Z3DebugTest {
    @Test
    public void testOutOfRangeQuery() {
        Z3Solver.withContext(() -> {
            try {
                Object data_1 = Z3Solver.invokeContext("mkBVConst", "data_1", 32);
                Object one = Z3Solver.invokeContext("mkBV", 1, 32);
                Object result = Z3Solver.invokeContext("mkBVAdd", data_1, one);
                System.out.println("result = " + result);
                Object min_128 = Z3Solver.invokeContext("mkBV", -128, 32);
                Object max_127 = Z3Solver.invokeContext("mkBV", 127, 32);
                Object ltMin = Z3Solver.invokeContext("mkBVSLT", result, min_128);
                Object gtMax = Z3Solver.invokeContext("mkBVSGT", result, max_127);
                System.out.println("ltMin = " + ltMin);
                System.out.println("gtMax = " + gtMax);
                java.util.List<Object> orArgs = new java.util.ArrayList<>();
                orArgs.add(ltMin);
                orArgs.add(gtMax);
                Object outOfRange = Z3Solver.invokeVarargsContext("mkOr", orArgs);
                System.out.println("outOfRange = " + outOfRange);
                Object s = Z3Solver.invokeContext("mkSolver");
                ClassLoader z3Loader = s.getClass().getClassLoader();
                Class<?> exprCls = Class.forName("com.microsoft.z3.Expr", false, z3Loader);
                Object exprs = java.lang.reflect.Array.newInstance(exprCls, 1);
                java.lang.reflect.Array.set(exprs, 0, outOfRange);
                s.getClass().getMethod("add", exprs.getClass()).invoke(s, exprs);
                Object status = s.getClass().getMethod("check").invoke(s);
                System.out.println("status = " + status);
                if (!"UNSATISFIABLE".equals(status.toString())) {
                    Object model = s.getClass().getMethod("getModel").invoke(s);
                    java.lang.reflect.Method evalMethod = null;
                    for (java.lang.reflect.Method m : model.getClass().getMethods()) {
                        if (m.getName().equals("eval") && m.getParameterCount() == 2
                                && m.getParameterTypes()[0] == exprCls) {
                            evalMethod = m;
                            break;
                        }
                    }
                    if (evalMethod != null) {
                        Object dataModel = evalMethod.invoke(model, data_1, true);
                        Object resultModel = evalMethod.invoke(model, result, true);
                        System.out.println("data_1 = " + dataModel);
                        System.out.println("result = " + resultModel);
                    }
                }
            } catch (Throwable t) {
                t.printStackTrace();
            }
            return null;
        });
    }
}
