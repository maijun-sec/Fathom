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

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import io.github.maijunsec.fathom.dfa.solver.TacToZ3;
import io.github.maijunsec.fathom.dfa.solver.Z3Solver;

/**
 * R35 debug: confirm GuardCollector picks up the guard from a
 * Juliet-style `if (data < CHAR_MAX) { data + 1 }` pattern, and
 * that the Z3 sign-change hypothesis returns UNSAT under that
 * guard (so the finding is suppressed). Two scenarios:
 *   1) goodB2G-style: dynamic data + guard → expect UNSAT (suppress)
 *   2) bad-style:    dynamic data, no guard → expect SAT (don't suppress)
 */
class GuardCollectorR35DebugTest {
    @Test
    void goodB2G_with_guard() throws Exception {
        // mimic goodB2G: input via fscanf, then guarded add
        String src = "int fscanf(); void printHexCharLine(int c) {}\n"
                   + "void goodB2G() {\n"
                   + "    char data = ' ';\n"
                   + "    fscanf(0, \"%c\", &data);\n"
                   + "    if (data < 127) {\n"
                   + "        char result = data + 1;\n"
                   + "        printHexCharLine((int)result);\n"
                   + "    } else {\n"
                   + "        printHexCharLine(-1);\n"
                   + "    }\n"
                   + "}\n";
        runQuery("goodB2G", src);
    }

    @Test
    void bad_no_guard() throws Exception {
        String src = "int fscanf(); void printHexCharLine(int c) {}\n"
                   + "void bad() {\n"
                   + "    char data = ' ';\n"
                   + "    fscanf(0, \"%c\", &data);\n"
                   + "    char result = data + 1;\n"
                   + "    printHexCharLine((int)result);\n"
                   + "}\n";
        runQuery("bad", src);
    }

    @Test
    void goodG2B_const() throws Exception {
        // mimic goodG2B: data = 2 (small constant), no guard
        String src = "void printHexCharLine(int c) {}\n"
                   + "void goodG2B() {\n"
                   + "    char data = 2;\n"
                   + "    char result = data + 1;\n"
                   + "    printHexCharLine((int)result);\n"
                   + "}\n";
        runQuery("goodG2B", src);
    }

    private void runQuery(String label, String src) throws Exception {
        TacFunction fn = new TacBuilder().build(TacDemo.parse(src)).functions().get(1);
        System.out.println("=== " + label + " IR ===");
        for (var block : fn.blocks()) {
            System.out.println("--- block " + block.label() + " ---");
            for (var ins : block.instructions()) {
                System.out.println("  " + ins);
            }
        }
        // pick the + BinaryOp (skip fscanf/print call args)
        TacInstruction.BinaryOp target = null;
        for (var block : fn.blocks()) {
            for (var ins : block.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.PLUS) {
                    target = bo; // last one wins
                }
            }
        }
        if (target == null) {
            System.out.println("=== no PLUS BinaryOp; aborting");
            return;
        }
        final TacInstruction.BinaryOp bo = target;
        System.out.println("=== target binop: " + bo);
        Set<String> names = new HashSet<>();
        if (bo.left() instanceof TacOperand.TacVar lv) names.add(lv.name());
        if (bo.right() instanceof TacOperand.TacVar rv) names.add(rv.name());
        List<SuspiciousPath.PathCondition> pcs = GuardCollector.collectFor(fn, bo, names);
        System.out.println("=== collected " + pcs.size() + " path conditions:");
        for (var pc : pcs) {
            System.out.println("  " + pc);
        }
        if (!Z3Solver.isAvailable()) {
            System.out.println("=== Z3 not available, skip query");
            return;
        }
        try {
            Z3Solver.withContext(() -> {
                Map<String, Object> cache = Z3Solver.newVarCache();
                Object l = TacToZ3.operand(bo.left(), cache);
                Object r = TacToZ3.operand(bo.right(), cache);
                if (l == null || r == null) {
                    System.out.println("=== operand translation failed (l="
                            + l + ", r=" + r + "); aborting");
                    return null;
                }
                Object noOv = Z3Solver.invokeContext("mkBVAddNoOverflow", l, r, Boolean.TRUE);
                if (noOv == null) {
                    System.out.println("=== mkBVAddNoOverflow returned null; aborting");
                    return null;
                }
                Object overflow = Z3Solver.invokeContext("mkNot", noOv);
                List<Object> constraints = new ArrayList<>();
                for (var pc : pcs) {
                    Object c = TacToZ3.translatePathCondition(pc, cache);
                    if (c != null) constraints.add(c);
                }
                constraints.add(overflow);
                Object solver = Z3Solver.freshSolver();
                if (solver == null) {
                    System.out.println("=== freshSolver returned null; aborting");
                    return null;
                }
                int added = Z3Solver.addAll(solver, constraints);
                System.out.println("=== Z3 added " + added + " constraints");
                try {
                    Method checkM = solver.getClass().getMethod("check");
                    Object status = checkM.invoke(solver);
                    String s = String.valueOf(status);
                    boolean isSat = s.contains("SATISFIABLE") && !s.contains("UNSATISFIABLE");
                    System.out.println("=== Z3 overflow query result: " + s
                            + " => " + (isSat ? "SAT (don't suppress)" : "UNSAT (suppress)"));
                } catch (ReflectiveOperationException roe) {
                    System.out.println("=== Z3 check reflection failed: " + roe);
                }
                return null;
            });
        } catch (Exception e) {
            System.out.println("=== Z3 context failed: " + e);
        }
    }
}
