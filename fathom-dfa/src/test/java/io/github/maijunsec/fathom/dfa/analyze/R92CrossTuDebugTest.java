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

import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.analyze.constant.ConstantPropagation;
import io.github.maijunsec.fathom.dfa.analyze.constant.CrossFunctionConstantPropagation;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;

/**
 * R92-1 debug: confirm that the cross-TU R91-2
 * propagates a constant from a caller TU into a callee
 * TU. The CWE-369 goodG2B virtual-dispatch family
 * (caller in 81a.cpp, callee in 81_goodG2B.cpp) is the
 * canonical target; we simulate the two-TU structure
 * here.
 */
class R92CrossTuDebugTest {

    @AfterEach
    void clear() {
        TaintChecker.resetStaticSummaries();
        io.github.maijunsec.fathom.dfa.analyze.constant.CrossFunctionConstantPropagation.resetForTest();
    }

    @Test
    void cross_tu_int_propagation() {
        // Two TUs: caller and callee.
        String callerSrc = "void goodG2B();\n"
                + "void f() {\n"
                + "    int data = 7;\n"
                + "    goodG2B(data);\n"
                + "}\n";
        String calleeSrc = "void goodG2B(int data) {\n"
                + "    int r = 100 / data;\n"
                + "}\n";
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        TacProgram callerProg = new TacBuilder().build(TacDemo.parse(callerSrc));
        TacProgram calleeProg = new TacBuilder().build(TacDemo.parse(calleeSrc));
        store.register(callerProg, "caller.c");
        store.register(calleeProg, "callee.c");
        FindingReporter reporter = new FindingReporter();
        new AnalysisEngine(store, DefaultCheckerRegistry.divideByZeroOnly(),
                reporter, new SymbolicInterpreter(),
                io.github.maijunsec.fathom.dfa.context.AnalysisConfig.builder().k(0).build()).run();
        // Find callee function and check r91Propagated.
        TacFunction callee = null;
        for (TacFunction f : calleeProg.functions()) {
            if (f.name().equals("goodG2B")) { callee = f; break; }
        }
        assertNotNull(callee);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                TaintChecker.r91PropagatedView(callee);
        System.out.println("=== R92-1 cross-TU goodG2B test ===");
        System.out.println("  callee: " + callee.name());
        if (env == null) {
            System.out.println("  env is null (R92-1 didn't populate)");
        } else {
            env.forEach((k, v) -> System.out.println("  " + k.name() + " = " + v));
        }
        reporter.findings().forEach(f -> System.out.println("  finding: "
                + f.function().name() + " " + f.message()));
        assertNotNull(env, "R92-1 should populate callee env");
        // goodG2B's data param should be propagated as INT(7).
        TacOperand.TacVar paramData = callee.parameters().get(0);
        assertEquals(ConstantPropagation.ConstantValue.intValue(7), env.get(paramData));
    }
}
