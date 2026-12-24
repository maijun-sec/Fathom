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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R460-4b (2026-08-11): shadow-mode integration test on
 * a Juliet-like CWE-78 OS Command Injection pattern.
 *
 * <p>The test mimics the Juliet
 * {@code CWE78_OS_Command_Injection__char_connect_socket_execlp_01.c}
 * pattern but stripped of platform-specific includes so
 * the TAC parser can handle it. The pattern is:</p>
 *
 * <pre>
 *   void bad(int data) {
 *       // ... recv sets up data ...
 *       execlp("sh", "sh", "-c", data);
 *   }
 * </pre>
 *
 * <p>The legacy TaintChecker would flag the {@code execlp}
 * call (arg 3) as tainted. The shadow test verifies that
 * the R460 framework, given a tainted seed for {@code data},
 * reaches the same verdict at the same call site.</p>
 *
 * <p>This is the "Step 3" of R460-4b: validating that the
 * framework's taint propagation is equivalent to the
 * legacy checker on a representative Juliet pattern.
 * A future round (R460-5/6) will port the legacy
 * propagator hooks (strcpy, sprintf, ...) and source
 * detectors (recv, fscanf, getenv) into the framework.</p>
 */
public class R460TaintShadowJulietTest {

    private static TacInstruction.Call findCallByCalleeName(
            TacFunction fn, String calleeName) {
        for (TacBasicBlock b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Call c) {
                    if (c.function() instanceof TacOperand.TacVar tv
                            && calleeName.equals(tv.name())) {
                        return c;
                    }
                }
            }
        }
        return null;
    }

    private static TacFunction buildBad(String source) throws Exception {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(source));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();
        TacFunction fn = null;
        for (TacFunction f : prog.functions()) {
            // Find the first user-defined function (skip
            // any helpers the builder may add).
            if (!f.name().isEmpty() && !f.name().startsWith("_")) {
                fn = f;
                break;
            }
        }
        assertNotNull(fn, "function not found");
        return fn;
    }

    @Test
    void julietPatternTaintFlowsToExeclpArg() throws Exception {
        // The Juliet CWE-78 _bad pattern: data is a
        // function param, execlp uses data as the
        // command argument. The legacy TaintChecker
        // reports a finding at the execlp call.
        String src = ""
                + "void bad(char *data) {\n"
                + "    execlp(\"sh\", \"sh\", \"-c\", data);\n"
                + "}\n";
        TacFunction fn = buildBad(src);
        // Seed `data` as tainted (simulating: data was
        // filled by recv from an untrusted source).
        Map<TacOperand.TacVar, TaintValue> paramInit = new LinkedHashMap<>();
        for (TacOperand.TacVar p : fn.parameters()) {
            paramInit.put(p, TaintValue.tainted(new TaintSource(
                    "seed", p.name(), p.version(), "mock-recv", 0)));
        }
        DataFlowEngine<TaintValue> engine = new DataFlowEngine<>(
                new TaintFlowTransfer(), TaintValue.TOP, TaintValue.BOTTOM);
        Map<TacOperand.TacVar, TaintValue> facts =
                engine.analyzeIntra(fn, paramInit);

        // Find the execlp call.
        TacInstruction.Call execlp =
                findCallByCalleeName(fn, "execlp");
        assertNotNull(execlp, "execlp call not found");

        // The 4th argument (index 3) is `data`. The
        // framework's fact on the 4th-arg's var should
        // be TAINTED.
        assertTrue(execlp.arguments().size() >= 4,
                "execlp should have 4 args; got "
                        + execlp.arguments().size());
        TacOperand fourthArg = execlp.arguments().get(3);
        assertTrue(fourthArg instanceof TacOperand.TacVar,
                "4th arg should be a var");
        TacOperand.TacVar fourthVar = (TacOperand.TacVar) fourthArg;
        TaintValue argFact = facts.get(fourthVar);
        // The TAC may rename `data` to `data_0` or
        // similar; the framework's fact map uses the
        // same names. Try direct lookup first, then
        // name-only fallback.
        if (argFact == null) {
            for (Map.Entry<TacOperand.TacVar, TaintValue> e :
                    facts.entrySet()) {
                if (e.getKey().name().equals(fourthVar.name())) {
                    argFact = e.getValue();
                    break;
                }
            }
        }
        assertNotNull(argFact,
                "no fact for execlp 4th arg; var=" + fourthVar);
        assertTrue(argFact.isTainted(),
                "execlp 4th arg should be tainted; got " + argFact);

        // Run the shadow comparator.
        List<TaintShadowComparator.ExpectedSink> expected =
                new ArrayList<>();
        expected.add(new TaintShadowComparator.ExpectedSink(
                execlp, 3));
        TaintShadowComparator comp = new TaintShadowComparator();
        TaintShadowComparator.Report r = comp.compare(
                fn, facts, expected);
        assertEquals(1, r.rows.size());
        assertEquals(0, r.regressionCount,
                "shadow agrees on the execlp finding");
        assertSame(TaintShadowComparator.Verdict.AGREE,
                r.rows.get(0).verdict);
    }

    @Test
    void julietPatternCleanSourceNoFinding() throws Exception {
        // Same pattern but with a literal source (not
        // tainted). The framework should report CLEAN
        // at the execlp 4th arg.
        String src = ""
                + "void goodG2B(char *data) {\n"
                + "    data = \"ls\";\n"
                + "    execlp(\"sh\", \"sh\", \"-c\", data);\n"
                + "}\n";
        TacFunction fn = buildBad(src);
        // Don't seed param as tainted.
        DataFlowEngine<TaintValue> engine = new DataFlowEngine<>(
                new TaintFlowTransfer(), TaintValue.TOP, TaintValue.BOTTOM);
        Map<TacOperand.TacVar, TaintValue> facts =
                engine.analyzeIntra(fn);
        // After Assign data = "ls" (TacConst), data's
        // fact is CLEAN. The execlp 4th arg inherits.
        TacInstruction.Call execlp =
                findCallByCalleeName(fn, "execlp");
        assertNotNull(execlp, "execlp call not found");
        TacOperand fourthArg = execlp.arguments().get(3);
        assertTrue(fourthArg instanceof TacOperand.TacVar,
                "4th arg should be a var");
        TacOperand.TacVar fourthVar = (TacOperand.TacVar) fourthArg;
        TaintValue argFact = facts.get(fourthVar);
        if (argFact == null) {
            for (Map.Entry<TacOperand.TacVar, TaintValue> e :
                    facts.entrySet()) {
                if (e.getKey().name().equals(fourthVar.name())) {
                    argFact = e.getValue();
                    break;
                }
            }
        }
        // The goodG2B case is CLEAN (not tainted) —
        // the legacy TaintChecker would NOT report
        // here. The framework should agree.
        if (argFact != null) {
            assertTrue(argFact.isClean() || argFact.isTop(),
                    "goodG2B execlp 4th arg should be CLEAN/TOP; got "
                            + argFact);
        }
    }

    @Test
    void shadowReportToStringFormat() {
        TaintShadowComparator.Report r = new TaintShadowComparator.Report(
                new ArrayList<>());
        String s = r.toString();
        assertTrue(s.contains("ShadowReport"),
                "Report.toString should contain 'ShadowReport'; got " + s);
        assertTrue(s.contains("equivalent="),
                "Report.toString should contain 'equivalent='; got " + s);
    }
}
