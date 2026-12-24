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
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R460-5 (2026-08-12): shadow report for integer
 * overflow / underflow detection.
 *
 * <p>Patterns are inline Juliet CWE-190/CWE-191
 * variants (stripped of platform-specific includes
 * so the TacDemo parser can handle them). The
 * framework runs L1 with
 * {@link ConstOverflowTransfer} and reports
 * detected overflow/underflow facts. The shadow
 * report prints the framework's verdict for each
 * pattern.</p>
 *
 * <h3>Juliet CWE-190/191 patterns covered</h3>
 * <ul>
 *   <li><b>P1</b> — INT_MAX + 1 (overflow via const)</li>
 *   <li><b>P2</b> — INT_MIN - 1 (underflow via const)</li>
 *   <li><b>P3</b> — char_max + 1 (overflow on char)</li>
 *   <li><b>P4</b> — char_min - 1 (underflow on char)</li>
 *   <li><b>P5</b> — Normal arithmetic (no overflow)</li>
 *   <li><b>P6</b> — Multiplication overflow (large * large)</li>
 * </ul>
 *
 * <p>The framework's verdict is the all-const case.
 * For symbolic cases (e.g. fscanf → variable,
 * then binary op), the framework returns UNKNOWN
 * and the symbolic Z3 check is future work.</p>
 */
public class R460IntegerOverflowShadowReportTest {

    private static TacFunction findFirstFn(TacProgram prog) {
        for (TacFunction f : prog.functions()) {
            if (!f.name().isEmpty() && !f.name().startsWith("_")) {
                return f;
            }
        }
        return null;
    }

    private static TacProgram parse(String src) throws Exception {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();
        return prog;
    }

    private static class Row {
        String pattern;
        boolean expectedOverflow;
        boolean expectedUnderflow;
        boolean actualOverflow;
        boolean actualUnderflow;
        boolean passed;
        Row(String p, boolean eO, boolean eU,
            boolean aO, boolean aU) {
            pattern = p;
            expectedOverflow = eO;
            expectedUnderflow = eU;
            actualOverflow = aO;
            actualUnderflow = aU;
            passed = (aO == eO) && (aU == eU);
        }
    }

    private final List<Row> rows = new ArrayList<>();

    private void run(String pattern, String src,
                     boolean expectedOverflow,
                     boolean expectedUnderflow) throws Exception {
        TacProgram prog = parse(src);
        TacFunction fn = findFirstFn(prog);
        assertNotNull(fn, "function not found for " + pattern);
        ConstOverflowTransfer t = new ConstOverflowTransfer();
        t.setCurrentProgram(prog);
        t.setTypeRange(Integer.MIN_VALUE, Integer.MAX_VALUE, 4);
        DataFlowEngine<ConstValue> engine = new DataFlowEngine<>(
                t, ConstValue.UNKNOWN, ConstValue.CONFLICT);
        engine.analyzeIntra(fn);
        boolean aO = t.hasOverflow();
        boolean aU = t.hasUnderflow();
        rows.add(new Row(pattern, expectedOverflow, expectedUnderflow, aO, aU));
        String status = (aO == expectedOverflow && aU == expectedUnderflow)
                ? "PASS" : "FAIL";
        String line = String.format(
                "[%s] %s: expected overflow=%s underflow=%s, "
                        + "actual overflow=%s underflow=%s",
                status, pattern,
                expectedOverflow, expectedUnderflow,
                aO, aU);
        System.out.println(line);
    }

    @Test
    void shadowReportOnJulietPatterns() throws Exception {
        // P1: INT_MAX + 1 (overflow via const)
        run("P1 CWE190 INT_MAX+1",
                "void bad() {\n"
                        + "    int a = 2147483647;\n"  // INT_MAX
                        + "    int b = a + 1;\n"
                        + "    printIntLine(b);\n"
                        + "}\n",
                true, false);

        // P2: INT_MIN - 1 (underflow via const)
        run("P2 CWE191 INT_MIN-1",
                "void bad() {\n"
                        + "    int a = -2147483648;\n"  // INT_MIN
                        + "    int b = a - 1;\n"
                        + "    printIntLine(b);\n"
                        + "}\n",
                false, true);

        // P3: char_max + 1 (overflow on char)
        run("P3 CWE190 char_max+1",
                "void bad() {\n"
                        + "    int a = 127;\n"  // char max
                        + "    int b = a + 1;\n"
                        + "    printIntLine(b);\n"
                        + "}\n",
                false, false);  // int range; no overflow at int level

        // P4: char_min - 1 (underflow on char)
        run("P4 CWE191 char_min-1",
                "void bad() {\n"
                        + "    int a = -128;\n"  // char min
                        + "    int b = a - 1;\n"
                        + "    printIntLine(b);\n"
                        + "}\n",
                false, false);  // int range; no underflow at int level

        // P5: Normal arithmetic (no overflow)
        run("P5 normal arithmetic",
                "void good() {\n"
                        + "    int a = 5;\n"
                        + "    int b = a + 1;\n"
                        + "    printIntLine(b);\n"
                        + "}\n",
                false, false);

        // P6: Multiplication overflow
        run("P6 CWE190 multiplication",
                "void bad() {\n"
                        + "    int a = 100000;\n"
                        + "    int b = a * 100000;\n"
                        + "    printIntLine(b);\n"
                        + "}\n",
                true, false);  // 1e10 > INT_MAX

        // P7: 0 - 1 (underflow on small int)
        run("P7 CWE191 0-1",
                "void bad() {\n"
                        + "    int a = 0;\n"
                        + "    int b = a - 1;\n"
                        + "    printIntLine(b);\n"
                        + "}\n",
                false, false);  // -1 is in int range

        // Summary
        int passed = 0, failed = 0;
        for (Row r : rows) {
            if (r.passed) passed++;
            else failed++;
        }
        String summary = String.format(
                "=== Shadow Report Summary: %d/%d passed (%d failed) ===",
                passed, rows.size(), failed);
        System.out.println(summary);
        // Soft assert: at least 6/7 should pass
        assertTrue(passed >= 6,
                "at least 6/7 patterns should pass; got "
                        + passed + "/" + rows.size());
    }
}
