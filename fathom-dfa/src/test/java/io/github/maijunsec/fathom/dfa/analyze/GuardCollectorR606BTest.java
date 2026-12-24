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

import java.nio.file.Files;
import java.nio.file.Path;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R606-B (2026-08-11): test the new {@code GuardCollector.isInGuardedBlock}
 * helper on the canonical CWE-606 / CWE-400 GOOD case
 * (recv + sscanf + {@code if (n < MAX_LOOP) { for (i = 0; i < n; i++) }}).
 *
 * <p>Expected behaviour:
 * <ul>
 *   <li>goodB2G: the for-loop bound {@code i < n} is INSIDE the
 *       {@code if (n < MAX_LOOP)} guard. {@code isInGuardedBlock(fn, sink, "n")}
 *       should return true.</li>
 *   <li>bad:     the for-loop bound {@code i < n} is NOT inside any guard.
 *       {@code isInGuardedBlock(fn, sink, "n")} should return false.</li>
 * </ul>
 */
public class GuardCollectorR606BTest {

    @Test
    void goodB2G_isInsideGuard() throws Exception {
        TacFunction fn = loadCwe606GoodB2G("goodB2G");
        TacInstruction forBound = findForLoopBound(fn, "i", "n");
        assertNotNull(forBound, "for-loop bound `i < n` not found in goodB2G");
        assertTrue(
                GuardCollector.isInGuardedBlock(fn, forBound, "n"),
                "expected goodB2G's `i < n` to be inside the `if (n < MAX_LOOP)` guard");
    }

    @Test
    void bad_isNotInsideGuard() throws Exception {
        TacFunction fn = loadCwe606GoodB2G("CWE606_Unchecked_Loop_Condition__char_connect_socket_01_bad");
        TacInstruction forBound = findForLoopBound(fn, "i", "n");
        assertNotNull(forBound, "for-loop bound `i < n` not found in bad");
        assertFalse(
                GuardCollector.isInGuardedBlock(fn, forBound, "n"),
                "expected bad's `i < n` to NOT be inside any guard");
    }

    /**
     * Loads a function from the canonical CWE-606 test file. We pick the
     * function by exact name match. The store needs to be set up so the
     * global call graph builder doesn't fail; the helper itself doesn't
     * need the store at all, but the function construction does.
     */
    private TacFunction loadCwe606GoodB2G(String funcName) throws Exception {
        Path p = Path.of("D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
                + "/C/testcases/CWE606_Unchecked_Loop_Condition/"
                + "CWE606_Unchecked_Loop_Condition__char_connect_socket_01.c");
        String src = Files.readString(p);
        String srcP = JulietSupport.withHeader(src, p.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(srcP));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, p.toAbsolutePath().toString());
        // Force the call graph to build; ignore the result.
        new GlobalCallGraphBuilder(store).build();
        for (TacFunction fn : prog.functions()) {
            if (funcName.equals(fn.name())) return fn;
        }
        throw new IllegalStateException("function not found: " + funcName);
    }

    /**
     * Locates the for-loop bound instruction. The CWE-606 / CWE-400 pattern
     * is `for (i = 0; i < n; i++)` — the comparison `i < n` is a BinaryOp
     * with target `_tmp_for_cond_N` (or similar) and the Branch terminator
     * of the for-loop body uses that target.
     *
     * <p>For B-step, we look for any BinaryOp with the form
     * {@code (i) < (n)} (or vice versa) — that's the bound.</p>
     */
    private TacInstruction findForLoopBound(TacFunction fn, String lhsName, String rhsName) {
        for (TacBasicBlock b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo) {
                    if (namesMatch(bo.left(), lhsName)
                            && namesMatch(bo.right(), rhsName)) {
                        return ins;
                    }
                    if (namesMatch(bo.left(), rhsName)
                            && namesMatch(bo.right(), lhsName)) {
                        return ins;
                    }
                }
            }
        }
        return null;
    }

    private boolean namesMatch(io.github.maijunsec.fathom.tac.ir.TacOperand op, String name) {
        if (op instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar v) {
            return name.equals(v.name()) || name.equals(v.name() + "_" + v.version());
        }
        return false;
    }
}
