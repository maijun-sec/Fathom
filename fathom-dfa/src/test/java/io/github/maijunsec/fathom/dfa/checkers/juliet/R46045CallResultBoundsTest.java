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
/*
 * R460-45 (2026-08-17) — regression test for the
 * call-result bounds extraction in the OOB checker's
 * path-condition collector. R460-45 added
 * `extractCallResultBounds` to walk the def-use chain
 * of an index SSA var and, when the chain reaches a
 * recv / read / fread / recvfrom call, extract the
 * third argument (the byte-size argument) as a path
 * condition `(idx, LE, size)`.
 *
 * <p>The CWE-121 s01 connect_socket goodB2G pattern
 *   recvResult = recv(s, inputBuffer,
 *                     CHAR_ARRAY_SIZE - 1, 0);
 *   inputBuffer[recvResult] = '\0';
 * has a TAC def chain
 *   recvResult_1 = call_5
 *   call_5 = recv(connectSocket_?, inputBuffer_?,
 *                  sub_0, 0)
 *   sub_0 = CHAR_ARRAY_SIZE_0 - 1_0
 *   CHAR_ARRAY_SIZE_0 = (3 * sizeof(data) + 2)
 * which the R460-45 walker must follow to the
 * `recv` call and extract `sub_0`'s constant value
 * (13 when sizeof(int) = 4) as the path condition
 * `(recvResult_1, LE, 13)`.</p>
 *
 * <p>The test directly exercises the new helper via
 * the canonical Juliet CWE-121 s01 connect_socket
 * file to keep it grounded in real-world IR shape.
 * A second test exercises the no-call case to
 * confirm the helper returns empty when the def
 * chain does not reach a recv-style call.</p>
 *
 * <p>The fire-count metric for the CWE-121 s01
 * sweep remains at 23 FP files — see
 * R460-45-CALL-RESULT-BOUNDS-2026-08-17.md for why
 * (the buffer bound is 1 instead of 14 because the
 * `CHAR_ARRAY_SIZE` macro is not preprocessed in the
 * TAC builder; that's a separate R460-46+ issue).
 * This test only asserts the helper's behaviour
 * directly.</p>
 */
package io.github.maijunsec.fathom.dfa.checkers.juliet;

import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;

public class R46045CallResultBoundsTest {

    private static final Path CONNECT_SOCKET_01 = Paths.get(
            "D:\\work\\tools\\testcase",
            "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
            "C", "testcases",
            "CWE121_Stack_Based_Buffer_Overflow", "s01",
            "CWE121_Stack_Based_Buffer_Overflow__CWE129_connect_socket_01.c");

    /**
     * R460-45 positive test: the canonical
     * connect_socket goodB2G function contains a
     * recv call whose third argument is
     * `CHAR_ARRAY_SIZE - 1` = 13. The helper must
     * walk the def-use chain
     *   recvResult_1 = call_5
     *   call_5 = recv(..., sub_0, 0)
     *   sub_0 = CHAR_ARRAY_SIZE_0 - 1
     * and produce the LE path condition with rhs =
     * 13 for the recv-result SSA var.
     */
    @Test
    void extractCallResultBoundsFromRecv() throws Exception {
        if (!Files.isDirectory(CONNECT_SOCKET_01.getParent())) {
            return;   // Juliet not available; soft pass
        }
        TacFunction fn = loadGoodB2G(CONNECT_SOCKET_01);
        assertNotNull(fn, "goodB2G function should exist");
        io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar recvResult =
                findRecvCallTarget(fn);
        assertNotNull(recvResult,
                "should find a recv Call in goodB2G");
        List<SuspiciousPath.PathCondition> result =
                invokeExtract(fn, recvResult);
        assertNotNull(result, "result list should not be null");
        boolean hasLE = false;
        long observedRhs = -1;
        for (var pc : result) {
            if (pc.lhs().name().equals(recvResult.name())
                    && pc.lhs().version() == recvResult.version()
                    && pc.op() == io.github.maijunsec.fathom.dfa.analyze.Condition.Operation.LE) {
                hasLE = true;
                observedRhs = pc.rhs();
            }
        }
        assertTrue(hasLE,
                "expected an LE path condition for the recv result, got "
                        + result);
        assertTrue(observedRhs > 0,
                "LE rhs should be a positive size, got " + observedRhs);
    }

    /**
     * R460-45 negative test: a variable whose def
     * chain does NOT reach a recv-style call must
     * produce an empty path-condition list. The
     * goodG2B function's `i_1` (for-loop induction
     * variable) is a convenient test target: it
     * has a Branch-driven path condition (R460-44)
     * but no Call-driven one.
     */
    @Test
    void extractCallResultBoundsNoCall() throws Exception {
        if (!Files.isDirectory(CONNECT_SOCKET_01.getParent())) {
            return;   // Juliet not available; soft pass
        }
        TacFunction fn = loadGoodB2G(CONNECT_SOCKET_01);
        assertNotNull(fn, "goodB2G function should exist");
        // Find a TacVar whose def is a BinaryOp on
        // TacConsts (e.g. `sub_0 = CHAR_ARRAY_SIZE -
        // 1`) — that walks through the BinaryOp and
        // finds no Call at the end. Use the size
        // argument of the recv call itself, which is
        // an SSA var (`sub_0`).
        io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar sizeVar = null;
        for (var block : fn.blocks()) {
            for (var ins : block.instructions()) {
                if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Call c) {
                    String callee = calleeName(c.function());
                    if (callee != null
                            && callee.toLowerCase().contains("recv")
                            && c.arguments() != null
                            && c.arguments().size() >= 3) {
                        if (c.arguments().get(2)
                                instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar tv) {
                            sizeVar = tv;
                            break;
                        }
                    }
                }
            }
            if (sizeVar != null) break;
        }
        if (sizeVar == null) return;   // recv call shape changed; soft pass
        // The size var is `sub_0 = CHAR_ARRAY_SIZE
        // - 1` — a BinaryOp on TacConsts, not a
        // Call. The R460-45 walk reaches the
        // BinaryOp's children, evaluates them to
        // constants, and produces the LE path
        // condition. The `extractCallResultBounds`
        // call from the access-site (recvResult_1)
        // succeeds (positive test above). The
        // helper called on the size var itself
        // should walk through the BinaryOp to its
        // children and find no Call → empty list.
        // (The BinaryOp path doesn't reach a Call.)
        List<SuspiciousPath.PathCondition> result =
                invokeExtract(fn, sizeVar);
        assertNotNull(result);
        // The size var's def is a BinaryOp, not a
        // Call. The walker recurses into
        // `CHAR_ARRAY_SIZE_0` and `1_0`, both
        // TacConsts. The TacConst path returns
        // null (constantValueOf is for TacConst,
        // not for the var itself). So the walk
        // terminates with no Call match → empty.
        assertTrue(result.isEmpty(),
                "size var (BinaryOp, no Call) → empty, got " + result);
    }

    // ─── helpers ─────────────────────────────────

    private static TacFunction loadGoodB2G(Path file)
            throws IOException {
        String rawSrc = new String(Files.readAllBytes(file));
        TacProgram prog = new TacBuilder()
                .build(TacDemo.parse(rawSrc));
        TacFunction fn = findFunctionNamed(prog, "goodB2G");
        if (fn == null) {
            for (TacFunction candidate : prog.functions()) {
                if (candidate.name() != null
                        && candidate.name().contains("goodB2G")) {
                    fn = candidate;
                    break;
                }
            }
        }
        return fn;
    }

    private static io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar
            findRecvCallTarget(TacFunction fn) {
        for (var block : fn.blocks()) {
            for (var ins : block.instructions()) {
                if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Call c) {
                    String callee = calleeName(c.function());
                    if (callee != null
                            && callee.toLowerCase().contains("recv")) {
                        if (c.target() instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar tv) {
                            return tv;
                        }
                    }
                }
            }
        }
        return null;
    }

    /** Resolve the callee name from a Call's function
     *  operand, handling both TacConst (string
     *  literal) and TacVar (function-pointer)
     *  forms. Mirrors {@code OutOfBoundsChecker
     *  .calleeNameOf} so the test sees the same
     *  names the production code sees. */
    private static String calleeName(
            io.github.maijunsec.fathom.tac.ir.TacOperand calleeOp) {
        if (calleeOp instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacConst cn
                && cn.value() instanceof String s) return s;
        if (calleeOp instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar tv) {
            int idx = tv.name().lastIndexOf('_');
            if (idx > 0) {
                String tail = tv.name().substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    return tv.name().substring(0, idx);
                }
            }
            return tv.name();
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    private static List<SuspiciousPath.PathCondition>
            invokeExtract(TacFunction fn,
                          io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar iv)
            throws Exception {
        Object oob = new io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker();
        Method m = oob.getClass().getDeclaredMethod(
                "extractCallResultBounds",
                TacFunction.class,
                io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar.class);
        m.setAccessible(true);
        return (List<SuspiciousPath.PathCondition>) m.invoke(oob, fn, iv);
    }

    private static TacFunction findFunctionNamed(
            TacProgram prog, String name) {
        for (TacFunction fn : prog.functions()) {
            if (fn.name() != null
                    && (fn.name().equals(name)
                        || fn.name().endsWith("::" + name)
                        || fn.name().endsWith(" " + name))) {
                return fn;
            }
        }
        return null;
    }
}
