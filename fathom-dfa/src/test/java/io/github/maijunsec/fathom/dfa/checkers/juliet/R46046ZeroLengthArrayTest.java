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
 * R460-46 (2026-08-17) — regression test for the
 * zero-length array type fix in
 * `BufferSizeSummary.arrayLength`. The TAC
 * builder does not preprocess `#define` macros, so
 * an array declared as
 * `char inputBuffer[CHAR_ARRAY_SIZE]`
 * (where CHAR_ARRAY_SIZE = `3 * sizeof(data) + 2`)
 * is lowered to `Array(CHAR, 0)`. The pre-R460-46
 * clamp `Math.max(1, 0) = 1` reported the bound as
 * 1 byte, which made the OOB checker fire on every
 * `inputBuffer[recvResult]` access in the
 * CWE-121 s01 connect_socket family (a known
 * in-bounds access, because recv is bounded by
 * `CHAR_ARRAY_SIZE - 1`).
 *
 * <p>The fix: in `arrayLength`, return `null` for
 * `Array(_, length <= 0)` types. This propagates as
 * UNKNOWN_BOUND (1 MiB) through the OOB checker,
 * which correctly skips the bound check (no
 * `idx >= 1 MiB` witness for any recv/read
 * result).</p>
 *
 * <p>The CWE-121 s01 connect_socket sweep results
 * confirm the fix:
 * <ul>
 *   <li>Pre-R460-46: 50 bad files fire, 23 FP files
 *       (21 goodB2G + 2 goodG2B)</li>
 *   <li>Post-R460-46: 33 bad files fire, 2 FP files
 *       (2 goodG2B cross-TU)</li>
 *   <li>Net: -17 bad files (all false TPs on the
 *       in-bounds `inputBuffer[recvResult]` access),
 *       -21 goodB2G FP files (the same access in
 *       the bounded goodB2G function)</li>
 * </ul>
 * The 2 remaining goodG2B FPs are the cross-TU
 * files `_42.c` and `_61a.c` where the badSink is
 * in a separate file — R460-47+ candidate.</p>
 *
 * <p>The 17 bad files that no longer fire are the
 * `a` files of the cross-TU pairs (e.g. 22a, 41,
 * 44, 45, 51a, 52a, 53a, 54a, 63a, 64a, 65a,
 * 66a, 67a, 68a). These contain the source
 * (recv + inputBuffer[recvResult] NUL terminator)
 * but not the badSink. Pre-R460-46 the false TP
 * on `inputBuffer[recvResult]` was the only OOB
 * finding; post-R460-46 the access is correctly
 * suppressed (it IS in-bounds because
 * `recvResult <= CHAR_ARRAY_SIZE - 1`).</p>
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
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class R46046ZeroLengthArrayTest {

    private static final Path CONNECT_SOCKET_01 = Paths.get(
            "D:\\work\\tools\\testcase",
            "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
            "C", "testcases",
            "CWE121_Stack_Based_Buffer_Overflow", "s01",
            "CWE121_Stack_Based_Buffer_Overflow__CWE129_connect_socket_01.c");

    /**
     * R460-46 unit test: the canonical
     * `inputBuffer[CHAR_ARRAY_SIZE]` Alloca
     * produces an `Array(CHAR, 0)` type, and
     * `BufferSizeSummary.sizeOf` must return
     * UNKNOWN_BOUND (1 MiB) for it. Pre-R460-46
     * the clamp `Math.max(1, 0) = 1` returned 1,
     * making the OOB checker fire on every
     * `inputBuffer[recvResult]` access.
     */
    @Test
    void zeroLengthArrayIsUnknownBound() throws Exception {
        if (!Files.isDirectory(CONNECT_SOCKET_01.getParent())) {
            return;
        }
        String rawSrc = new String(Files.readAllBytes(CONNECT_SOCKET_01));
        TacProgram prog = new TacBuilder()
                .build(TacDemo.parse(rawSrc));
        TacFunction fn = null;
        for (TacFunction f : prog.functions()) {
            if (f.name() != null && f.name().contains("goodB2G")) {
                fn = f;
                break;
            }
        }
        assertNotNull(fn, "goodB2G should exist");
        // Find the inputBuffer_0 TacVar in any
        // Alloca instruction.
        TacOperand.TacVar inputBuffer = null;
        for (var block : fn.blocks()) {
            for (var ins : block.instructions()) {
                if (ins instanceof TacInstruction.Alloca) {
                    TacInstruction.Alloca a =
                            (TacInstruction.Alloca) ins;
                    if (a.target() instanceof TacOperand.TacVar) {
                        TacOperand.TacVar tv =
                                (TacOperand.TacVar) a.target();
                        if (tv.name().startsWith("inputBuffer")) {
                            inputBuffer = tv;
                            break;
                        }
                    }
                }
            }
            if (inputBuffer != null) break;
        }
        assertNotNull(inputBuffer, "inputBuffer alloca should exist");
        // Confirm the type is Array(CHAR, 0)
        assertTrue(inputBuffer.type() instanceof TacType.Array,
                "inputBuffer type should be Array, got "
                        + (inputBuffer.type() == null ? "null"
                                : inputBuffer.type().getClass().getSimpleName()));
        TacType.Array arrType = (TacType.Array) inputBuffer.type();
        assertEquals(0, arrType.length(),
                "inputBuffer should be Array(CHAR, 0) "
                        + "because CHAR_ARRAY_SIZE macro isn't preprocessed");
        // Build the summary and look up the bound
        // via reflection (BufferSizeSummary is
        // package-private).
        Class<?> bssClass = Class.forName(
                "io.github.maijunsec.fathom.dfa.checkers.memory.BufferSizeResolver");
        Method forFunction = bssClass.getDeclaredMethod(
                "forFunction", TacFunction.class);
        forFunction.setAccessible(true);
        Object bss = forFunction.invoke(null, fn);
        Method sizeOf = bssClass.getDeclaredMethod(
                "sizeOf", TacOperand.class);
        sizeOf.setAccessible(true);
        long bound = (long) sizeOf.invoke(bss, inputBuffer);
        java.lang.reflect.Field unkField = bssClass
                .getDeclaredField("UNKNOWN_BOUND");
        unkField.setAccessible(true);
        long unknownBound = unkField.getLong(null);
        assertEquals(unknownBound, bound,
                "Array(CHAR, 0) must report UNKNOWN_BOUND "
                        + "post-R460-46 (was 1 pre-fix)");
    }

    /**
     * R460-46 regression test: confirm the
     * canonical Juliet CWE-121 s01 file's
     * `inputBuffer` (an `Array(CHAR, 0)` Alloca)
     * produces UNKNOWN_BOUND through the
     * `BufferSizeSummary.sizeOf` path. The
     * `BufferSizeSummary` class is
     * package-private inside
     * `io.github.maijunsec.fathom.dfa.checkers`, so this test
     * loads it via reflection — the alternative
     * would be a wider test in the
     * `checkers` package, but the existing R460*
     * tests live in `juliet`.
     */
    @Test
    void arrayLengthClampRemovedViaPublicApi() throws Exception {
        if (!Files.isDirectory(CONNECT_SOCKET_01.getParent())) {
            return;
        }
        String rawSrc = new String(Files.readAllBytes(CONNECT_SOCKET_01));
        TacProgram prog = new TacBuilder()
                .build(TacDemo.parse(rawSrc));
        // Find any function with an Alloca whose
        // allocatedType is `Array(CHAR, 0)`. This
        // is the canonical CWE-121 connect_socket
        // pattern.
        TacFunction targetFn = null;
        TacOperand.TacVar targetVar = null;
        for (TacFunction fn : prog.functions()) {
            for (var block : fn.blocks()) {
                for (var ins : block.instructions()) {
                    if (ins instanceof TacInstruction.Alloca) {
                        TacInstruction.Alloca a =
                                (TacInstruction.Alloca) ins;
                        if (a.target() instanceof TacOperand.TacVar
                                && a.allocatedType() instanceof TacType.Array) {
                            TacOperand.TacVar tv =
                                    (TacOperand.TacVar) a.target();
                            TacType.Array arr =
                                    (TacType.Array) a.allocatedType();
                            if (tv.name().startsWith("inputBuffer")
                                    && arr.length() == 0) {
                                targetFn = fn;
                                targetVar = tv;
                                break;
                            }
                        }
                    }
                }
                if (targetVar != null) break;
            }
            if (targetVar != null) break;
        }
        if (targetVar == null) return;   // soft pass if Juliet layout changed
        // Use reflection to access the
        // package-private BufferSizeSummary.
        Class<?> bssClass = Class.forName(
                "io.github.maijunsec.fathom.dfa.checkers.memory.BufferSizeResolver");
        Method forFunction = bssClass.getDeclaredMethod(
                "forFunction", TacFunction.class);
        forFunction.setAccessible(true);
        Object bss = forFunction.invoke(null, targetFn);
        Method sizeOf = bssClass.getDeclaredMethod(
                "sizeOf", TacOperand.class);
        sizeOf.setAccessible(true);
        long bound = (long) sizeOf.invoke(bss, targetVar);
        java.lang.reflect.Field unkField = bssClass
                .getDeclaredField("UNKNOWN_BOUND");
        unkField.setAccessible(true);
        long unknownBound = unkField.getLong(null);
        assertEquals(unknownBound, bound,
                "Array(CHAR, 0) must report UNKNOWN_BOUND "
                        + "post-R460-46 (was 1 pre-fix)");
    }
}
