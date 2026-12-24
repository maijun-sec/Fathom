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

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;
import org.junit.jupiter.api.Test;

/**
 * R239: the taint engine has to recognise the call the backend made.
 *
 * <p>There are two ways to spell a call in the TAC.  The CDT backend
 * names the callee with an SSA variable ({@code recv_0}); the Clang
 * backend names a call to a function of the translation unit with a
 * string constant ({@code "recv"}).  The taint engine only knew the
 * first spelling, so every propagator - every source, every
 * {@code strcpy}-like rule - was dead for a call of the second
 * spelling: the call was made by the backend and never seen by the
 * engine.</p>
 *
 * <p>Both spellings have to reach the propagators.  This test pins
 * that, and it pins that the two spellings agree.</p>
 */
class R239CalleeNameTest {

    private static final TacType INT = new TacType.Primitive(
            TacType.PrimitiveKind.INT, 4);
    private static final TacType PTR_INT = new TacType.Pointer(INT);

    /**
     * A function that reads untrusted data into a buffer.
     *
     * @param callee how the call names {@code recv}
     */
    private static TacFunction reader(TacOperand callee) {
        TacOperand.TacVar buf = new TacOperand.TacVar("buf_0", 0, PTR_INT);
        TacOperand.TacVar callTarget =
                new TacOperand.TacVar("call_0", 0, TacType.UNKNOWN);

        TacBasicBlock entry = new TacBasicBlock(TacFunction.ENTRY_LABEL);
        entry.appendInstruction(new TacInstruction.Call(
                callTarget, callee,
                List.of(new TacOperand.TacConst(1L, INT), buf,
                        new TacOperand.TacConst(64L, INT))));
        entry.appendInstruction(new TacInstruction.Return(null));

        TacFunction fn = new TacFunction(
                "reader", "reader", new TacType.Void(), List.of());
        fn.addBlock(entry);
        return fn;
    }

    private static boolean bufferIsTainted(TacFunction fn) {
        DataFlowEngine<TaintValue> engine = new DataFlowEngine<>(
                new TaintFlowTransfer(), TaintValue.TOP, TaintValue.BOTTOM);
        Map<TacOperand.TacVar, TaintValue> facts = engine.analyzeIntra(fn);
        for (Map.Entry<TacOperand.TacVar, TaintValue> e : facts.entrySet()) {
            if (e.getKey().name().equals("buf_0")) {
                return e.getValue().isTainted();
            }
        }
        throw new AssertionError("the buffer is not in the facts: "
                + facts.keySet().stream().map(TacOperand.TacVar::name).toList());
    }

    @Test
    void aCallNamedWithAnSsaVariableReachesThePropagator() {
        // The CDT backend's spelling.
        assertTrue(bufferIsTainted(reader(
                new TacOperand.TacVar("recv_0", 0, TacType.UNKNOWN))),
                "a call named with an SSA variable does not reach the"
                        + " propagator");
    }

    @Test
    void aCallNamedWithAStringConstantReachesThePropagator() {
        // The Clang backend's spelling.
        assertTrue(bufferIsTainted(reader(
                new TacOperand.TacConst("recv", TacType.UNKNOWN))),
                "a call named with a string constant does not reach the"
                        + " propagator");
    }
}
