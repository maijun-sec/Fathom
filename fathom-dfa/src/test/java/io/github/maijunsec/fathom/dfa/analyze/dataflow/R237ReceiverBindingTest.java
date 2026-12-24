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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.util.List;
import java.util.Map;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;
import org.junit.jupiter.api.Test;

/**
 * R237: the receiver of a member call reaches the callee.
 *
 * <p>The receiver travels in a channel of its own - neither an argument
 * nor a declared parameter - so the binding of it is a separate piece of
 * work: the engine has to read the receiver off the call and put its
 * fact on the callee's receiver parameter.  This test pins that
 * binding.</p>
 *
 * <p>The fact domain is a pair of strings rather than the taint domain,
 * so that the test says exactly one thing: the fact of the object the
 * call is made on is the fact the callee sees for its {@code this}.</p>
 */
class R237ReceiverBindingTest {

    private static final String CLEAN = "clean";
    private static final String TAINTED = "tainted";

    /**
     * A transfer function that taints every variable whose name starts
     * with {@code buf}.  It stands in for a taint source: the point is
     * not how the object became tainted but that the fact reaches the
     * callee.
     */
    private static final class MarkerTransfer implements TransferFunction<String> {
        @Override
        public String transferInstruction(TacInstruction ins, String in) {
            if (ins instanceof TacInstruction.Assign a
                    && a.target() instanceof TacOperand.TacVar v
                    && v.name().startsWith("buf")) {
                return TAINTED;
            }
            return in;
        }

        @Override
        public String join(String a, String b) {
            if (TAINTED.equals(a) || TAINTED.equals(b)) {
                return TAINTED;
            }
            if (a == null) {
                return b;
            }
            return a;
        }
    }

    /**
     * A program with a caller that calls a method on an object, and the
     * method itself.
     *
     * <p>The method's receiver parameter is set by hand, the way the
     * Clang backend sets it: the method's {@code this} is a parameter of
     * the function, but not one of the declared parameters.</p>
     */
    private static TacProgram buildProgram() {
        TacProgram program = new TacProgram();

        TacOperand.TacVar buf = new TacOperand.TacVar("buf", 0, TacType.UNKNOWN);
        TacOperand.TacVar callTarget =
                new TacOperand.TacVar("call", 0, TacType.UNKNOWN);

        TacFunction caller = new TacFunction(
                "caller", "caller", new TacType.Void(), List.of());
        TacBasicBlock callerEntry = new TacBasicBlock(TacFunction.ENTRY_LABEL);
        callerEntry.appendInstruction(new TacInstruction.Assign(
                buf, new TacOperand.TacConst(0L, TacType.UNKNOWN)));
        callerEntry.appendInstruction(new TacInstruction.Call(
                callTarget, new TacOperand.TacConst("method", TacType.UNKNOWN),
                List.of(), buf));
        callerEntry.appendInstruction(new TacInstruction.Return(null));
        caller.addBlock(callerEntry);
        program.addFunction(caller);

        TacOperand.TacVar receiver = new TacOperand.TacVar("this", 0, TacType.UNKNOWN);
        TacOperand.TacVar field = new TacOperand.TacVar("field", 0, TacType.UNKNOWN);

        TacFunction method = new TacFunction(
                "method", "C::method", new TacType.Void(), List.of());
        method.setEnclosingClass("C");
        method.setReceiverParameter(receiver);
        TacBasicBlock methodEntry = new TacBasicBlock(TacFunction.ENTRY_LABEL);
        methodEntry.appendInstruction(new TacInstruction.ExtractValue(
                field, receiver, List.of(0)));
        methodEntry.appendInstruction(new TacInstruction.Return(null));
        method.addBlock(methodEntry);
        program.addFunction(method);

        return program;
    }

    private static Map<TacOperand.TacVar, String> factOf(
            Map<TacFunction, Map<TacOperand.TacVar, String>> facts,
            TacFunction fn, String name) {
        Map<TacOperand.TacVar, String> env = facts.get(fn);
        assertNotNull(env, "no facts for " + fn.name());
        for (Map.Entry<TacOperand.TacVar, String> e : env.entrySet()) {
            if (e.getKey().name().equals(name)) {
                return Map.of(e.getKey(), e.getValue());
            }
        }
        throw new AssertionError("var '" + name + "' not in the facts of "
                + fn.name() + "; have: "
                + env.keySet().stream().map(TacOperand.TacVar::name).toList());
    }

    @Test
    void theReceiverOfTheCallIsTheThisOfTheCallee() {
        TacProgram program = buildProgram();
        TacFunction caller = program.function("caller");
        TacFunction method = program.function("method");
        assertNotNull(caller, "the caller did not reach the program");
        assertNotNull(method, "the method did not reach the program");

        DataFlowEngine<String> engine = new DataFlowEngine<>(
                new MarkerTransfer(), CLEAN, CLEAN);
        Map<TacFunction, Map<TacOperand.TacVar, String>> facts =
                engine.analyzeInter(List.of(program));

        // The object the call is made on is tainted in the caller...
        Map<TacOperand.TacVar, String> bufFact = factOf(facts, caller, "buf");
        assertEquals(TAINTED, bufFact.values().iterator().next(),
                "the object the call is made on is not tainted in the caller");

        // ...and the callee's `this` is the same object.
        Map<TacOperand.TacVar, String> thisFact = factOf(facts, method, "this");
        assertEquals(TAINTED, thisFact.values().iterator().next(),
                "the callee does not see the object the call was made on:"
                        + " the receiver was not bound to the receiver"
                        + " parameter");
    }

    @Test
    void aCallWithoutAReceiverLeavesTheCalleeUntouched() {
        // The same program without the receiver: the callee's `this`
        // keeps the fact it had, which is not the caller's.
        TacProgram program = new TacProgram();

        TacOperand.TacVar buf = new TacOperand.TacVar("buf", 0, TacType.UNKNOWN);
        TacOperand.TacVar callTarget =
                new TacOperand.TacVar("call", 0, TacType.UNKNOWN);

        TacFunction caller = new TacFunction(
                "caller", "caller", new TacType.Void(), List.of());
        TacBasicBlock callerEntry = new TacBasicBlock(TacFunction.ENTRY_LABEL);
        callerEntry.appendInstruction(new TacInstruction.Assign(
                buf, new TacOperand.TacConst(0L, TacType.UNKNOWN)));
        callerEntry.appendInstruction(new TacInstruction.Call(
                callTarget, new TacOperand.TacConst("method", TacType.UNKNOWN),
                List.of()));
        callerEntry.appendInstruction(new TacInstruction.Return(null));
        caller.addBlock(callerEntry);
        program.addFunction(caller);

        TacOperand.TacVar receiver = new TacOperand.TacVar("this", 0, TacType.UNKNOWN);
        TacOperand.TacVar field = new TacOperand.TacVar("field", 0, TacType.UNKNOWN);
        TacFunction method = new TacFunction(
                "method", "C::method", new TacType.Void(), List.of());
        method.setEnclosingClass("C");
        method.setReceiverParameter(receiver);
        TacBasicBlock methodEntry = new TacBasicBlock(TacFunction.ENTRY_LABEL);
        methodEntry.appendInstruction(new TacInstruction.ExtractValue(
                field, receiver, List.of(0)));
        methodEntry.appendInstruction(new TacInstruction.Return(null));
        method.addBlock(methodEntry);
        program.addFunction(method);

        DataFlowEngine<String> engine = new DataFlowEngine<>(
                new MarkerTransfer(), CLEAN, CLEAN);
        Map<TacFunction, Map<TacOperand.TacVar, String>> facts =
                engine.analyzeInter(List.of(program));

        // The caller is tainted, so the test is not vacuous.
        Map<TacOperand.TacVar, String> bufFact = factOf(facts, caller, "buf");
        assertEquals(TAINTED, bufFact.values().iterator().next(),
                "the object the call is made on is not tainted in the caller");

        // The callee sees nothing: a call without a receiver binds
        // nothing to the callee's `this`.
        Map<TacOperand.TacVar, String> methodFacts = facts.get(program.function("method"));
        assertNotNull(methodFacts, "no facts for the method");
        for (Map.Entry<TacOperand.TacVar, String> e : methodFacts.entrySet()) {
            assertNotEquals(TAINTED, e.getValue(),
                    "a call without a receiver bound something to the callee: "
                            + e.getKey().name());
        }
    }
}
