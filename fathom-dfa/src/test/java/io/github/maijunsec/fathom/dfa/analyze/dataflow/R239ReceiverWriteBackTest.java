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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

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
 * R239: what a callee writes into the object reaches the caller.
 *
 * <p>R237 bound the receiver of a member call to the callee's receiver
 * parameter - the caller's side of the channel.  Nothing came back the
 * other way: when the callee wrote into the object, the caller's object
 * stayed as it was.  A member that the callee filled with untrusted
 * data was clean in the caller, so a sink that read it there said
 * nothing.</p>
 *
 * <p>R239 adds the write-back direction.  Three things had to line up
 * for it:</p>
 * <ol>
 *   <li>a GEP result points into the same buffer as its base, so the
 *       walk to the base finds the object the member lives in - the
 *       taint transfer records that now;</li>
 *   <li>the callee's receiver parameter carries what the callee did
 *       to the object;</li>
 *   <li>the engine joins that into the caller's fact for the receiver
 *       operand, and the caller's next pass is seeded with it.</li>
 * </ol>
 *
 * <p>The scenario is the one the TAC shape exists for: a method that
 * reads untrusted data into a member of {@code this}, and a caller
 * that reads the member afterwards.</p>
 */
class R239ReceiverWriteBackTest {

    private static final TacType INT = new TacType.Primitive(
            TacType.PrimitiveKind.INT, 4);
    private static final TacType PTR_INT = new TacType.Pointer(INT);
    private static final TacType STRUCT = new TacType.Struct(
            "C", List.of(PTR_INT), List.of("buf"), 8);

    private static TacOperand.TacVar var(String name, TacType type) {
        return new TacOperand.TacVar(name, 0, type);
    }

    /**
     * The program under test.
     *
     * <p>The caller allocates an object, calls a method on it, and then
     * reads a member of it.  The method reads untrusted data into the
     * member - {@code recv} is a taint source - so the member is
     * untrusted afterwards, and the caller has to see that.</p>
     *
     * @param withReceiver whether the call carries a receiver
     */
    private static TacProgram buildProgram(boolean withReceiver) {
        TacProgram program = new TacProgram();

        // The caller.
        TacOperand.TacVar obj = var("obj_0", new TacType.Pointer(STRUCT));
        TacOperand.TacVar callTarget = var("call_0", TacType.UNKNOWN);
        TacOperand.TacVar gep = var("gep_1", PTR_INT);
        TacOperand.TacVar loaded = var("load_0", INT);

        TacFunction caller = new TacFunction(
                "caller", "caller", INT, List.of());
        TacBasicBlock callerEntry = new TacBasicBlock(TacFunction.ENTRY_LABEL);
        callerEntry.appendInstruction(new TacInstruction.Alloca(
                obj, STRUCT, "obj", 0, false));
        callerEntry.appendInstruction(new TacInstruction.Call(
                callTarget, new TacOperand.TacConst("fill", TacType.UNKNOWN),
                List.of(), withReceiver ? obj : null));
        callerEntry.appendInstruction(new TacInstruction.GetElementPtr(
                gep, obj, List.of(new TacOperand.TacConst(0L, TacType.UNKNOWN)),
                PTR_INT));
        callerEntry.appendInstruction(new TacInstruction.Load(loaded, gep));
        callerEntry.appendInstruction(new TacInstruction.Return(loaded));
        caller.addBlock(callerEntry);
        program.addFunction(caller);

        // The method: it reads untrusted data into the member.
        TacOperand.TacVar receiver = var("this", new TacType.Pointer(STRUCT));
        TacOperand.TacVar member = var("gep_0", PTR_INT);
        TacOperand.TacVar recvTarget = var("call_1", TacType.UNKNOWN);

        TacFunction method = new TacFunction(
                "fill", "C::fill", new TacType.Void(), List.of());
        method.setEnclosingClass("C");
        method.setReceiverParameter(receiver);
        TacBasicBlock methodEntry = new TacBasicBlock(TacFunction.ENTRY_LABEL);
        methodEntry.appendInstruction(new TacInstruction.GetElementPtr(
                member, receiver,
                List.of(new TacOperand.TacConst(0L, TacType.UNKNOWN)),
                PTR_INT));
        methodEntry.appendInstruction(new TacInstruction.Call(
                recvTarget, new TacOperand.TacConst("recv", TacType.UNKNOWN),
                List.of(new TacOperand.TacConst(1L, INT), member,
                        new TacOperand.TacConst(64L, INT))));
        methodEntry.appendInstruction(new TacInstruction.Return(null));
        method.addBlock(methodEntry);
        program.addFunction(method);

        return program;
    }

    private static Map<TacOperand.TacVar, TaintValue> factsOf(
            Map<TacFunction, Map<TacOperand.TacVar, TaintValue>> facts,
            TacFunction fn, String name) {
        Map<TacOperand.TacVar, TaintValue> env = facts.get(fn);
        assertNotNull(env, "no facts for " + fn.name());
        for (Map.Entry<TacOperand.TacVar, TaintValue> e : env.entrySet()) {
            if (e.getKey().name().equals(name)) {
                return Map.of(e.getKey(), e.getValue());
            }
        }
        throw new AssertionError("var '" + name + "' not in the facts of "
                + fn.name() + "; have: "
                + env.keySet().stream().map(TacOperand.TacVar::name).toList());
    }

    private static Map<TacFunction, Map<TacOperand.TacVar, TaintValue>>
            analyse(TacProgram program) {
        DataFlowEngine<TaintValue> engine = new DataFlowEngine<>(
                new TaintFlowTransfer(), TaintValue.TOP, TaintValue.BOTTOM);
        return engine.analyzeInter(List.of(program));
    }

    @Test
    void whatTheCalleeWroteIntoTheObjectReachesTheCaller() {
        TacProgram program = buildProgram(true);
        TacFunction caller = program.function("caller");
        TacFunction method = program.function("fill");
        assertNotNull(caller, "the caller did not reach the program");
        assertNotNull(method, "the method did not reach the program");

        Map<TacFunction, Map<TacOperand.TacVar, TaintValue>> facts =
                analyse(program);

        // The method read untrusted data into the member...
        Map<TacOperand.TacVar, TaintValue> memberFact =
                factsOf(facts, method, "gep_0");
        assertTrue(memberFact.values().iterator().next().isTainted(),
                "the member the method wrote into is not tainted");

        // ...so the object the caller passed is tainted ...
        Map<TacOperand.TacVar, TaintValue> objFact =
                factsOf(facts, caller, "obj_0");
        assertTrue(objFact.values().iterator().next().isTainted(),
                "the object the caller passed is not tainted: what the callee"
                        + " wrote into it did not come back");

        // ... and so the member the caller reads afterwards is.
        Map<TacOperand.TacVar, TaintValue> loadFact =
                factsOf(facts, caller, "load_0");
        assertTrue(loadFact.values().iterator().next().isTainted(),
                "the member the caller reads after the call is not tainted");
    }

    @Test
    void withoutAReceiverNothingComesBack() {
        // The gate must not be vacuous: a call without a receiver has
        // no object to write into, so the caller's object stays clean.
        TacProgram program = buildProgram(false);
        TacFunction caller = program.function("caller");
        assertNotNull(caller, "the caller did not reach the program");

        Map<TacOperand.TacVar, TaintValue> loadFact =
                factsOf(analyse(program), caller, "load_0");
        assertFalse(loadFact.values().iterator().next().isTainted(),
                "a call without a receiver must not taint the caller's object");
    }
}
