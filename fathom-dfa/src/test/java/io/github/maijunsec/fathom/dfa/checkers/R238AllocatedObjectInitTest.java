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
package io.github.maijunsec.fathom.dfa.checkers;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;
import org.junit.jupiter.api.Test;

/**
 * R238: an object that {@code new} allocated is not an uninitialised
 * object.
 *
 * <p>R238 put C++ objects in memory: a member is at an offset of the
 * object, and it is read with a load.  The uninitialised-read checker
 * reads a load through a GEP the way it reads any other load - and the
 * object a {@code new} expression allocated had no initialisation
 * evidence, because the constructor that fills it in runs in
 * <em>another</em> function and this checker is per function.  So every
 * read of a member of a freshly allocated object was reported as a read
 * of an uninitialised object.</p>
 *
 * <p>The fix is the same fact the checker already knows from the other
 * side: a member call works on the object the receiver names, and the
 * receiver of the constructor call is the object {@code new} allocated.
 * The constructor is what initialises it.</p>
 *
 * <p>The TAC is built by hand on purpose, so the gate pins the exact
 * shape the rule is defined over and does not depend on a frontend.</p>
 */
class R238AllocatedObjectInitTest {

    private static final TacType INT = new TacType.Primitive(
            TacType.PrimitiveKind.INT, 4);
    private static final TacType PTR_INT = new TacType.Pointer(INT);

    private static TacOperand.TacVar var(String name) {
        return new TacOperand.TacVar(name, 0, PTR_INT);
    }

    /**
     * The TAC of {@code int use() { A *p = new A(); return p->v; }}.
     *
     * @param withConstructor whether the constructor call is there
     */
    private static TacFunction newedObject(boolean withConstructor) {
        TacOperand.TacVar obj = var("new_0");
        TacOperand.TacVar gep = var("gep_0");
        TacOperand.TacVar loaded = var("load_0");

        TacBasicBlock entry = new TacBasicBlock("entry");
        entry.appendInstruction(new TacInstruction.Alloc(
                obj, "struct A{int v}", List.of()));
        if (withConstructor) {
            // The constructor call on the object that was just allocated.
            entry.appendInstruction(new TacInstruction.Call(
                    null,
                    new TacOperand.TacConst("A", TacType.UNKNOWN),
                    List.of(),
                    obj));
        }
        entry.appendInstruction(new TacInstruction.GetElementPtr(
                gep, obj, List.of(new TacOperand.TacConst(0L, TacType.UNKNOWN)),
                PTR_INT));
        entry.appendInstruction(new TacInstruction.Load(loaded, gep));
        entry.appendInstruction(new TacInstruction.Return(loaded));

        TacFunction fn = new TacFunction("use", INT, List.of());
        fn.addBlock(entry);
        return fn;
    }

    /**
     * The TAC of {@code void use() { char *data; printLine(data); }}.
     *
     * <p>A local that is never written carries the UNINIT sentinel - that
     * is what the promotion pass leaves behind - and the call that
     * takes it is the canonical CWE-457 pattern.</p>
     */
    private static TacFunction uninitialisedLocalPassedToACall() {
        TacOperand.TacVar data = var("data_0");

        TacBasicBlock entry = new TacBasicBlock("entry");
        entry.appendInstruction(new TacInstruction.Alloca(
                data, PTR_INT, "data", 0, false));
        entry.appendInstruction(new TacInstruction.Assign(
                data, new TacOperand.TacConst(TacOperand.TacConst.UNINIT, PTR_INT)));
        entry.appendInstruction(new TacInstruction.Call(
                null,
                new TacOperand.TacConst("printLine", TacType.UNKNOWN),
                List.of(data)));
        entry.appendInstruction(new TacInstruction.Return(null));

        TacFunction fn = new TacFunction("use", new TacType.Void(), List.of());
        fn.addBlock(entry);
        return fn;
    }

    private static int countUninit(TacFunction fn) {
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        TacProgram prog = new TacProgram();
        prog.addFunction(fn);
        store.register(prog, "test.cpp");
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.uninitReadOnly(), reporter);
        engine.run();
        int n = 0;
        for (Finding f : reporter.findings()) {
            if (f.kind() == Finding.Kind.UNINITIALISED_READ) {
                n++;
            }
        }
        return n;
    }

    @Test
    void aMemberOfAFreshlyAllocatedObjectIsNotAnUninitialisedRead() {
        assertEquals(0, countUninit(newedObject(true)),
                "the constructor fills the object in, so its members are not"
                        + " an uninitialised read");
    }

    @Test
    void withoutTheConstructorTheObjectIsStillUninitialised() {
        // The gate must not be vacuous: the same read without the
        // constructor call is still a read of an object nobody filled in.
        assertEquals(1, countUninit(newedObject(false)),
                "an allocated object that no constructor ran on is still"
                        + " uninitialised");
    }

    @Test
    void aLocalThatIsNeverWrittenIsStillAnUninitialisedRead() {
        assertEquals(1, countUninit(uninitialisedLocalPassedToACall()),
                "the canonical CWE-457 pattern must still fire");
    }
}
