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
package io.github.maijunsec.fathom.dfa.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * R407: two definitions of the same leaf name in ONE translation unit
 * are two functions.
 *
 * <p>The store names a definition by its file and its leaf name.  Two
 * classes in one file may define a method of the SAME name, and with
 * one id for both the second registration replaced the first: the store
 * held one of the two, and the defect inside the other one was never
 * reported.</p>
 *
 * <p>The tests use only the API that existed before the round, so the
 * old engine can run them: they must fail there and pass here.</p>
 */
public class R407StoreIdentityTest {

    @TempDir Path tempDir;

    /**
     * A method of a class, with a body that is unique to the class.
     *
     * @param cls            the class the method belongs to
     * @param name           the leaf name of the method
     * @param marker         a value that makes the body unique
     * @param insideTheClass whether the method is defined inside its
     *                       class body - then the class is in the
     *                       enclosing-class field - or out of line -
     *                       then the class is in the qualified name
     */
    private static TacFunction method(String cls, String name, int marker,
                                      boolean insideTheClass) {
        TacFunction fn = new TacFunction(name, cls + "::" + name,
                new TacType.Void(), List.of());
        if (insideTheClass) fn.setEnclosingClass(cls);
        TacBasicBlock entry = new TacBasicBlock(TacFunction.ENTRY_LABEL);
        entry.appendInstruction(new TacInstruction.Assign(
                new TacOperand.TacVar("marker", 0, TacType.UNKNOWN),
                new TacOperand.TacConst((long) marker, TacType.UNKNOWN)));
        entry.appendInstruction(new TacInstruction.Return(null));
        fn.addBlock(entry);
        return fn;
    }

    /** A translation unit with two methods of the same name. */
    private static TacProgram twoMethods(boolean insideTheClass) {
        TacProgram program = new TacProgram();
        program.addFunction(method("R407A", "action", 1, insideTheClass));
        program.addFunction(method("R407B", "action", 2, insideTheClass));
        return program;
    }

    /** The qualified names of the definitions the store holds. */
    private static Set<String> qualifiedNamesOf(GlobalTACStore store) {
        Set<String> out = new TreeSet<>();
        for (GlobalFunctionId id : store.allFunctionIds()) {
            TacFunction fn = store.function(id).orElse(null);
            assertTrue(fn != null, "the definition of " + id + " has to be reachable");
            out.add(fn.qualifiedName());
        }
        return out;
    }

    @Test
    void twoMethodsOfTheSameNameInOneFileAreTwoFunctions() {
        try (InMemoryGlobalTACStore s = new InMemoryGlobalTACStore()) {
            s.register(twoMethods(true), "r407.c");
            assertEquals(2, s.allFunctionIds().size(),
                    "two classes in one file may define a method of the same name");
            assertEquals(Set.of("R407A::action", "R407B::action"),
                    qualifiedNamesOf(s),
                    "both definitions have to be reachable");
        }
    }

    @Test
    void twoMethodsDefinedOutOfLineAreTwoFunctions() {
        // The same shape with the method defined out of line: the class
        // is then in the qualified name and not in the enclosing-class
        // field, so both shapes have to be read.
        try (InMemoryGlobalTACStore s = new InMemoryGlobalTACStore()) {
            s.register(twoMethods(false), "r407.cpp");
            assertEquals(2, s.allFunctionIds().size(),
                    "a method defined out of line carries its class in the "
                    + "qualified name, and the two definitions are two "
                    + "functions");
            assertEquals(Set.of("R407A::action", "R407B::action"),
                    qualifiedNamesOf(s),
                    "both definitions have to be reachable");
        }
    }

    @Test
    void oneMethodOfThatNameIsStillOneFunction() {
        // The narrowness guard: a file that holds ONE definition of the
        // name is named by the file alone, exactly as before.
        TacProgram program = new TacProgram();
        program.addFunction(method("R407A", "action", 1, true));
        try (InMemoryGlobalTACStore s = new InMemoryGlobalTACStore()) {
            s.register(program, "r407.c");
            assertEquals(1, s.allFunctionIds().size());
            GlobalFunctionId id = s.allFunctionIds().iterator().next();
            assertEquals("file:r407.c", id.namespace(),
                    "the file alone names the definition while it is the "
                    + "only one with that name");
        }
    }

    @Test
    void theDiskStoreHoldsBothDefinitionsToo() throws Exception {
        Path root = tempDir.resolve("store");
        try (DiskBackedGlobalTACStore s = new DiskBackedGlobalTACStore(root)) {
            s.register(twoMethods(true), "r407.c");
            assertEquals(2, s.allFunctionIds().size(),
                    "the disk store holds both definitions as well");
            assertEquals(Set.of("R407A::action", "R407B::action"),
                    qualifiedNamesOf(s),
                    "both definitions have to be reachable");
        }
    }
}
