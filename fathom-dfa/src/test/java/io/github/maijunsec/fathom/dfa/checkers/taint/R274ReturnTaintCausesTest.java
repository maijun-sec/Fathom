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
package io.github.maijunsec.fathom.dfa.checkers.taint;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.analyze.ReverseTaintWalker;
import io.github.maijunsec.fathom.dfa.analyze.pointer.GlobalVarScopes;

/**
 * R274: the summary of the taint a function hands back through its
 * return value.
 *
 * <p>The summary answers two questions, and the tests keep them apart:
 * which of the caller's values reach the result, and whether the result
 * can carry taint the caller cannot narrow.  A summary that answered
 * only the first question would miss the helper that reads a source of
 * its own; a summary that answered only the second would taint every
 * pointer the program allocates.</p>
 */
class R274ReturnTaintCausesTest {

    private static final String DECLS =
            "extern int recv(int, char *, int);\n"
            + "extern void *malloc(unsigned long);\n";

    /** The name the last built program is registered under. */
    private static final String FILE = "file1.c";

    /** The source family the summary is built against. */
    private final Set<String> sources =
            SinkFamilyRegistry.defaults().family("taint.sources");

    /** The program functions, by name, for the callee resolver. */
    private final Map<String, TacFunction> programFunctions = new HashMap<>();

    /**
     * R279: the file-scope variables of the last built program, with the
     * key each one's taint is stored under.
     */
    private GlobalVarScopes scopes;

    @BeforeEach
    void setUp() {
        ReverseTaintWalker.setCalleeResolver(programFunctions::get);
    }

    @AfterEach
    void tearDown() {
        ReverseTaintWalker.setCalleeResolver(null);
    }

    /** Builds the program and indexes its functions. */
    private void build(String body) {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(DECLS + body));
        GlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, FILE);
        scopes = GlobalVarScopes.of(store);
        programFunctions.clear();
        for (TacFunction fn : prog.functions()) {
            programFunctions.put(fn.name(), fn);
        }
    }

    /** The shape of one function of the last built program. */
    private ReturnTaintCauses.Shape shapeOf(String name, Set<String> taintedGlobals) {
        TacFunction fn = programFunctions.get(name);
        assertTrue(fn != null, "no function named " + name + " in "
                + programFunctions.keySet());
        return new ReturnTaintCauses(sources, taintedGlobals, scopes).of(fn);
    }

    @Test
    void aFunctionThatReturnsItsParameterNamesThatParameter() {
        build("static char *id(char *p) { return p; }\n");
        ReturnTaintCauses.Shape shape = shapeOf("id", Set.of());
        assertEquals(Set.of(0), shape.paramCauses());
        assertFalse(shape.fromElsewhere());
    }

    @Test
    void aFunctionThatReturnsTheSecondParameterNamesTheSecond() {
        build("static char *second(char *a, char *b) { return b; }\n");
        ReturnTaintCauses.Shape shape = shapeOf("second", Set.of());
        assertEquals(Set.of(1), shape.paramCauses());
        assertFalse(shape.fromElsewhere());
    }

    @Test
    void aFunctionThatReturnsAConstantIsClean() {
        build("static char *fixed(void) { return \"ls\"; }\n");
        ReturnTaintCauses.Shape shape = shapeOf("fixed", Set.of());
        assertTrue(shape.paramCauses().isEmpty());
        assertFalse(shape.fromElsewhere());
    }

    @Test
    void aFunctionThatReturnsAFreshBufferIsClean() {
        build("static char *fresh(void) { return (char *)malloc(64); }\n");
        ReturnTaintCauses.Shape shape = shapeOf("fresh", Set.of());
        assertTrue(shape.paramCauses().isEmpty());
        assertFalse(shape.fromElsewhere());
    }

    @Test
    void aFunctionThatReadsASourceAndReturnsItsBufferFiresEverywhere() {
        build("static char *pick(void) { char buf[64]; recv(0, buf, 64); "
                + "return buf; }\n");
        ReturnTaintCauses.Shape shape = shapeOf("pick", Set.of());
        assertTrue(shape.paramCauses().isEmpty());
        assertTrue(shape.fromElsewhere());
    }

    @Test
    void aFunctionThatReturnsAnotherFunctionsValueCarriesThatAnswer() {
        build("static char *pick(void) { char buf[64]; recv(0, buf, 64); "
                + "return buf; }\n"
                + "static char *wrap(void) { return pick(); }\n");
        ReturnTaintCauses.Shape shape = shapeOf("wrap", Set.of());
        assertTrue(shape.paramCauses().isEmpty());
        assertTrue(shape.fromElsewhere());
    }

    @Test
    void aFunctionThatReturnsAGlobalATaintedWriterWroteIntoFiresEverywhere() {
        build("static char shared[64];\n"
                + "static char *get(void) { return shared; }\n");
        // Without the writer the global holds nothing the caller did not
        // put there.
        ReturnTaintCauses.Shape clean = shapeOf("get", Set.of());
        assertTrue(clean.paramCauses().isEmpty());
        assertFalse(clean.fromElsewhere());
        // With the writer, the global holds taint the caller cannot
        // narrow.
        String key = scopes.keyOfInFile("shared", FILE);
        assertTrue(key != null, "the program has a file-scope variable named shared");
        ReturnTaintCauses.Shape tainted = shapeOf("get", Set.of(key));
        assertTrue(tainted.fromElsewhere());
    }

    @Test
    void aCycleAnswersTheConservativeWay() {
        build("static char *a(void) { return b(); }\n"
                + "static char *b(void) { return a(); }\n");
        ReturnTaintCauses.Shape shape = shapeOf("a", Set.of());
        assertTrue(shape.fromElsewhere());
    }

    @Test
    void theAnswerIsTheSameWhenItIsAskedTwice() {
        build("static char *pick(void) { char buf[64]; recv(0, buf, 64); "
                + "return buf; }\n");
        ReturnTaintCauses summary = new ReturnTaintCauses(sources, Set.of(), scopes);
        TacFunction fn = programFunctions.get("pick");
        List<ReturnTaintCauses.Shape> shapes = List.of(summary.of(fn), summary.of(fn));
        assertEquals(shapes.get(0).paramCauses(), shapes.get(1).paramCauses());
        assertEquals(shapes.get(0).fromElsewhere(), shapes.get(1).fromElsewhere());
    }
}
