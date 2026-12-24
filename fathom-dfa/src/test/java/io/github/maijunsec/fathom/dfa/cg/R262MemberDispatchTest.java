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
package io.github.maijunsec.fathom.dfa.cg;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * R262: a member call has to carry the object it is made on.
 *
 * <p>The gate pins the three things the dispatch needs, and the one
 * thing the analysis needs:</p>
 *
 * <ol>
 *   <li>the member call in the TAC carries a <em>receiver</em> — the
 *       operand the member is selected on, whose type is the static
 *       type of the call site;</li>
 *   <li>the class the receiver's object was allocated as is
 *       recoverable from the caller's own instructions, so a dispatch
 *       can name the definition the call really reaches;</li>
 *   <li>the call graph, with the allocation-driven dispatch
 *       installed, points each call site at its own class's
 *       definition;</li>
 *   <li>the cross-function taint summary of a member call is the
 *       summary of the definition the call reaches — so a defect in
 *       an override the program never runs is not reported against
 *       the call site that cannot reach it.</li>
 * </ol>
 *
 * <p>The source is the shape the Juliet "82" flow variant uses: a
 * base class with a pure virtual method, two overrides that share a
 * name, and two callers that allocate a different one.</p>
 */
class R262MemberDispatchTest {

    /** The class declarations both translation units share. */
    private static final String CLASSES = String.join("\n",
            "class Base {",
            "public:",
            "    virtual void action(char * data) = 0;",
            "};",
            "class Flawed : public Base {",
            "public:",
            "    void action(char * data);",
            "};",
            "class Safe : public Base {",
            "public:",
            "    void action(char * data);",
            "};");

    /**
     * The two translation units.
     *
     * <p>They are separate files because that is how the corpus lays
     * this shape out — one file per override — and because the global
     * store identifies a function by its file and its leaf name: two
     * overrides that share a name <em>in one file</em> share one
     * identity there, and the dispatch then has nothing to choose
     * between. That collapse is a defect of its own and is not what
     * this gate is about.</p>
     */
    private static final String FLAWED_UNIT = CLASSES + "\n"
            + "void Flawed::action(char * data) { printf(data); }\n"
            + "void flawedCaller() {\n"
            + "    char *data = getenv(\"FATHOM_TEST\");\n"
            + "    Base *obj = new Flawed;\n"
            + "    obj->action(data);\n"
            + "}\n";

    private static final String SAFE_UNIT = CLASSES + "\n"
            + "void Safe::action(char * data) { printf(\"%s\\n\", data); }\n"
            + "void safeCaller() {\n"
            + "    char *data = getenv(\"FATHOM_TEST\");\n"
            + "    Base *obj = new Safe;\n"
            + "    obj->action(data);\n"
            + "}\n";

    /**
     * R263: the same shape, but the object is a temporary bound to a
     * reference — no {@code new} anywhere.
     *
     * <p>This is the shape the Juliet "81" flow variant uses. The TAC
     * has no {@code Alloc} for it: the object comes from a constructor
     * call, so the class has to be read off the callee's name.</p>
     */
    private static final String SAFE_CTOR_UNIT = CLASSES + "\n"
            + "void Safe::action(char * data) { printf(\"%s\\n\", data); }\n"
            + "void safeCaller() {\n"
            + "    char *data = getenv(\"FATHOM_TEST\");\n"
            + "    const Base &obj = Safe();\n"
            + "    obj.action(data);\n"
            + "}\n";

    /** The class names the program declares. */
    private static final Set<String> CLASS_NAMES = Set.of("Base", "Flawed", "Safe");

    /**
     * R405: a method defined INSIDE its class body.
     *
     * <p>This is the shape the two units above do not use: they define
     * their methods out of line, and there the class is part of the
     * qualified name.  A method defined inside its class body has a
     * qualified name of just the leaf name - the class is in another
     * field - so an index keyed by the qualified name holds the leaf
     * name and the lookup for {@code Class::method} finds nothing.</p>
     */
    private static final String IN_CLASS_UNIT = String.join("\n",
            "extern void r405_print(int v);",
            "class InClass {",
            "public:",
            "    void action(int *p) { r405_print(*p); }",
            "};");

    /**
     * R405: the index has to know the class of a method defined inside
     * its class body.
     *
     * <p>The lookup below asks for {@code Class::method}, so the index
     * has to hold that key.  It also has to hold it for the OTHER shape
     * - a method defined out of line - and both shapes have to be
     * reachable under one spelling, or the lookup meets one of them and
     * misses the other.</p>
     */
    @Test
    void theIndexKnowsTheClassOfAMethodDefinedInsideItsClassBody() {
        TacProgram program = parse(IN_CLASS_UNIT);
        Map<String, TacFunction> index =
                MemberDispatch.indexByQualifiedName(program.functions());
        assertTrue(index.containsKey("InClass::action"),
                "R405: the index keys a method defined inside its class "
                        + "body by the class that owns it; the keys are "
                        + index.keySet());
        assertEquals(Set.of("InClass"), MemberDispatch.ownerNames(index),
                "R405: the program knows the class its method belongs to");

        // The other shape keeps working: a method defined out of line
        // carries the class in its qualified name.
        Map<String, TacFunction> other =
                MemberDispatch.indexByQualifiedName(parse(FLAWED_UNIT).functions());
        assertTrue(other.containsKey("Flawed::action"),
                "R405: the index keys a method defined out of line by the "
                        + "class that owns it; the keys are "
                        + other.keySet());
    }

    /** Parse a source with the member-call name preserved. */
    private static TacProgram parse(String source) {
        TacBuilder.setPreserveMemberCallNameForTU(null);
        try {
            return new TacBuilder().build(TacDemo.parse(source, List.of()));
        } finally {
            TacBuilder.setPreserveMemberCallNameForTU(null);
        }
    }

    /** The store the two translation units are registered in. */
    private static InMemoryGlobalTACStore store() {
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(parse(FLAWED_UNIT), "file:flawed.cpp");
        store.register(parse(SAFE_UNIT), "file:safe.cpp");
        return store;
    }

    /** The member call of {@code caller}, or null. */
    private static TacInstruction.Call memberCall(TacFunction caller) {
        for (var block : caller.blocks()) {
            for (var ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c
                        && c.function() instanceof TacOperand.TacConst k
                        && "action".equals(k.value())) {
                    return c;
                }
            }
        }
        return null;
    }

    private static TacFunction function(TacProgram program, String name) {
        for (TacFunction fn : program.functions()) {
            if (fn.name().equals(name)) return fn;
        }
        return null;
    }

    @Test
    void memberCallCarriesTheReceiver() {
        TacProgram program = parse(FLAWED_UNIT);
        TacFunction caller = function(program, "flawedCaller");
        assertNotNull(caller, "the caller is in the program");
        TacInstruction.Call call = memberCall(caller);
        assertNotNull(call, "the member call is in the TAC");
        TacOperand receiver = call.receiver();
        assertNotNull(receiver,
                "R262: a member call carries the object it is made on");
        // The receiver's type is the static type of the call site.
        String typeName = ChaCallTargetResolver.classNameOf(receiver.type());
        assertEquals("Base", typeName,
                "R262: the receiver's type names the static class");
    }

    @Test
    void theAllocationSaysWhichClassTheObjectIs() {
        TacProgram program = parse(SAFE_UNIT);
        TacFunction caller = function(program, "safeCaller");
        assertNotNull(caller);
        TacInstruction.Call call = memberCall(caller);
        assertNotNull(call);
        Set<String> classes = ReceiverAllocation.allocatedClasses(
                caller, call.receiver());
        assertEquals(Set.of("Safe"), classes,
                "R262: the receiver's object was allocated as Safe");
    }

    @Test
    void theDispatchPointsEachCallSiteAtItsOwnDefinition() {
        InMemoryGlobalTACStore store = store();

        ClassHierarchyIndex hierarchy = ClassHierarchyIndex.of(store);
        assertTrue(hierarchy.knowsClass("Flawed"),
                "the class hierarchy knows the derived classes");
        GlobalCallGraphBuilder builder = new GlobalCallGraphBuilder(store);
        builder.withTargetResolver(new AllocationDispatchResolver(
                store, hierarchy,
                ChaCallTargetResolver.indexMembers(store, hierarchy),
                new ChaCallTargetResolver(
                        hierarchy, ChaCallTargetResolver.indexMembers(store, hierarchy))));
        GlobalCallGraph graph = builder.build();

        assertEquals("Flawed", calleeOf(graph, "flawedCaller"),
                "R262: the flawed call site reaches the flawed definition");
        assertEquals("Safe", calleeOf(graph, "safeCaller"),
                "R262: the safe call site reaches the safe definition");
    }

    /** The class whose definition {@code caller} reaches. */
    private static String calleeOf(GlobalCallGraph graph, String caller) {
        for (GlobalFunctionId id : graph.allFunctions()) {
            if (!id.symbol().equals(caller)) continue;
            for (CallSite cs : graph.callSitesFrom(id)) {
                if (!"action".equals(cs.callee().symbol())) continue;
                TacFunction fn = graph.store().function(cs.callee()).orElse(null);
                if (fn != null && fn.qualifiedName() != null) {
                    int colon = fn.qualifiedName().lastIndexOf("::");
                    if (colon > 0) {
                        return fn.qualifiedName().substring(0, colon);
                    }
                }
            }
        }
        return null;
    }

    @Test
    void theDefectOfTheOverrideTheProgramNeverRunsIsNotReported() {
        InMemoryGlobalTACStore store = store();

        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.taintOnly(), reporter,
                new io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();

        boolean flawed = false;
        boolean safe = false;
        for (Finding f : reporter.findings()) {
            String fn = f.function() == null ? "" : f.function().name();
            if ("flawedCaller".equals(fn)) flawed = true;
            if ("safeCaller".equals(fn)) safe = true;
        }
        assertTrue(flawed,
                "R262: the caller of the flawed override is reported");
        assertFalse(safe,
                "R262: the caller of the safe override is not reported");
    }

    @Test
    void anOrdinaryCallHasNoReceiver() {
        TacProgram program = parse(FLAWED_UNIT);
        for (TacFunction fn : program.functions()) {
            for (var block : fn.blocks()) {
                for (var ins : block.instructions()) {
                    if (!(ins instanceof TacInstruction.Call c)) continue;
                    if (c.function() instanceof TacOperand.TacConst k
                            && "printf".equals(k.value())) {
                        assertNull(c.receiver(),
                                "R262: an ordinary call has no receiver");
                    }
                }
            }
        }
    }

    @Test
    void aConstructorTemporarySaysWhichClassTheObjectIs() {
        TacProgram program = parse(SAFE_CTOR_UNIT);
        TacFunction caller = function(program, "safeCaller");
        assertNotNull(caller);
        TacInstruction.Call call = memberCall(caller);
        assertNotNull(call);
        // Without the class test, the call is an ordinary call and the
        // object has no class at all.
        assertEquals(Set.of(),
                ReceiverAllocation.allocatedClasses(caller, call.receiver()),
                "R263: a call that is not known to be a constructor "
                        + "gives the object no class");
        Set<String> classes = ReceiverAllocation.allocatedClasses(
                caller, call.receiver(), CLASS_NAMES::contains);
        assertEquals(Set.of("Safe"), classes,
                "R263: the constructor temporary says which class it is");
    }

    @Test
    void theDefectOfTheOverrideTheProgramNeverRunsIsNotReportedForATemporary() {
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(parse(FLAWED_UNIT), "file:flawed.cpp");
        store.register(parse(SAFE_CTOR_UNIT), "file:safe.cpp");

        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.taintOnly(), reporter,
                new io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();

        boolean flawed = false;
        boolean safe = false;
        for (Finding f : reporter.findings()) {
            String fn = f.function() == null ? "" : f.function().name();
            if ("flawedCaller".equals(fn)) flawed = true;
            if ("safeCaller".equals(fn)) safe = true;
        }
        assertTrue(flawed,
                "R263: the caller of the flawed override is reported");
        assertFalse(safe,
                "R263: the caller of the safe override reached through a "
                        + "constructor temporary is not reported");
    }
}
