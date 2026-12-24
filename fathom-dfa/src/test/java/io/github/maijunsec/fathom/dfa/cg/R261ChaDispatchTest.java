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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * R261: the call graph has to be able to say "this call can reach
 * more than one function".
 *
 * <p>Before R261 a call site had room for exactly one callee, so a
 * class-hierarchy dispatch, a reachability-driven dispatch and a
 * points-to-driven dispatch had nowhere to put their answer. The
 * gate pins the three properties that make the slot usable:</p>
 *
 * <ol>
 *   <li>the class hierarchy of the whole program is available
 *       (merged across translation units),</li>
 *   <li>a call with a known static receiver type reaches the
 *       definition in that class <em>and</em> the overrides below
 *       it, and nothing else,</li>
 *   <li>the graph's edges do not move: a resolver that is not
 *       installed leaves every call site with one candidate, and one
 *       that is installed only widens the candidate set.</li>
 * </ol>
 */
class R261ChaDispatchTest {

    private static final String BASE_FILE = "base.cpp";
    private static final String DERIVED_FILE = "derived.cpp";
    private static final String UNRELATED_FILE = "unrelated.cpp";
    private static final String CALLER_FILE = "caller.cpp";

    private static final GlobalFunctionId BASE_METHOD =
            new GlobalFunctionId("file:" + BASE_FILE, "method");
    private static final GlobalFunctionId DERIVED_METHOD =
            new GlobalFunctionId("file:" + DERIVED_FILE, "method");
    private static final GlobalFunctionId UNRELATED_METHOD =
            new GlobalFunctionId("file:" + UNRELATED_FILE, "method");
    private static final GlobalFunctionId CALLER =
            new GlobalFunctionId("file:" + CALLER_FILE, "caller");

    /** A pointer to a class type, which is how a receiver is typed. */
    private static TacType pointerTo(String className) {
        return new TacType.Pointer(
                new TacType.Struct(className, List.of(), List.of(), 8), 0);
    }

    /**
     * A member function of {@code cls}, with a body that is unique to
     * the class.
     *
     * <p>The body has to differ per class: the global store folds
     * functions whose instruction lists hash the same into one node,
     * so three identical empty bodies would be one function and the
     * dispatch would have nothing to choose between.</p>
     */
    private static TacFunction member(String cls, String name, int marker) {
        TacFunction fn = new TacFunction(
                name, cls + "::" + name, new TacType.Void(), List.of());
        fn.setEnclosingClass(cls);
        TacBasicBlock entry = new TacBasicBlock(TacFunction.ENTRY_LABEL);
        entry.appendInstruction(new TacInstruction.Assign(
                new TacOperand.TacVar("marker", 0, TacType.UNKNOWN),
                new TacOperand.TacConst((long) marker, TacType.UNKNOWN)));
        entry.appendInstruction(new TacInstruction.Return(null));
        fn.addBlock(entry);
        return fn;
    }

    /** A caller that calls {@code method} on an object of static type
     *  {@code staticType}; a null static type means the call carries
     *  no receiver at all. */
    private static TacProgram callerProgram(String staticType) {
        TacProgram program = new TacProgram();
        TacOperand.TacVar callTarget =
                new TacOperand.TacVar("call", 0, TacType.UNKNOWN);
        TacFunction caller = new TacFunction(
                "caller", "caller", new TacType.Void(), List.of());
        TacBasicBlock entry = new TacBasicBlock(TacFunction.ENTRY_LABEL);
        TacOperand receiver = null;
        if (staticType != null) {
            receiver = new TacOperand.TacVar("obj", 0, pointerTo(staticType));
        }
        entry.appendInstruction(new TacInstruction.Call(
                callTarget, new TacOperand.TacConst("method", TacType.UNKNOWN),
                List.of(), receiver));
        entry.appendInstruction(new TacInstruction.Return(null));
        caller.addBlock(entry);
        program.addFunction(caller);
        return program;
    }

    /**
     * The program under test: a base class, a class that derives from
     * it, an unrelated class that happens to define a method of the
     * same name, and a caller whose receiver is typed as the base
     * class.
     */
    private static InMemoryGlobalTACStore store(String staticType) {
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();

        TacProgram base = new TacProgram();
        base.addFunction(member("Base", "method", 1));
        store.register(base, BASE_FILE);

        TacProgram derived = new TacProgram();
        derived.addFunction(member("Derived", "method", 2));
        derived.registerClassParent("Derived", "Base");
        store.register(derived, DERIVED_FILE);

        TacProgram unrelated = new TacProgram();
        unrelated.addFunction(member("Unrelated", "method", 3));
        store.register(unrelated, UNRELATED_FILE);

        store.register(callerProgram(staticType), CALLER_FILE);
        return store;
    }

    private static GlobalCallGraph build(InMemoryGlobalTACStore store,
                                         boolean withResolver) {
        return build(store, withResolver, false);
    }

    private static GlobalCallGraph build(InMemoryGlobalTACStore store,
                                         boolean withResolver,
                                         boolean withCandidateEdges) {
        GlobalCallGraphBuilder builder = new GlobalCallGraphBuilder(store);
        if (withResolver) {
            builder.withTargetResolver(new ChaCallTargetResolver(
                    ClassHierarchyIndex.of(store),
                    ChaCallTargetResolver.indexMembers(store)));
        }
        builder.withCandidateEdges(withCandidateEdges);
        return builder.build();
    }

    // ────────────── the hierarchy ──────────────

    @Test
    void theHierarchyIsMergedAcrossTranslationUnits() {
        // The base class is declared in one file and the class that
        // derives from it in another. Neither file holds the whole
        // chain, so the index has to merge them.
        ClassHierarchyIndex h = ClassHierarchyIndex.of(store("Base"));
        assertEquals("Base", h.parentOf("Derived"));
        Set<String> descendants = h.descendantsOf("Base");
        assertTrue(descendants.contains("Base"),
                "a class is a descendant of itself");
        assertTrue(descendants.contains("Derived"));
        assertFalse(descendants.contains("Unrelated"));
    }

    @Test
    void anUnknownClassHasNoDescendants() {
        ClassHierarchyIndex h = ClassHierarchyIndex.of(store("Base"));
        // A class the hierarchy knows nothing about is still its own
        // only descendant: a dispatch on it can reach its own
        // definition and nothing else.
        assertEquals(Set.of("NoSuchClass"), h.descendantsOf("NoSuchClass"));
        assertFalse(h.isSubclassOf("Derived", "NoSuchClass"));
        assertTrue(h.isSubclassOf("Derived", "Base"));
    }

    // ────────────── the candidate set ──────────────

    @Test
    void theCandidateSetReachesTheStaticTypeAndItsOverrides() {
        GlobalCallGraph g = build(store("Base"), true);
        CallSite cs = g.callSitesFrom(CALLER).get(0);
        assertTrue(cs.candidates().contains(BASE_METHOD),
                "the definition in the static type is a candidate");
        assertTrue(cs.candidates().contains(DERIVED_METHOD),
                "an override below the static type is a candidate");
        assertFalse(cs.candidates().contains(UNRELATED_METHOD),
                "a class that does not derive from the static type is not");
    }

    @Test
    void theCandidateSetAlwaysContainsTheCallee() {
        GlobalCallGraph g = build(store("Base"), true);
        for (GlobalFunctionId caller : g.allFunctions()) {
            for (CallSite cs : g.callSitesFrom(caller)) {
                assertTrue(cs.candidates().contains(cs.callee()),
                        "the callee must be among the candidates of " + cs);
            }
        }
    }

    @Test
    void withoutAResolverEveryCallSiteHasExactlyOneCandidate() {
        // The default path has to be untouched: a call site that was
        // resolved to one callee before R261 still is, and its
        // candidate set is that one callee.
        GlobalCallGraph g = build(store("Base"), false);
        for (GlobalFunctionId caller : g.allFunctions()) {
            for (CallSite cs : g.callSitesFrom(caller)) {
                assertEquals(1, cs.candidates().size());
                assertEquals(cs.callee(), cs.candidates().get(0));
            }
        }
    }

    @Test
    void theGraphEdgeDoesNotMoveWhenTheCandidateSetWidens() {
        GlobalCallGraph plain = build(store("Base"), false);
        GlobalCallGraph dispatched = build(store("Base"), true);
        CallSite before = plain.callSitesFrom(CALLER).get(0);
        CallSite after = dispatched.callSitesFrom(CALLER).get(0);
        assertEquals(before.callee(), after.callee(),
                "the edge must not move because the candidate set grew");
        assertEquals(1, before.candidates().size());
        assertEquals(2, after.candidates().size());
        assertEquals(plain.calleesOf(CALLER), dispatched.calleesOf(CALLER));
    }

    @Test
    void theWiderReachIsVisibleSeparatelyFromTheEdges() {
        GlobalCallGraph g = build(store("Base"), true);
        assertEquals(Set.of(BASE_METHOD), g.calleesOf(CALLER));
        assertEquals(Set.of(BASE_METHOD, DERIVED_METHOD),
                g.candidateCalleesOf(CALLER));
    }

    @Test
    void candidateEdgesMakeTheTraversalsReachTheOverride() {
        // With candidate edges on, the override is reachable: the
        // analysis walks the reachable set, so the body of the
        // override it may run has to be in it.
        GlobalCallGraph g = build(store("Base"), true, true);
        assertEquals(Set.of(BASE_METHOD, DERIVED_METHOD), g.calleesOf(CALLER));
        assertTrue(g.reachableFrom(CALLER).contains(DERIVED_METHOD),
                "the override must be reachable from the caller");
        assertTrue(g.reversePostorderFrom(CALLER).contains(DERIVED_METHOD),
                "the override must be in the analysis order");
    }

    @Test
    void withoutCandidateEdgesTheOverrideIsNotReachable() {
        // The narrower graph: the override is a candidate, but the
        // traversal does not go there.
        GlobalCallGraph g = build(store("Base"), true, false);
        assertEquals(Set.of(BASE_METHOD), g.calleesOf(CALLER));
        assertFalse(g.reachableFrom(CALLER).contains(DERIVED_METHOD));
        assertTrue(g.candidateCalleesOf(CALLER).contains(DERIVED_METHOD));
    }

    @Test
    void aClassInTheQualifiedNameIsFoundWhenTheEnclosingClassIsNot() {
        // The translator does not always record the class an
        // out-of-line member definition lives in - but the qualified
        // name names it ("C::method"). When the hierarchy knows that
        // name as a class, the definition is a member after all.
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        TacProgram p = new TacProgram();
        // No setEnclosingClass: this is the shape the Juliet corpus
        // produces for an out-of-line definition.
        TacFunction m = new TacFunction(
                "method", "C::method", new TacType.Void(), List.of());
        TacBasicBlock entry = new TacBasicBlock(TacFunction.ENTRY_LABEL);
        entry.appendInstruction(new TacInstruction.Return(null));
        m.addBlock(entry);
        p.addFunction(m);
        p.registerClassParent("D", "C");
        store.register(p, "m.cpp");

        ClassHierarchyIndex hierarchy = ClassHierarchyIndex.of(store);
        assertTrue(hierarchy.knowsClass("C"));
        assertTrue(hierarchy.knowsClass("D"));
        assertFalse(hierarchy.knowsClass("some_namespace"));

        var members = ChaCallTargetResolver.indexMembers(store, hierarchy);
        assertEquals(1, members.get("method").size());
        assertEquals("C", members.get("method").get(0).enclosingClass());
    }

    @Test
    void aNamespaceQualifiedFreeFunctionIsNotAMember() {
        // "ns::f" has a prefix too, but the prefix is a namespace,
        // not a class: the hierarchy knows no class by that name, so
        // the function must not become a dispatch candidate.
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        TacProgram p = new TacProgram();
        TacFunction f = new TacFunction(
                "helper", "some_namespace::helper", new TacType.Void(), List.of());
        TacBasicBlock entry = new TacBasicBlock(TacFunction.ENTRY_LABEL);
        entry.appendInstruction(new TacInstruction.Return(null));
        f.addBlock(entry);
        p.addFunction(f);
        store.register(p, "n.cpp");

        ClassHierarchyIndex hierarchy = ClassHierarchyIndex.of(store);
        var members = ChaCallTargetResolver.indexMembers(store, hierarchy);
        assertFalse(members.containsKey("helper"),
                "a namespace-qualified free function is not a member");
    }

    // ────────────── the limits ──────────────

    /**
     * The Juliet "82" flow variant, reproduced: the data is passed in
     * a parameter to a virtual method that is called through a
     * pointer.
     *
     * <pre>
     * class P_base    { public: virtual void action(wchar_t * data) = 0; };
     * class P_bad    : public P_base { public: void action(wchar_t * data); };
     * class P_goodB2G: public P_base { public: void action(wchar_t * data); };
     * class P_goodG2B: public P_base { public: void action(wchar_t * data); };
     *
     * P_base * baseObject = new P_goodG2B;
     * baseObject-&gt;action(data);
     * </pre>
     *
     * <p>Three definitions of {@code action} exist, one per file, and
     * they share their leaf name. The builder resolves a call by leaf
     * name, so it picks the first one the id order offers &mdash; and
     * the id order is alphabetical, so it picks the {@code _bad}
     * implementation. Every call site in the program therefore
     * reaches the bad sink, including the two good ones.</p>
     */
    private static InMemoryGlobalTACStore julietShapedStore() {
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        String[][] classes = {
                {"P_bad", "p_bad.cpp"},
                {"P_goodB2G", "p_goodB2G.cpp"},
                {"P_goodG2B", "p_goodG2B.cpp"},
        };
        int marker = 1;
        for (String[] c : classes) {
            TacProgram p = new TacProgram();
            p.addFunction(member(c[0], "action", marker++));
            p.registerClassParent(c[0], "P_base");
            store.register(p, c[1]);
        }
        TacProgram caller = new TacProgram();
        TacOperand.TacVar callTarget =
                new TacOperand.TacVar("call", 0, TacType.UNKNOWN);
        TacFunction fn = new TacFunction(
                "caller", "caller", new TacType.Void(), List.of());
        TacBasicBlock entry = new TacBasicBlock(TacFunction.ENTRY_LABEL);
        entry.appendInstruction(new TacInstruction.Call(
                callTarget,
                new TacOperand.TacConst("action", TacType.UNKNOWN),
                List.of(),
                new TacOperand.TacVar("baseObject", 0, pointerTo("P_base"))));
        entry.appendInstruction(new TacInstruction.Return(null));
        fn.addBlock(entry);
        caller.addFunction(fn);
        store.register(caller, "p_caller.cpp");
        return store;
    }

    @Test
    void withoutADispatchEveryCallSiteReachesTheFirstDefinition() {
        // This is the state the engine is in today, and it is the
        // reason the dispatch is worth building: the call reaches the
        // _bad implementation whatever object it was made on.
        GlobalCallGraph g = build(julietShapedStore(), false);
        CallSite cs = g.callSitesFrom(new GlobalFunctionId("file:p_caller.cpp", "caller")).get(0);
        assertEquals(new GlobalFunctionId("file:p_bad.cpp", "action"), cs.callee(),
                "the leaf-name lookup picks the first definition in id order");
        assertFalse(g.candidateCalleesOf(new GlobalFunctionId("file:p_caller.cpp", "caller"))
                        .contains(new GlobalFunctionId("file:p_goodG2B.cpp", "action")),
                "without a resolver the good implementations are not reachable");
    }

    @Test
    void theDispatchReachesEveryOverrideOfTheStaticType() {
        GlobalCallGraph g = build(julietShapedStore(), true);
        GlobalFunctionId caller = new GlobalFunctionId("file:p_caller.cpp", "caller");
        Set<GlobalFunctionId> candidates = g.candidateCalleesOf(caller);
        assertTrue(candidates.contains(new GlobalFunctionId("file:p_bad.cpp", "action")));
        assertTrue(candidates.contains(new GlobalFunctionId("file:p_goodB2G.cpp", "action")));
        assertTrue(candidates.contains(new GlobalFunctionId("file:p_goodG2B.cpp", "action")));
        assertEquals(3, candidates.size());
    }

    @Test
    void withCandidateEdgesTheOverridesAreReachable() {
        GlobalCallGraph g = build(julietShapedStore(), true, true);
        GlobalFunctionId caller = new GlobalFunctionId("file:p_caller.cpp", "caller");
        Set<GlobalFunctionId> reachable = g.reachableFrom(caller);
        assertTrue(reachable.contains(new GlobalFunctionId("file:p_bad.cpp", "action")));
        assertTrue(reachable.contains(new GlobalFunctionId("file:p_goodG2B.cpp", "action")));
        assertTrue(reachable.contains(new GlobalFunctionId("file:p_goodB2G.cpp", "action")));
    }

    // ────────────── the limits ──────────────

    @Test
    void aCallWithoutAReceiverIsNotWidened() {
        // Without the static type of the receiver there is nothing to
        // narrow the candidates with. Widening to "every class that
        // has a method with this name" would turn an ordinary call
        // into a dispatch on a name that may have nothing to do with
        // polymorphism, so the resolver leaves the call alone.
        GlobalCallGraph g = build(store(null), true);
        CallSite cs = g.callSitesFrom(CALLER).get(0);
        assertEquals(1, cs.candidates().size());
        assertFalse(cs.candidates().contains(DERIVED_METHOD));
    }

    @Test
    void aCallOnAnotherClassReachesOnlyThatClasssDefinition() {
        // The receiver's static type decides. A call on an object of
        // an unrelated class cannot reach Base::method or
        // Derived::method, and the call site follows the type: the
        // builder's own leaf-name lookup cannot tell the three
        // definitions apart.
        GlobalCallGraph g = build(store("Unrelated"), true);
        CallSite cs = g.callSitesFrom(CALLER).get(0);
        assertEquals(Set.of(UNRELATED_METHOD), Set.copyOf(cs.candidates()));
        assertEquals(UNRELATED_METHOD, cs.callee());
    }
}
