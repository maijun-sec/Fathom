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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R262: dispatch a member call on the class the receiver was allocated
 * as.
 *
 * <p>A class-hierarchy dispatch answers "which definitions <em>could</em>
 * run here" from the static type of the receiver. That is the right
 * question to ask when nothing is known about the object — but it is
 * too coarse when the program says which object it is. The common C++
 * shape is:</p>
 *
 * <pre>
 * Base *baseObject = new Derived;
 * baseObject-&gt;action(data);
 * </pre>
 *
 * <p>The static type of the receiver is {@code Base}, so the
 * class-hierarchy answer is "every definition of {@code action} in
 * {@code Base} and below". The allocation says the object is a
 * {@code Derived}, so the real answer is "the definition of
 * {@code action} in {@code Derived}". When the two answers disagree,
 * the class-hierarchy one makes the analysis read a body the program
 * never runs — and a defect in that body is reported against the call
 * site that cannot reach it.</p>
 *
 * <h2>Where the allocation comes from</h2>
 *
 * <p>The TAC records a C++ allocation as
 * {@link TacInstruction.Alloc} with the class name in its
 * {@code typeName}, and the assignment of that result into a variable
 * as {@link TacInstruction.Assign}. So the class an object was
 * allocated as is recoverable from the variable it lives in — this
 * resolver walks that chain inside the calling function.</p>
 *
 * <p>The walk is a small, flow-insensitive points-to over the
 * function's own instructions: a variable's allocation classes are
 * those of the variable it was assigned from, a loaded value carries
 * the classes of the address it was loaded from, and a cast carries
 * the classes of its source. The result is a <em>set</em>, because a
 * variable may be assigned in several branches and the analysis does
 * not know which one runs.</p>
 *
 * <h2>When it does not apply</h2>
 *
 * <p>The resolver narrows only when it can name the class the object
 * was allocated as. When it cannot — no allocation on the chain, a
 * receiver that is a parameter, an object that came from a library —
 * it hands the call to the fallback resolver, which answers from the
 * class hierarchy. Narrowing is never guessed: a resolver that widens
 * a call to every same-named member would turn an ordinary call into
 * a multi-way dispatch.</p>
 */
public final class AllocationDispatchResolver implements CallTargetResolver {

    private final GlobalTACStore store;
    private final ClassHierarchyIndex hierarchy;
    private final Map<String, List<ChaCallTargetResolver.MemberMethod>> membersByName;
    /** The resolver used when the allocation says nothing. */
    private final CallTargetResolver fallback;

    public AllocationDispatchResolver(
            GlobalTACStore store,
            ClassHierarchyIndex hierarchy,
            Map<String, List<ChaCallTargetResolver.MemberMethod>> membersByName,
            CallTargetResolver fallback) {
        this.store = java.util.Objects.requireNonNull(store, "store");
        this.hierarchy = java.util.Objects.requireNonNull(hierarchy, "hierarchy");
        this.membersByName = java.util.Objects.requireNonNull(membersByName, "membersByName");
        this.fallback = fallback;
    }

    /** The resolver used when the allocation says nothing, or null. */
    public CallTargetResolver fallback() {
        return fallback;
    }

    @Override
    public Resolution resolve(Request request) {
        TacOperand receiver = receiverOf(request.callInstruction());
        if (receiver == null) {
            return fallback(request);
        }
        Set<String> dynamic = allocatedClasses(request.caller(), receiver);
        if (dynamic.isEmpty()) {
            return fallback(request);
        }
        // The static type is a check, not a filter: the class the
        // object was allocated as has to be one the static type can
        // hold. When it is not, the allocation and the type disagree
        // and neither can be trusted - the fallback answers from the
        // hierarchy instead.
        String staticType =
                ChaCallTargetResolver.staticReceiverClass(request.callInstruction());
        if (staticType != null && !hierarchy.knowsClass(staticType)) {
            return fallback(request);
        }
        for (String d : dynamic) {
            if (staticType != null && !hierarchy.isSubclassOf(d, staticType)) {
                return fallback(request);
            }
        }
        List<GlobalFunctionId> candidates = candidatesFor(request.calleeName(), dynamic);
        if (candidates.isEmpty()) {
            return fallback(request);
        }
        GlobalFunctionId chosen = choose(request, candidates, dynamic);
        List<GlobalFunctionId> ordered = new ArrayList<>(candidates.size());
        ordered.add(chosen);
        for (GlobalFunctionId c : candidates) {
            if (!c.equals(chosen)) ordered.add(c);
        }
        return new Resolution(chosen, ordered);
    }

    /**
     * The definition the call should point at.
     *
     * <p>The definition in the allocated class itself is the most
     * precise answer: it is the override the program runs. When the
     * object may be of several classes, the caller's own choice is
     * kept when it is among the candidates, because it is the answer
     * the rest of the pipeline was measured against.</p>
     */
    private GlobalFunctionId choose(Request request,
                                    List<GlobalFunctionId> candidates,
                                    Set<String> dynamic) {
        if (dynamic.size() == 1) {
            String d = dynamic.iterator().next();
            for (ChaCallTargetResolver.MemberMethod m : membersOf(request.calleeName())) {
                if (m.enclosingClass().equals(d) && candidates.contains(m.id())) {
                    return m.id();
                }
            }
        }
        if (candidates.contains(request.selectedCallee())) {
            return request.selectedCallee();
        }
        return candidates.get(0);
    }

    /**
     * The definitions of {@code methodName} that the call can reach,
     * given the classes the receiver may hold.
     *
     * <p>A definition in the allocated class itself is the override.
     * A definition in one of its ancestors is the method the class
     * inherits. A definition in a class that is <em>not</em> an
     * ancestor is a different method that happens to share the name,
     * and the call cannot reach it.</p>
     */
    private List<GlobalFunctionId> candidatesFor(String methodName,
                                                  Set<String> dynamic) {
        List<GlobalFunctionId> out = new ArrayList<>();
        Set<GlobalFunctionId> seen = new LinkedHashSet<>();
        for (ChaCallTargetResolver.MemberMethod m : membersOf(methodName)) {
            String owner = m.enclosingClass();
            boolean reachable = false;
            for (String d : dynamic) {
                if (d.equals(owner) || hierarchy.isSubclassOf(d, owner)) {
                    reachable = true;
                    break;
                }
            }
            if (reachable && seen.add(m.id())) {
                out.add(m.id());
            }
        }
        return out;
    }

    private List<ChaCallTargetResolver.MemberMethod> membersOf(String methodName) {
        if (methodName == null) return List.of();
        List<ChaCallTargetResolver.MemberMethod> m = membersByName.get(methodName);
        return m == null ? List.of() : m;
    }

    /** The receiver of a call instruction, or null when it has none. */
    private static TacOperand receiverOf(TacInstruction ins) {
        if (!(ins instanceof TacInstruction.Call call)) return null;
        TacOperand r = call.receiver();
        return (r instanceof TacOperand.TacVar) ? r : null;
    }

    /**
     * The classes the object named by {@code receiver} was allocated
     * as, as seen inside {@code caller}.
     *
     * <p>Empty when the chain does not reach an allocation — the
     * caller then knows nothing about the dynamic type.</p>
     */
    public Set<String> allocatedClasses(GlobalFunctionId caller, TacOperand receiver) {
        if (!(receiver instanceof TacOperand.TacVar)) return Set.of();
        TacFunction fn = store.function(caller).orElse(null);
        if (fn == null) return Set.of();
        return ReceiverAllocation.allocatedClasses(fn, receiver);
    }

    private Resolution fallback(Request request) {
        if (fallback == null) return Resolution.single(request.selectedCallee());
        Resolution r = fallback.resolve(request);
        return r == null ? Resolution.single(request.selectedCallee()) : r;
    }
}
