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

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R262: which classes the object behind a receiver was allocated as.
 *
 * <p>The TAC records a C++ allocation as
 * {@link TacInstruction.Alloc} with the class name in its
 * {@code typeName}, and the assignment of that result into a variable
 * as {@link TacInstruction.Assign}. So the class an object was
 * allocated as is recoverable from the variable it lives in, by
 * walking that chain inside the function that made the call.</p>
 *
 * <p><b>R366: the key is the VERSIONED name.</b>  The front end gives
 * every temporary of a function the same BASE name - {@code alloc_0}
 * and {@code alloc_1} are both {@code alloc} - so a walk keyed by the
 * base name puts two different allocations into ONE entry, and the
 * entry then holds a type that is not a class at all (a
 * {@code new int[100]} beside a {@code new Derived}).  A receiver
 * whose class set has two entries never looks certain, so the member
 * call is never narrowed to the override its receiver selects.
 * {@link TacOperand.TacVar#toString()} names the VALUE
 * ({@code name_version}); {@link TacOperand.TacVar#name()} names the
 * source variable, and two values of the same source variable share
 * it.</p>
 *
 * <p>The walk is a small, flow-insensitive points-to over the
 * function's own instructions:</p>
 * <ul>
 *   <li>an {@code Alloc} gives its target the allocated class;</li>
 *   <li>a <em>constructor call</em> gives its result an object of the
 *       class the constructor belongs to (R263) — a temporary bound to
 *       a reference never goes through {@code new}, so without this
 *       rule the object behind such a receiver has no class at all;</li>
 *   <li>a variable that was assigned from another variable holds
 *       whatever that one holds;</li>
 *   <li>a loaded value holds what the address it was loaded from
 *       holds;</li>
 *   <li>a cast holds what its source holds.</li>
 * </ul>
 *
 * <p>The answer is a <em>set</em>, because a variable may be assigned
 * in several branches and the walk does not know which one runs. An
 * empty set means the walk reached no allocation: the object came
 * from a parameter, from a library, or from somewhere the TAC does
 * not model — and the caller must then not narrow anything.</p>
 */
public final class ReceiverAllocation {

    private ReceiverAllocation() { }

    /**
     * The classes the object named by {@code receiver} was allocated
     * as, as seen inside {@code fn}.
     *
     * @return the class names, or an empty set when the chain does
     *         not reach an allocation.
     */
    public static Set<String> allocatedClasses(TacFunction fn, TacOperand receiver) {
        return allocatedClasses(fn, receiver, name -> false);
    }

    /**
     * The classes the object named by {@code receiver} was allocated
     * as, as seen inside {@code fn}.
     *
     * @param isClassName tells whether a name is a class in the
     *        program. It is what separates a constructor call from an
     *        ordinary call: a call to a bare name that is a class in
     *        the program constructs an object of that class, and a
     *        call to anything else does not. Without the test, every
     *        call result would look like an object of the callee's
     *        name.
     * @return the class names, or an empty set when the chain does
     *         not reach an allocation.
     */
    public static Set<String> allocatedClasses(TacFunction fn, TacOperand receiver,
                                               java.util.function.Predicate<String> isClassName) {
        if (fn == null) return Set.of();
        if (!(receiver instanceof TacOperand.TacVar rv)) return Set.of();
        Set<String> out = allocatedClassesByVariable(fn, isClassName)
                .get(rv.toString());
        return out == null ? Set.of()
                : java.util.Collections.unmodifiableSet(out);
    }

    /**
     * R299: the classes the objects of a function's variables were
     * allocated as, by variable name.
     *
     * <p>The same walk as {@link #allocatedClasses}, but computed for
     * the whole function at once: a caller that asks about several
     * receivers would otherwise walk the function's instructions once
     * per receiver, and a function with many member calls would pay
     * for a quadratic walk.</p>
     *
     * <p>The allocation and the construction are one map here: the
     * answer for a variable is the union of the two anyway, and the
     * union is what the propagation carries along a path.</p>
     *
     * <p><b>R366: the keys are the VERSIONED names</b>
     * ({@code name_version}), because that is what identifies a value.
     * The base name is not enough: the front end reuses it for every
     * temporary of a function, so {@code alloc_0} and {@code alloc_1}
     * would share one entry and the entry would hold the classes of
     * both allocations - including the ones that are not classes.  A
     * caller that asks about a receiver has to look the answer up with
     * the same key ({@link TacOperand.TacVar#toString()}).</p>
     *
     * @param fn          the function whose variables are asked about
     * @param isClassName tells whether a name is a class in the
     *                   program - see
     *                   {@link #allocatedClasses(TacFunction, TacOperand, java.util.function.Predicate)}
     * @return the class names of every variable that has any
     */
    public static Map<String, Set<String>> allocatedClassesByVariable(
            TacFunction fn, java.util.function.Predicate<String> isClassName) {
        Map<String, Set<String>> classes = new LinkedHashMap<>();
        Map<String, Set<String>> flows = new LinkedHashMap<>();
        if (fn == null) return classes;
        for (var block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Alloc al) {
                    if (al.target() instanceof TacOperand.TacVar at) {
                        classes
                                .computeIfAbsent(at.toString(), k -> new LinkedHashSet<>())
                                .add(al.typeName());
                    }
                } else if (ins instanceof TacInstruction.Call c) {
                    // R263: a constructor call builds an object. The
                    // TAC names the callee after the class, so the
                    // result of the call holds an object of that
                    // class. Only a bare name counts: a qualified name
                    // ("ns::Class::method") is a call of a function
                    // that happens to live in a class, not a
                    // construction.
                    if (c.target() instanceof TacOperand.TacVar tv
                            && c.function() instanceof TacOperand.TacVar fv
                            && fv.name().indexOf("::") < 0
                            && isClassName.test(fv.name())) {
                        classes
                                .computeIfAbsent(tv.toString(), k -> new LinkedHashSet<>())
                                .add(fv.name());
                    }
                } else if (ins instanceof TacInstruction.Assign as) {
                    edge(flows, as.source(), as.target());
                } else if (ins instanceof TacInstruction.Load ld) {
                    edge(flows, ld.address(), ld.target());
                } else if (ins instanceof TacInstruction.Cast ca) {
                    edge(flows, ca.source(), ca.target());
                } else if (ins instanceof TacInstruction.Phi ph) {
                    for (TacInstruction.Phi.Incoming inc : ph.incoming()) {
                        edge(flows, inc.source(), ph.target());
                    }
                }
            }
        }
        if (classes.isEmpty()) return classes;
        // A fixpoint over the edges: the knowledge of an allocation
        // flows along every path a value can take to its variable.
        propagate(classes, flows);
        return classes;
    }

    /** Flow the class names along the value edges until nothing changes. */
    private static void propagate(Map<String, Set<String>> classes,
                                  Map<String, Set<String>> flows) {
        boolean changed = true;
        while (changed) {
            changed = false;
            for (Map.Entry<String, Set<String>> e : flows.entrySet()) {
                Set<String> from = classes.get(e.getKey());
                if (from == null || from.isEmpty()) continue;
                for (String target : e.getValue()) {
                    Set<String> to = classes
                            .computeIfAbsent(target, k -> new LinkedHashSet<>());
                    if (to.addAll(from)) changed = true;
                }
            }
        }
    }

    /** Record that {@code target} may hold whatever {@code source} holds. */
    private static void edge(Map<String, Set<String>> flows,
                             TacOperand source, TacOperand target) {
        if (!(source instanceof TacOperand.TacVar sv)) return;
        if (!(target instanceof TacOperand.TacVar tv)) return;
        flows.computeIfAbsent(sv.toString(), k -> new LinkedHashSet<>())
                .add(tv.toString());
    }
}
