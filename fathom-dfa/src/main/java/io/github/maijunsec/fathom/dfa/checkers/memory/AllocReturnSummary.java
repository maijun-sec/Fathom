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
package io.github.maijunsec.fathom.dfa.checkers.memory;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

import io.github.maijunsec.fathom.dfa.cg.CallSite;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R273: the allocation a function hands back to its caller.
 *
 * <p>The leak summary of {@link MemoryLeakChecker} knows the
 * allocations of <em>one</em> function.  When the allocation sits in a
 * callee and the block reaches the caller through the return value, the
 * two functions see two different variables and nothing connects them:
 * the callee considers the block "returned, therefore not leaked", and
 * the caller has no allocation at all, so the block nobody frees is
 * nobody's leak.</p>
 *
 * <p>What has to cross the call boundary is the <em>allocation point</em>
 * - the identity of the block - and not the free point, which is the
 * other half of the same coin and already has a summary of its own
 * (see {@code DoubleFreeChecker}).  This class supplies that identity
 * and answers the second question the caller has to answer: what does
 * the caller do with the block it received?</p>
 *
 * <p>Four limits are worth writing down.</p>
 *
 * <ul>
 *   <li>The summary follows the definition chain of the returned value.
 *       A function that returns a value it did not allocate is not an
 *       allocating returner.</li>
 *   <li>A function that keeps the block in a file-scope variable of its
 *       own is not an allocating returner either: the block stays its
 *       property, and the caller that drops it has not lost anything.
 *       The same goes for a function that frees the block before it
 *       returns it - that is a use-after-free, and a leak summary must
 *       not report it as a leak.</li>
 *   <li>A block that the caller hands to another call is not decided
 *       here.  The callee may take ownership of it, and this class does
 *       not look inside that callee, so such a block is left alone.</li>
 *   <li>The variables are compared by their bare name.  The IR numbers
 *       the versions of a name apart, but the maps of
 *       {@link MemoryLeakChecker} are keyed by the bare name, and this
 *       class follows the same convention so that the two agree.</li>
 * </ul>
 */
final class AllocReturnSummary {

    /**
     * What the caller does with a block a callee handed back.
     */
    enum Use {
        /** The block sits in a variable of the caller. */
        STORED,
        /** The block leaves the caller through its return value. */
        RETURNED,
        /**
         * The block is handed to something else: another call, a
         * global, a struct field or an array element.  What happens to
         * it then is not decided here.
         */
        ESCAPED,
        /** The caller drops the block on the floor. */
        DROPPED
    }

    /**
     * The variable of the caller that holds the block, and what happens
     * to it.
     *
     * @param var  the variable of the caller, or null when the block is
     *             dropped or escapes
     * @param use  what happens to the block
     */
    record Receipt(TacOperand.TacVar var, Use use) {}

    private final GlobalTACStore store;
    private final GlobalCallGraph cg;
    private final Set<String> allocFamilies;
    /**
     * R385: the calls that allocate something that does NOT need a free
     * (a stack allocation).  The summary has to ask the same question
     * the checker asks, or a stack block that a callee hands back is
     * taken for a heap block.
     */
    private final Set<String> noFreeNeededFamilies;
    private final Function<TacFunction, Set<String>> globalsOf;

    /** The global id of every function, so a call resolves to a callee. */
    private final Map<TacFunction, GlobalFunctionId> idByFunction = new HashMap<>();

    /** The callee of a call instruction, per caller function. */
    private final Map<TacFunction, Map<TacInstruction, TacFunction>> calleeByCall =
            new HashMap<>();

    /** The definition of every variable of a function, by name and version. */
    private final Map<TacFunction, Map<DefKey, TacInstruction>> defByFunction =
            new HashMap<>();

    /** The assignments of a function, as the pairs of names they link. */
    private final Map<TacFunction, List<String[]>> aliasEdges = new HashMap<>();

    /** The names a function frees. */
    private final Map<TacFunction, Set<String>> freedNames = new HashMap<>();

    /** The allocation a function hands back to its caller. */
    private final Map<TacFunction, TacInstruction> allocSiteByFunction = new HashMap<>();

    /** The functions whose allocation site has been computed already. */
    private final Set<TacFunction> computed = new HashSet<>();

    AllocReturnSummary(GlobalTACStore store, GlobalCallGraph cg,
                       Set<String> allocFamilies,
                       Set<String> noFreeNeededFamilies,
                       Function<TacFunction, Set<String>> globalsOf) {
        this.store = store;
        this.cg = cg;
        this.allocFamilies = allocFamilies;
        this.noFreeNeededFamilies = noFreeNeededFamilies;
        this.globalsOf = globalsOf;
        for (GlobalFunctionId id : store.allFunctionIds()) {
            store.function(id).ifPresent(f -> idByFunction.putIfAbsent(f, id));
        }
    }

    /** The store this summary reads from. */
    GlobalTACStore store() {
        return store;
    }

    /**
     * The allocation site this function hands back to its caller.
     *
     * @return the allocation instruction, or null when the function does
     *         not hand back a block it allocated
     */
    TacInstruction allocSiteReturnedBy(TacFunction fn) {
        if (computed.contains(fn)) return allocSiteByFunction.get(fn);
        computed.add(fn);
        Set<TacFunction> chain = new HashSet<>();
        chain.add(fn);
        TacInstruction site = resolveReturnedAlloc(fn, chain);
        if (site != null) allocSiteByFunction.put(fn, site);
        return site;
    }

    /**
     * The allocation family of an allocation site.
     *
     * @return the family, or the empty family for a stack allocation
     */
    static String familyOf(TacInstruction site) {
        if (site instanceof TacInstruction.Call c) {
            return MemoryLeakChecker.allocFamilyFor(c);
        }
        if (site instanceof TacInstruction.Alloc) {
            return MemoryLeakChecker.FAMILY_HEAP;
        }
        // A stack allocation is reclaimed when the frame returns; it is
        // not a leak and has no family.
        return MemoryLeakChecker.FAMILY_NONE;
    }

    /**
     * The allocation a function returns, looked for through every
     * {@code Return} of the function.
     */
    private TacInstruction resolveReturnedAlloc(TacFunction fn,
                                                 Set<TacFunction> chain) {
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Return r)) continue;
                if (!(r.value() instanceof TacOperand.TacVar rv)) continue;
                TacInstruction site = followToAlloc(fn, rv, new HashSet<>(chain));
                if (site != null) return site;
            }
        }
        return null;
    }

    /**
     * Follows the definition chain of a variable until it reaches an
     * allocation.
     *
     * <p>The chain is walked in both directions of ownership: an
     * assignment or a cast moves the block from one variable to the
     * next, and a call moves it from the callee's allocation to the
     * caller's variable.</p>
     */
    private TacInstruction followToAlloc(TacFunction fn, TacOperand.TacVar v,
                                         Set<TacFunction> chain) {
        TacInstruction def = defOf(fn, v);
        if (def == null) return null;
        if (def instanceof TacInstruction.Call c) {
            if (MemoryLeakChecker.isAllocNeedingFree(c, allocFamilies,
                    noFreeNeededFamilies)) {
                // The function allocates the block itself.  A function
                // that frees it before returning it does not hand back a
                // block the caller owns - that is a use-after-free, and
                // the leak summary must not report it as a leak.  A
                // function that keeps it in a global of its own keeps
                // the ownership too.
                if (freesVar(fn, def)) return null;
                if (keepsInGlobal(fn, def)) return null;
                return def;
            }
            if (MemoryLeakChecker.isAllocCall(c, allocFamilies)) {
                // R385: an allocation that needs no free - a stack
                // allocation.  It is reclaimed when the frame returns,
                // so it is not a block the caller can lose.
                return null;
            }
            TacFunction callee = calleeOf(fn, def);
            if (callee == null) return null;
            if (!chain.add(callee)) return null;
            TacInstruction site = resolveReturnedAlloc(callee, chain);
            chain.remove(callee);
            return site;
        }
        if (def instanceof TacInstruction.Assign a) {
            return a.source() instanceof TacOperand.TacVar sv
                    ? followToAlloc(fn, sv, chain) : null;
        }
        if (def instanceof TacInstruction.Cast ca) {
            return ca.source() instanceof TacOperand.TacVar sv
                    ? followToAlloc(fn, sv, chain) : null;
        }
        if (def instanceof TacInstruction.Alloc
                || def instanceof TacInstruction.Alloca) {
            return def;
        }
        return null;
    }

    /**
     * Whether the function frees the block the given instruction
     * allocates.
     */
    private boolean freesVar(TacFunction fn, TacInstruction def) {
        TacOperand.TacVar v = targetOf(def);
        if (v == null) return false;
        Set<String> freed = freedNames(fn);
        if (freed.isEmpty()) return false;
        for (String a : aliasClass(fn, v.name())) {
            if (freed.contains(a)) return true;
        }
        return false;
    }

    /**
     * Whether the function keeps the block the given instruction
     * allocates in a file-scope variable of its own.
     */
    private boolean keepsInGlobal(TacFunction fn, TacInstruction def) {
        TacOperand.TacVar v = targetOf(def);
        if (v == null) return false;
        Set<String> globals = globalsOf.apply(fn);
        if (globals == null || globals.isEmpty()) return false;
        for (String a : aliasClass(fn, v.name())) {
            if (globals.contains(a)) return true;
        }
        return false;
    }

    /**
     * The names a function frees.
     */
    private Set<String> freedNames(TacFunction fn) {
        Set<String> cached = freedNames.get(fn);
        if (cached != null) return cached;
        Set<String> out = new HashSet<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Free f
                        && f.operand() instanceof TacOperand.TacVar fv) {
                    out.add(fv.name());
                } else if (ins instanceof TacInstruction.Call c
                        && !c.arguments().isEmpty()
                        && c.arguments().get(0) instanceof TacOperand.TacVar av
                        && MemoryLeakChecker.freeFamilyOfCall(c) != null) {
                    out.add(av.name());
                }
            }
        }
        freedNames.put(fn, out);
        return out;
    }

    /**
     * What the caller does with the block the call brought back.
     *
     * @param caller   the function that made the call
     * @param call     the call instruction
     * @param globals  the file-scope variables of the caller's unit
     */
    Receipt receiptAt(TacFunction caller, TacInstruction.Call call,
                      Set<String> globals) {
        TacOperand.TacVar target = asVar(call.target());
        if (target == null) return new Receipt(null, Use.DROPPED);
        for (TacBasicBlock block : caller.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Return r) {
                    if (sameVar(r.value(), target)) {
                        return new Receipt(target, Use.RETURNED);
                    }
                    continue;
                }
                if (ins instanceof TacInstruction.Assign a) {
                    if (!sameVar(a.source(), target)) continue;
                    TacOperand.TacVar dst = asVar(a.target());
                    if (dst == null) return new Receipt(null, Use.ESCAPED);
                    return storedIn(caller, dst, globals, a);
                }
                if (ins instanceof TacInstruction.Cast ca) {
                    if (!sameVar(ca.source(), target)) continue;
                    TacOperand.TacVar dst = asVar(ca.target());
                    if (dst == null) return new Receipt(null, Use.ESCAPED);
                    return storedIn(caller, dst, globals, ca);
                }
                if (ins instanceof TacInstruction.Call c2) {
                    if (holdsVar(c2.arguments(), target)) {
                        return new Receipt(target, Use.ESCAPED);
                    }
                    continue;
                }
                if (ins instanceof TacInstruction.Invoke iv) {
                    if (holdsVar(iv.arguments(), target)) {
                        return new Receipt(target, Use.ESCAPED);
                    }
                    continue;
                }
                if (ins instanceof TacInstruction.VariadicCall vc) {
                    if (holdsVar(vc.fixedArgs(), target)
                            || holdsVar(vc.varArgs(), target)) {
                        return new Receipt(target, Use.ESCAPED);
                    }
                    continue;
                }
                if (ins instanceof TacInstruction.Free f) {
                    if (sameVar(f.operand(), target)) {
                        return new Receipt(target, Use.ESCAPED);
                    }
                    continue;
                }
            }
        }
        return new Receipt(null, Use.DROPPED);
    }

    /**
     * What happens to a block that sits in a variable of the caller.
     *
     * <p>The whole alias class of the variable is looked at: the block
     * may reach a global, another call, a struct field or an array
     * element through one or more assignments, and in each of those
     * cases the caller is not the owner any more.</p>
     */
    private Receipt storedIn(TacFunction caller, TacOperand.TacVar dst,
                             Set<String> globals, TacInstruction entry) {
        Set<String> alias = aliasClass(caller, dst.name());
        for (String name : alias) {
            if (globals.contains(name)) return new Receipt(dst, Use.ESCAPED);
        }
        // R385: the block enters the caller at `entry`, so only what
        // happens AFTER that instruction can be an escape of it.  An
        // instruction that comes before it cannot carry the block: the
        // block did not exist yet.
        //
        // This matters because the two versions of one name share the
        // bare name, so the alias class of the block that comes back
        // also holds the variable that went IN - and the call that took
        // it as its argument would look like an escape of the block.
        boolean entered = entry == null;
        for (TacBasicBlock block : caller.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!entered) {
                    if (ins == entry) entered = true;
                    continue;
                }
                if (ins instanceof TacInstruction.Assign a) {
                    if (!alias.contains(nameOf(a.source()))) continue;
                    if (!(a.target() instanceof TacOperand.TacVar)) {
                        // A struct field or an array element: the block
                        // is not a local any more.
                        return new Receipt(dst, Use.ESCAPED);
                    }
                } else if (ins instanceof TacInstruction.Cast ca) {
                    if (!alias.contains(nameOf(ca.source()))) continue;
                    if (!(ca.target() instanceof TacOperand.TacVar)) {
                        return new Receipt(dst, Use.ESCAPED);
                    }
                } else if (ins instanceof TacInstruction.Call c) {
                    if (holdsName(c.arguments(), alias)) {
                        return new Receipt(dst, Use.ESCAPED);
                    }
                } else if (ins instanceof TacInstruction.Invoke iv) {
                    if (holdsName(iv.arguments(), alias)) {
                        return new Receipt(dst, Use.ESCAPED);
                    }
                } else if (ins instanceof TacInstruction.VariadicCall vc) {
                    if (holdsName(vc.fixedArgs(), alias)
                            || holdsName(vc.varArgs(), alias)) {
                        return new Receipt(dst, Use.ESCAPED);
                    }
                }
            }
        }
        return new Receipt(dst, Use.STORED);
    }

    /**
     * The variables that hold the same block as the given variable: the
     * ones it is assigned to and the ones it is assigned from.
     */
    Set<String> aliasClass(TacFunction fn, String varName) {
        Set<String> visited = new HashSet<>();
        Deque<String> work = new ArrayDeque<>();
        work.add(varName);
        while (!work.isEmpty()) {
            String cur = work.poll();
            if (!visited.add(cur)) continue;
            for (String[] edge : edgesOf(fn)) {
                if (edge[0].equals(cur)) work.add(edge[1]);
                if (edge[1].equals(cur)) work.add(edge[0]);
            }
        }
        return visited;
    }

    /**
     * The assignments of a function, as the pairs of names they link.
     */
    private List<String[]> edgesOf(TacFunction fn) {
        List<String[]> cached = aliasEdges.get(fn);
        if (cached != null) return cached;
        List<String[]> out = new ArrayList<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                String dst = null;
                String src = null;
                if (ins instanceof TacInstruction.Assign a) {
                    dst = nameOf(a.target());
                    src = nameOf(a.source());
                } else if (ins instanceof TacInstruction.Cast ca) {
                    dst = nameOf(ca.target());
                    src = nameOf(ca.source());
                }
                if (dst == null || src == null) continue;
                out.add(new String[] {dst, src});
            }
        }
        aliasEdges.put(fn, out);
        return out;
    }

    /** The callee of a call instruction, or null when it is unknown. */
    TacFunction calleeOf(TacFunction caller, TacInstruction callIns) {
        Map<TacInstruction, TacFunction> byCall = calleeByCall.get(caller);
        if (byCall == null) {
            byCall = new java.util.IdentityHashMap<>();
            GlobalFunctionId id = idByFunction.get(caller);
            if (id != null && cg != null) {
                for (CallSite cs : cg.callSitesFrom(id)) {
                    TacInstruction ci = cs.callInstruction();
                    if (ci == null) continue;
                    TacFunction callee = store.function(cs.callee()).orElse(null);
                    if (callee != null) byCall.putIfAbsent(ci, callee);
                }
            }
            calleeByCall.put(caller, byCall);
        }
        return byCall.get(callIns);
    }

    /** The instruction that defines a variable, or null. */
    private TacInstruction defOf(TacFunction fn, TacOperand.TacVar v) {
        Map<DefKey, TacInstruction> defs = defByFunction.get(fn);
        if (defs == null) {
            defs = new HashMap<>();
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    TacOperand.TacVar dst = targetOf(ins);
                    if (dst == null) continue;
                    defs.putIfAbsent(new DefKey(dst.name(), dst.version()), ins);
                }
            }
            defByFunction.put(fn, defs);
        }
        return defs.get(new DefKey(v.name(), v.version()));
    }

    /** The variable an instruction defines, or null. */
    private static TacOperand.TacVar targetOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) return asVar(a.target());
        if (ins instanceof TacInstruction.Cast c) return asVar(c.target());
        if (ins instanceof TacInstruction.Call c) return asVar(c.target());
        if (ins instanceof TacInstruction.Alloc a) return asVar(a.target());
        if (ins instanceof TacInstruction.Alloca a) return a.target();
        return null;
    }

    /** The variable an operand names, or null. */
    private static TacOperand.TacVar asVar(TacOperand op) {
        return op instanceof TacOperand.TacVar v ? v : null;
    }

    /** The bare name of an operand, or null. */
    private static String nameOf(TacOperand op) {
        return op instanceof TacOperand.TacVar v ? v.name() : null;
    }

    /** Whether two operands are the same variable. */
    private static boolean sameVar(TacOperand a, TacOperand b) {
        TacOperand.TacVar va = asVar(a);
        TacOperand.TacVar vb = asVar(b);
        if (va == null || vb == null) return false;
        return va.name().equals(vb.name()) && va.version() == vb.version();
    }

    /** Whether an argument list holds the given variable. */
    private static boolean holdsVar(List<TacOperand> args, TacOperand.TacVar v) {
        for (TacOperand a : args) {
            if (sameVar(a, v)) return true;
        }
        return false;
    }

    /** Whether an argument list holds a variable of the given names. */
    private static boolean holdsName(List<TacOperand> args, Set<String> names) {
        for (TacOperand a : args) {
            String n = nameOf(a);
            if (n != null && names.contains(n)) return true;
        }
        return false;
    }

    /** The key of a definition: the name of a variable and its version. */
    private record DefKey(String name, int version) {}
}
