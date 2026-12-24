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
package io.github.maijunsec.fathom.dfa.analyze.pointer;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;

/**
 * R6.M3: abstract heap model.
 *
 * <p>Wraps {@link PointsToEngine} with a layer that exposes heap-related
 * queries to the R6.M4 checker integrations:</p>
 *
 * <ul>
 *   <li>{@link #isHeapAlloc(TacOperand.TacVar)} — does the variable's
 *       points-to set contain only {@link AbstractLoc.Kind#ALLOC} locations?</li>
 *   <li>{@link #allocSitesFor(TacOperand.TacVar)} — the allocation
 *       instructions the variable may point to.</li>
 *   <li>{@link #isFreshAllocation(TacInstruction)} — is this instruction
 *       a call from the {@code alloc} family?</li>
 *   <li>{@link #mayAliasAcrossAllocations(TacOperand.TacVar,
 *       TacOperand.TacVar)} — R6.M3's key contribution: two variables
 *       can alias only if they share at least one abstract allocation site.
 *       If {@code a} points to {@code alloc_1}, {@code b} points to
 *       {@code alloc_2}, and the two sets are disjoint, they cannot alias.</li>
 * </ul>
 *
 * <p>v1 assumes a single global heap (no per-thread arena, no custom
 * allocators). Future milestones will refine realloc, fixed-size arrays,
 * and field-sensitive tracking.</p>
 */
public final class HeapModel {

    private final PointsToEngine pts;
    private final Map<TacInstruction, AllocSite> allocSites = new LinkedHashMap<>();
    private int nextSiteId = 0;

    public HeapModel(PointsToEngine pts, GlobalTACStore store) {
        this.pts = pts;
        buildAllocSites(store);
    }

    private void buildAllocSites(GlobalTACStore store) {
        Set<String> alloc = SinkFamilyRegistry.defaults().family("alloc");
        for (var fid : store.allFunctionIds()) {
            TacFunction fn = store.function(fid).orElse(null);
            if (fn == null) continue;
            for (var block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (ins instanceof TacInstruction.Call c
                            && c.target() instanceof TacOperand.TacVar dst
                            && calleeIsAlloc(c.function(), alloc)) {
                        String callee = calleeName(c.function());
                        allocSites.put(ins, new AllocSite(ins, callee, dst));
                    }
                }
            }
        }
    }

    public boolean isFreshAllocation(TacInstruction ins) {
        return allocSites.containsKey(ins);
    }

    /**
     * R6.M4: conservative "could be a heap allocation" predicate.
     *
     * <p>Returns {@code true} when the variable's points-to set is
     * <em>consistent with</em> a heap allocation. The rules:</p>
     * <ul>
     *   <li><b>Empty set</b> (no alloc call observed) → return {@code true}.
     *       The variable could have been allocated on the heap via a path
     *       we didn't track; that's the conservative answer for UAF reporting.</li>
     *   <li><b>Non-empty with at least one ALLOC</b> → return {@code true}.
     *       Heap is possible.</li>
     *   <li><b>Non-empty but only non-ALLOC entries</b> (e.g. all VAR,
     *   <li><b>Non-empty but only named objects' storages</b> (the R271
     *       address-of reading: the pointer points at a stack or static
     *       slot) -> return {@code true}. The pointer is not a heap
     *       block, but the heap model does not act on that fact yet, and
     *       answering "not heap" would silence the use-after-free
     *       reports that the empty-set rule deliberately keeps alive. A
     *       pointer to a stack address that is freed and used afterwards
     *       is a different weakness (CWE-590), not this one.</li>
     *   <li><b>Non-empty but only other non-ALLOC entries</b> -> return
     *       {@code false}. The variable is provably not a heap
     *       allocation, so UAF is impossible.</li>
     *
     * <p>v1: a previous version returned {@code false} for the empty set,
     * causing a large-scale regression (most variables have empty points-to
     * sets under the R6.M2 Steinsgaard analysis, and all UAF findings were
     * swallowed). This fix aligns with the "false positive over false negative"
     * principle.</p>
     *
     * <p>R303: the question is asked about one function.  The points-to
     * set belongs to the function that holds the variable, so the id
     * names the scope the answer is read from.</p>
     */
    public boolean isHeapAlloc(GlobalFunctionId fid, TacOperand.TacVar v) {
        Set<AbstractLoc> ps = pts.pointsToSet(fid, v);
        // Empty set = untracked → assume heap (conservative).
        if (ps == null || ps.isEmpty()) return true;
        for (AbstractLoc l : ps) {
            if (l.kind() == AbstractLoc.Kind.ALLOC) return true;
            // R271: a named object's storage is not a heap block, but
            // nothing consumes that fact yet. Keep the conservative
            // answer so that no checker's verdict changes with this
            // round's address-of reading.
            if (l.kind() == AbstractLoc.Kind.VAR) return true;
        }
        // Non-empty but no ALLOC → provably not heap (e.g. stack address or static global).
        return false;
    }

    /**
     * R303: the allocation instructions the variable may point to.
     *
     * <p>The set belongs to the function that holds the variable, so
     * the id names the scope the answer is read from.</p>
     */
    public Set<AbstractLoc> allocSitesFor(GlobalFunctionId fid,
                                          TacOperand.TacVar v) {
        return pts.pointsToSet(fid, v);
    }

    /**
     * The heap objects the variable may hold.
     *
     * <p>This is the question the release side asks: two pointers
     * that hold the same heap object are two names for one block.</p>
     */
    public Set<AbstractLoc> heapObjectsFor(GlobalFunctionId fid,
                                            TacOperand.TacVar v) {
        return pts.heapObjects(fid, v);
    }

    /**
     * R6.M3's key query: two variables can alias only if they share at least
     * one allocation site. If either variable is untracked, return
     * {@code true} (conservative); otherwise, check whether their points-to
     * sets intersect on {@link AbstractLoc.Kind#ALLOC} locations.
     */
    public boolean mayAliasAcrossAllocations(GlobalFunctionId fid,
                                             TacOperand.TacVar a,
                                             TacOperand.TacVar b) {
        if (a == null || b == null) return true;
        Set<AbstractLoc> pa = pts.pointsToSet(fid, a);
        Set<AbstractLoc> pb = pts.pointsToSet(fid, b);
        if (pa == null || pa.isEmpty()
                || pb == null || pb.isEmpty()) {
            return true; // unknown → conservative
        }
        for (AbstractLoc x : pa) {
            for (AbstractLoc y : pb) {
                if (x.kind() == AbstractLoc.Kind.ALLOC
                        && y.kind() == AbstractLoc.Kind.ALLOC
                        && x.equals(y)) {
                    return true;
                }
            }
        }
        return false;
    }

    public int allocSiteCount() { return allocSites.size(); }

    private static boolean calleeIsAlloc(TacOperand calleeOp,
                                         Set<String> alloc) {
        if (alloc == null) return false;
        String name = calleeName(calleeOp);
        if (name == null) return false;
        for (String prefix : alloc) {
            if (name.equals(prefix) || name.startsWith(prefix + "_")) return true;
        }
        return false;
    }

    private static String calleeName(TacOperand calleeOp) {
        if (calleeOp instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) return s;
        if (calleeOp instanceof TacOperand.TacVar tv) {
            int idx = tv.name().lastIndexOf('_');
            if (idx > 0) {
                String tail = tv.name().substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    return tv.name().substring(0, idx);
                }
            }
            return tv.name();
        }
        return null;
    }

    /** Diagnostics: metadata for an allocation site. */
    public record AllocSite(TacInstruction call, String calleeName,
                            TacOperand.TacVar result) {}
}
