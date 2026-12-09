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
package org.fathom.dfa.analyze;

import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;
import org.fathom.dfa.checkers.SinkFamilyRegistry;
import org.fathom.dfa.store.GlobalFunctionId;
import org.fathom.dfa.store.GlobalTACStore;

/**
 * R6.M2: Steinsgaard-style (union-find-based) points-to analysis.
 *
 * <p>Steinsgaard's algorithm achieves <em>O(n)</em> time complexity by
 * maintaining an equivalence relation on abstract locations: when two
 * locations are unioned, they share the same points-to set. This trades
 * precision for speed vs. Andersen's O(n³) inclusion-based analysis —
 * acceptable here because (a) the Juliet test suite is conservative under
 * either algorithm (allows FPs), and (b) we need fast multi-TU runs.</p>
 *
 * <h3>Transfer rules</h3>
 * <pre>
 *   p = &amp;q        →  pts(p) = { q }
 *   p = q          →  unify( pts(p), pts(q) )
 *   p = malloc()   →  pts(p) = { new alloc }
 *   *p = q         →  for each o in pts(p): unify( pts(o), pts(q) )
 *   p = *q         →  for each o in pts(q): unify( pts(p), pts(o) )
 *   GEP            →  propagate (base's pts flows to the result's pts)
 * </pre>
 *
 * <h3>Usage</h3>
 * <pre>
 *   PointsToEngine pts = new PointsToEngine(store);
 *   boolean may = pts.mayAlias(varA, varB);
 * </pre>
 *
 * <p>v1 conservatively treats every call to a function in the {@code alloc}
 * family as a fresh allocation, and ignores value flow through Load/Store
 * unless the address operand's points-to set is a singleton. Both Store
 * and Load cases are essential for distinguishing two malloc'd objects
 * — R6.M3 (the heap model) will refine this.</p>
 */
public final class PointsToEngine {

    private final GlobalTACStore store;
    /** {@code (SSA identity of the variable) → points-to set}. An empty
     *  set means "unknown / not yet tracked".
     *
     *  <p>R260: the key used to be the bare variable name. That made
     *  {@code p_0} and {@code p_1} — two different SSA definitions of
     *  the same source variable — share one points-to set, so
     *  {@code p = malloc(); free(p); p = malloc(); free(p);} reported
     *  the second {@code free} as a double free of the second
     *  allocation. The key is now the full SSA identity
     *  (name + version), so each definition carries its own set.</p> */
    private final Map<String, Set<AbstractLoc>> pointsTo = new HashMap<>();
    /** Union-find over {@link AbstractLoc}: each loc's representative is
     *  itself, or its parent after a merge. */
    private final Map<AbstractLoc, AbstractLoc> parent = new HashMap<>();

    public PointsToEngine(GlobalTACStore store) {
        this.store = store;
        analyze();
    }

    /**
     * The points-to key of a variable: its SSA identity.
     *
     * <p>R260: this used to be {@code TacVar.name()}. The bare name
     * cannot distinguish two SSA definitions of the same source
     * variable ({@code p_0} vs {@code p_1}), so reassigning a pointer
     * merged the two definitions' allocation sets and made the
     * double-free / use-after-free checks report a free of an
     * allocation that the pointer no longer refers to.
     *
     * <p>The separator is {@code '@'} because a C identifier cannot
     * contain it, so {@code name@version} cannot collide with a
     * variable literally called {@code p_1}.</p>
     */
    private static String key(TacOperand.TacVar v) {
        return v.name() + "@" + v.version();
    }

    /** Whether two variables may point to the same location. */
    public boolean mayAlias(TacOperand.TacVar a, TacOperand.TacVar b) {
        if (a == null || b == null) return true; // conservative
        Set<AbstractLoc> pa = pointsTo.get(key(a));
        Set<AbstractLoc> pb = pointsTo.get(key(b));
        if (pa == null || pb == null || pa.isEmpty() || pb.isEmpty()) {
            return true; // unknown — assume may-alias
        }
        for (AbstractLoc x : pa) {
            for (AbstractLoc y : pb) {
                if (find(x).equals(find(y))) return true;
            }
        }
        return false;
    }

    /** Read-only view of {@code v}'s points-to set. Returns empty if the
     *  variable hasn't been tracked. */
    public Set<AbstractLoc> pointsToSet(TacOperand.TacVar v) {
        if (v == null) return Set.of();
        Set<AbstractLoc> s = pointsTo.get(key(v));
        return s == null ? Set.of() : s;
    }

    /** Union-find find with path compression. */
    private AbstractLoc find(AbstractLoc x) {
        AbstractLoc p = parent.get(x);
        if (p == null) {
            parent.put(x, x);
            return x;
        }
        if (!p.equals(x)) {
            p = find(p);
            parent.put(x, p);
        }
        return p;
    }

    /** Merge two locations. */
    private void union(AbstractLoc a, AbstractLoc b) {
        AbstractLoc ra = find(a);
        AbstractLoc rb = find(b);
        if (!ra.equals(rb)) parent.put(ra, rb);
    }

    private Set<AbstractLoc> pointSet(TacOperand.TacVar v) {
        return pointsTo.computeIfAbsent(key(v), k -> new LinkedHashSet<>());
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

    private static boolean isAllocCall(String calleeName) {
        if (calleeName == null) return false;
        Set<String> alloc = SinkFamilyRegistry.defaults().family("alloc");
        if (alloc == null) return false;
        for (String prefix : alloc) {
            if (calleeName.equals(prefix)
                    || calleeName.startsWith(prefix + "_")) return true;
        }
        return false;
    }

    /** Walk every function in the store, applying the Steinsgaard transfer rules.
     *  v1 conservative: a single forward scan. */
    private void analyze() {
        for (GlobalFunctionId fid : store.allFunctionIds()) {
            TacFunction fn = store.function(fid).orElse(null);
            if (fn == null) continue;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    transfer(ins);
                }
            }
        }
    }

    private void transfer(TacInstruction ins) {
        // p = malloc(): pts(p) = { new alloc }
        if (ins instanceof TacInstruction.Call c
                && c.target() instanceof TacOperand.TacVar dst
                && isAllocCall(calleeName(c.function()))) {
            pointSet(dst).clear();
            pointSet(dst).add(AbstractLoc.alloc(ins));
            return;
        }
        // p = q → merge pts(p) with pts(q)
        if (ins instanceof TacInstruction.Assign a
                && a.target() instanceof TacOperand.TacVar dst
                && a.source() instanceof TacOperand.TacVar src) {
            unifyVars(dst, src);
            return;
        }
        // GEP(base, ...) → result's pts = base's pts (pointer arithmetic)
        if (ins instanceof TacInstruction.GetElementPtr) {
            TacInstruction.GetElementPtr gep =
                    (TacInstruction.GetElementPtr) ins;
            TacOperand dstOp = gep.target();
            TacOperand baseOp = gep.base();
            if (dstOp instanceof TacOperand.TacVar
                    && baseOp instanceof TacOperand.TacVar) {
                TacOperand.TacVar dst = (TacOperand.TacVar) dstOp;
                TacOperand.TacVar base = (TacOperand.TacVar) baseOp;
                Set<AbstractLoc> src = pointsTo.get(key(base));
                if (src != null && !src.isEmpty()) {
                    pointSet(dst).clear();
                    pointSet(dst).addAll(src);
                }
            }
            return;
        }
        // *p = q → for each o in pts(p): unify pts(o) with pts(q)
        if (ins instanceof TacInstruction.Store st
                && st.address() instanceof TacOperand.TacVar addr
                && st.value() instanceof TacOperand.TacVar val) {
            Set<AbstractLoc> pa = pointsTo.get(key(addr));
            Set<AbstractLoc> pv = pointsTo.get(key(val));
            if (pa != null && pv != null && !pa.isEmpty() && !pv.isEmpty()) {
                for (AbstractLoc o : pa) {
                    for (AbstractLoc v : pv) union(o, v);
                }
            }
            return;
        }
        // p = *q → for each o in pts(q): unify pts(p) with pts(o)
        if (ins instanceof TacInstruction.Load ld
                && ld.target() instanceof TacOperand.TacVar dst
                && ld.address() instanceof TacOperand.TacVar addr) {
            Set<AbstractLoc> pa = pointsTo.get(key(addr));
            if (pa != null && !pa.isEmpty()) {
                pointSet(dst).clear();
                for (AbstractLoc o : pa) pointSet(dst).add(find(o));
            }
            return;
        }
    }

    private void unifyVars(TacOperand.TacVar a, TacOperand.TacVar b) {
        Set<AbstractLoc> pa = pointsTo.get(key(a));
        Set<AbstractLoc> pb = pointsTo.get(key(b));
        if (pa == null || pa.isEmpty()) {
            if (pb != null && !pb.isEmpty()) {
                pointSet(a).addAll(pb);
            }
            return;
        }
        if (pb == null || pb.isEmpty()) {
            pointSet(b).addAll(pa);
            return;
        }
        // Both sides non-empty: pairwise union
        for (AbstractLoc x : pa) {
            for (AbstractLoc y : pb) union(x, y);
        }
        pointSet(a).addAll(pb);
        pointSet(b).addAll(pa);
    }
}
