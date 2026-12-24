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

import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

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
 *   p = (T*)q      →  pts(p) = pts(q)          (R303: a cast is not a new object)
 *   p = malloc()   →  pts(p) = { new alloc }
 *   *p = q         →  for each o in pts(p): unify( pts(o), pts(q) )
 *   p = *q         →  for each o in pts(q): unify( pts(p), pts(o) )
 *   GEP            →  propagate (base's pts flows to the result's pts)
 * </pre>
 *
 * <h3>Scoping (R303)</h3>
 *
 * <p>A variable's points-to set belongs to the <em>function</em> that
 * holds it.  The key is the scope (the global function id) plus the
 * SSA identity of the variable, so two functions' locals that share a
 * name are two different sets - otherwise one caller's allocation
 * would land in the other caller's set and the two callers could not
 * be told apart.</p>
 *
 * <p>An abstract heap object is identified by the (scope, index) pair
 * of the instruction that allocated it, not by the instruction itself:
 * a TAC instruction is a record, so two functions' identical
 * {@code call_0 = malloc_0(10)} are the same value and would
 * otherwise be the same heap block.</p>
 *
 * <h3>Usage</h3>
 * <pre>
 *   PointsToEngine pts = new PointsToEngine(store);
 *   boolean may = pts.mayAlias(fid, varA, varB);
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
    /** {@code (scope + SSA identity of the variable) → points-to set}.
     *  An empty set means "unknown / not yet tracked".
     *
     *  <p>R260: the key used to be the bare variable name. That made
     *  {@code p_0} and {@code p_1} — two different SSA definitions of
     *  the same source variable — share one points-to set, so
     *  {@code p = malloc(); free(p); p = malloc(); free(p);} reported
     *  the second {@code free} as a double free of the second
     *  allocation. The key is now the full SSA identity
     *  (name + version), so each definition carries its own set.</p>
     *
     *  <p>R303: the key also carries the scope, so that two functions'
     *  locals that share a name are two different sets.</p> */
    private final Map<String, Set<AbstractLoc>> pointsTo = new HashMap<>();
    /** Union-find over {@link AbstractLoc}: each loc's representative is
     *  itself, or its parent after a merge. */
    private final Map<AbstractLoc, AbstractLoc> parent = new HashMap<>();
    /**
     * R271: the latest definition of each variable name in the function
     * being scanned, and the function's own name.
     *
     * <p>The address-of reading needs both. A pointer that points at a
     * named object's storage does not say what that object <em>holds</em>;
     * to answer that, the engine looks the object up by name and reads
     * the value's own points-to set. The name alone is not enough (two
     * functions may have a local of the same name) and the SSA version
     * is not needed (a storage does not change when the variable is
     * redefined).</p>
     */
    private final Map<String, TacOperand.TacVar> latestDef = new HashMap<>();
    private String currentFunction = "";
    /**
     * R273: the file-scope variables of every translation unit, and the
     * file the current function belongs to.
     *
     * <p>A global is one object however many functions take its
     * address, so its storage cannot be keyed by the function.  The
     * file's global table says which names live at file scope, and
     * {@link StorageScopes} turns that into the scope a name lives
     * in.</p>
     */
    private Map<String, Map<String, io.github.maijunsec.fathom.tac.ir.TacProgram.Linkage>> globalScopes =
            Map.of();
    private String currentFile = "";
    /**
     * R303: the scope of the function being scanned - the global
     * function id.  It keys the points-to sets and names the
     * allocation sites, so two functions' locals and two callers'
     * allocations stay apart.
     */
    private String currentScope = "";
    /**
     * R303: the id of every function the scan met, by its name.  The
     * scope of a points-to set is the function's id, and a reader that
     * holds a name rather than an id needs the way to get there.
     */
    private final Map<String, GlobalFunctionId> idByName = new HashMap<>();

    public PointsToEngine(GlobalTACStore store) {
        this.store = store;
        analyze();
    }

    /**
     * The points-to key of a variable inside one scope: the scope
     * plus the variable's SSA identity.
     *
     * <p>R260: this used to be {@code TacVar.name()}. The bare name
     * cannot distinguish two SSA definitions of the same source
     * variable ({@code p_0} vs {@code p_1}), so reassigning a pointer
     * merged the two definitions' allocation sets and made the
     * double-free / use-after-free checks report a free of an
     * allocation that the pointer no longer refers to.
     *
     * <p>R303: the scope joins it, because a bare name plus a version
     * still names two different variables when two functions have a
     * local of the same name.</p>
     *
     * <p>The separator is {@code '@'} because a C identifier cannot
     * contain it, so {@code name@version} cannot collide with a
     * variable literally called {@code p_1}.</p>
     */
    private static String key(String scope, TacOperand.TacVar v) {
        return scope + "|" + v.name() + "@" + v.version();
    }

    /** The points-to key of a variable in the function the id names. */
    private static String key(GlobalFunctionId fid, TacOperand.TacVar v) {
        return key(fid.toString(), v);
    }

    /** Whether two variables may point to the same location. */
    public boolean mayAlias(GlobalFunctionId fid,
                            TacOperand.TacVar a, TacOperand.TacVar b) {
        if (a == null || b == null) return true; // conservative
        Set<AbstractLoc> pa = pointsTo.get(key(fid, a));
        Set<AbstractLoc> pb = pointsTo.get(key(fid, b));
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

    /**
     * R303: the heap objects a variable may hold.
     *
     * <p>This is the question "which object does this pointer hold",
     * and it is the question the release side asks: two pointers that
     * hold the same object are two names for one heap block, so
     * releasing both is a double free.  Only the ALLOC locations
     * count - a pointer into a stack slot is not a heap block, and
     * releasing it twice is a different weakness (CWE-590).</p>
     *
     * <p>An empty set means the model did not place this variable on
     * any heap block.  What that means is the caller's decision, and
     * the two callers decide differently: an alias question wants
     * "cannot rule it out", while the release side wants "these are
     * two objects" - treating an unknown block as "possibly the same"
     * would say that every release may be a release of every other
     * release in the function.</p>
     */
    public Set<AbstractLoc> heapObjects(GlobalFunctionId fid,
                                         TacOperand.TacVar v) {
        if (v == null) return Set.of();
        Set<AbstractLoc> ps = pointsTo.get(key(fid, v));
        if (ps == null || ps.isEmpty()) return Set.of();
        Set<AbstractLoc> out = new LinkedHashSet<>();
        for (AbstractLoc l : ps) {
            if (l.kind() == AbstractLoc.Kind.ALLOC) out.add(find(l));
        }
        return out;
    }

    /** Read-only view of {@code v}'s points-to set. Returns empty if the
     *  variable hasn't been tracked. */
    public Set<AbstractLoc> pointsToSet(GlobalFunctionId fid,
                                         TacOperand.TacVar v) {
        if (v == null) return Set.of();
        Set<AbstractLoc> s = pointsTo.get(key(fid, v));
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
        return pointsTo.computeIfAbsent(key(currentScope, v),
                k -> new LinkedHashSet<>());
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
        globalScopes = StorageScopes.allGlobals(store);
        for (GlobalFunctionId fid : store.allFunctionIds()) {
            TacFunction fn = store.function(fid).orElse(null);
            if (fn == null) continue;
            currentFunction = fn.name();
            currentFile = StorageScopes.fileOf(fid);
            // R303: the scope of the function being scanned.  It keys
            // the points-to sets, so two functions' locals that share
            // a name are two different sets.
            currentScope = fid.toString();
            idByName.putIfAbsent(fn.name(), fid);
            latestDef.clear();
            int index = 0;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    transfer(ins, index++);
                }
            }
        }
    }

    /**
     * R303: the id of the function with this name, or null.
     *
     * <p>The scope of a points-to set is the global function id, so a
     * reader that holds a function's <em>name</em> rather than its id
     * needs this to ask the question.  Two translation units can
     * define the same name; the first one the scan met wins, and a
     * reader that means a particular one says so.</p>
     */
    public GlobalFunctionId functionIdOf(String name) {
        return idByName.get(name);
    }

    /**
     * R271: the location an address operand designates, or {@code null}
     * when the operand is not an address.
     *
     * <p>{@code &x} designates the storage of {@code x}; {@code &obj.f}
     * designates the field's storage on top of the object; and
     * {@code &arr[3]} designates the <em>array</em>, because the buffer
     * is the unit the array analyses reason about - the same convention
     * {@link TacAddresses} uses.</p>
     */
    private AbstractLoc addressLocation(TacOperand op) {
        TacOperand.AddressOf a = TacAddresses.addressOf(op);
        if (a != null) {
            if (!a.designatesNamedObject()) return null;
            String path = a.memberPath();
            if (path.startsWith(".")) {
                String field = path.substring(1);
                if (field.isEmpty()) return null;
                return AbstractLoc.field(
                        AbstractLoc.storage(scopeOf(a.baseName()), a.baseName()),
                        field);
            }
            return AbstractLoc.storage(scopeOf(a.baseName()), a.baseName());
        }
        // The legacy shape: a string constant that starts with "&".
        String legacy = TacAddresses.rootVariable(op);
        if (legacy == null) return null;
        return AbstractLoc.storage(scopeOf(legacy), legacy);
    }

    /**
     * R273: the scope the named object lives in - the function for a
     * local, a file scope for a global.
     */
    private String scopeOf(String name) {
        return StorageScopes.scopeOf(name, globalScopes, currentFile,
                currentFunction);
    }

    /**
     * R271: what the storage of a named object holds, or {@code null}
     * when that is not known.
     *
     * <p>The storage of {@code p} holds whatever {@code p} holds, so the
     * answer is the points-to set of the variable of that name. A
     * location that is not a named object's storage - an allocation
     * site, say - has no such answer.</p>
     */
    private Set<AbstractLoc> contentOf(AbstractLoc loc) {
        AbstractLoc.Storage s = loc.storageOrigin();
        if (s == null) return null;
        TacOperand.TacVar v = latestDef.get(s.name());
        if (v == null) return null;
        Set<AbstractLoc> pts = pointsTo.get(key(currentScope, v));
        return (pts == null || pts.isEmpty()) ? null : pts;
    }

    /** The variable an instruction defines, or {@code null}. */
    private static TacOperand.TacVar definedBy(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) return asVar(a.target());
        if (ins instanceof TacInstruction.UnaryOp u) return asVar(u.target());
        if (ins instanceof TacInstruction.BinaryOp b) return asVar(b.target());
        if (ins instanceof TacInstruction.Call c) return asVar(c.target());
        if (ins instanceof TacInstruction.Alloca a) return asVar(a.target());
        if (ins instanceof TacInstruction.GetElementPtr g) return asVar(g.target());
        if (ins instanceof TacInstruction.ExtractValue e) return asVar(e.target());
        if (ins instanceof TacInstruction.Cast c) return asVar(c.target());
        if (ins instanceof TacInstruction.Load l) return asVar(l.target());
        if (ins instanceof TacInstruction.Invoke i) return asVar(i.target());
        // R340: a C++ `new` is an instruction of its own, and it
        // defines the variable that holds the fresh object.
        if (ins instanceof TacInstruction.Alloc a) return asVar(a.target());
        return null;
    }

    private static TacOperand.TacVar asVar(TacOperand op) {
        return (op instanceof TacOperand.TacVar v) ? v : null;
    }

    private void transfer(TacInstruction ins, int index) {
        // R271: remember which variable this instruction defines, so
        // that "what does the storage of x hold" can be answered later.
        TacOperand.TacVar def = definedBy(ins);
        if (def != null) latestDef.put(def.name(), def);

        // R303: x = phi(a, b, ...) → the merged value is one of the
        // incoming ones.  A merge is not a new object: the merged
        // variable holds whatever the predecessor held, so its
        // points-to set is the union of the incoming sets.  Without
        // this rule a pointer that was merged out of a branch had no
        // object at all, and every question that needed it - "is this
        // the same block as that one?" - had no answer to give.
        if (ins instanceof TacInstruction.Phi p
                && p.target() instanceof TacOperand.TacVar dst) {
            for (TacInstruction.Phi.Incoming inc : p.incoming()) {
                if (inc.source() instanceof TacOperand.TacVar src) {
                    Set<AbstractLoc> ps = pointsTo.get(key(currentScope, src));
                    if (ps != null && !ps.isEmpty()) pointSet(dst).addAll(ps);
                }
            }
            return;
        }
        if (ins instanceof TacInstruction.LoopPhi lp
                && lp.target() instanceof TacOperand.TacVar dst) {
            for (TacInstruction.Phi.Incoming inc : lp.incoming()) {
                if (inc.source() instanceof TacOperand.TacVar src) {
                    Set<AbstractLoc> ps = pointsTo.get(key(currentScope, src));
                    if (ps != null && !ps.isEmpty()) pointSet(dst).addAll(ps);
                }
            }
            return;
        }
        // R340: p = new T() -> pts(p) = { new alloc }.
        //
        // The TAC builder lowers `p = new T` to an Alloc and an
        // assignment, so the allocation is an instruction and not a
        // call - and the points-to engine did not know it.  Every
        // `new`-ed pointer was therefore unknown to the heap model,
        // and a pointer that the model cannot place is a pointer the
        // release side has to treat as "not known to be a heap
        // block".
        if (ins instanceof TacInstruction.Alloc a
                && a.target() instanceof TacOperand.TacVar dst) {
            pointSet(dst).clear();
            pointSet(dst).add(AbstractLoc.allocSite(currentScope, index, ins));
            return;
        }
        // p = malloc(): pts(p) = { new alloc }
        if (ins instanceof TacInstruction.Call c
                && c.target() instanceof TacOperand.TacVar dst
                && isAllocCall(calleeName(c.function()))) {
            pointSet(dst).clear();
            // R303: the allocation site is named by its scope and its
            // index, not by the instruction - two functions' identical
            // `call_0 = malloc_0(10)` are two heap blocks, not one.
            pointSet(dst).add(AbstractLoc.allocSite(currentScope, index, ins));
            return;
        }
        // p = q → merge pts(p) with pts(q)
        // R271: p = &x  ->  pts(p) = { the storage of x }
        if (ins instanceof TacInstruction.Assign a
                && a.target() instanceof TacOperand.TacVar dst) {
            AbstractLoc designated = addressLocation(a.source());
            if (designated != null) {
                pointSet(dst).clear();
                pointSet(dst).add(designated);
                return;
            }
        }
        // R271: cast_0 = cast(char *) &x  ->  pts(cast_0) = { the storage of x }
        if (ins instanceof TacInstruction.Cast c
                && c.target() instanceof TacOperand.TacVar dst) {
            AbstractLoc designated = addressLocation(c.source());
            if (designated != null) {
                pointSet(dst).clear();
                pointSet(dst).add(designated);
                return;
            }
            // R303: cast_0 = (char *) call_0  ->  pts(cast_0) = pts(call_0).
            // A cast changes the static type, not the object: the
            // value the cast produces is the very object its source
            // holds.  Without this rule the chain
            // `malloc -> cast -> p -> q` broke at the cast, and every
            // pointer that reached a heap block through one was
            // unknown - which is what kept the double-free checker
            // from seeing two names for one object.
            if (c.source() instanceof TacOperand.TacVar src) {
                unifyVars(dst, src);
                return;
            }
        }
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
                Set<AbstractLoc> src = pointsTo.get(key(currentScope, base));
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
            Set<AbstractLoc> pa = pointsTo.get(key(currentScope, addr));
            Set<AbstractLoc> pv = pointsTo.get(key(currentScope, val));
            if (pa != null && pv != null && !pa.isEmpty() && !pv.isEmpty()) {
                for (AbstractLoc o : pa) {
                    for (AbstractLoc v : pv) union(o, v);
                }
            }
            return;
        }
        // p = *q → for each o in pts(q): unify pts(p) with pts(o)
        if (ins instanceof TacInstruction.Load ld
                && ld.target() instanceof TacOperand.TacVar dst) {
            // R271: *(&x) reads the named object directly.
            AbstractLoc direct = addressLocation(ld.address());
            if (direct != null) {
                Set<AbstractLoc> held = contentOf(direct);
                pointSet(dst).clear();
                if (held != null) pointSet(dst).addAll(held);
                else pointSet(dst).add(direct);
                return;
            }
            if (ld.address() instanceof TacOperand.TacVar addr) {
                Set<AbstractLoc> pa = pointsTo.get(key(currentScope, addr));
                if (pa != null && !pa.isEmpty()) {
                    pointSet(dst).clear();
                    for (AbstractLoc o : pa) {
                        // R271: when the address points at a named
                        // object's storage, the value read is what that
                        // object holds - one more hop than before.
                        Set<AbstractLoc> held = contentOf(o);
                        if (held != null) pointSet(dst).addAll(held);
                        else pointSet(dst).add(find(o));
                    }
                }
                return;
            }
        }
    }

    private void unifyVars(TacOperand.TacVar a, TacOperand.TacVar b) {
        Set<AbstractLoc> pa = pointsTo.get(key(currentScope, a));
        Set<AbstractLoc> pb = pointsTo.get(key(currentScope, b));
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
