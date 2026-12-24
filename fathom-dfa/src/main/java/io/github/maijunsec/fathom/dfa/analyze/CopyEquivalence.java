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
package io.github.maijunsec.fathom.dfa.analyze;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * Copy equivalence - "are these two names the same <em>reference</em>?".
 *
 * <p><b>Ported from Plumb</b> ({@code plumb-dfa/src/main/java/org/plumb/dfa/points/CopyEquivalence.java}).
 * The algorithm, the union-find, and the reasoning are Plumb's; the adaptations are
 * limited to the TAC surface, which differs between the two projects:</p>
 * <ul>
 *   <li>Plumb's {@code MOVE} instruction is Fathom's {@link TacInstruction.Assign};</li>
 *   <li>Plumb's {@code fn.signature()} is Fathom's {@link TacFunction#qualifiedName()};</li>
 *   <li>Plumb's {@code fn.params()} is Fathom's {@link TacFunction#parameters()};</li>
 *   <li>Plumb's flat {@code fn.instructions()} is the flattening of Fathom's
 *       {@link TacFunction#blocks()};</li>
 *   <li>Plumb's {@code fn.locals()} has no Fathom counterpart, so the local variables
 *       are collected from the instructions instead.</li>
 * </ul>
 *
 * <h2>Why this exists alongside the points-to analysis</h2>
 *
 * <p>The points-to analysis answers "may these two names denote the same <em>object</em>?",
 * and it needs an allocation site to compare. A function parameter has none: the entry
 * function is called by nobody, so {@code pts(param)} is empty, and so is every set derived
 * from it. That makes the points-to-only answer for the most common real-world shape
 * useless:</p>
 *
 * <pre>
 *   void run(char *a) {
 *     char *b = a;          // b and a are the same reference - a language-level fact
 *     if (a == NULL) return;
 *     use(b);               // safe, and the guard is on a, not b
 *   }
 * </pre>
 *
 * <p>Here {@code b} and {@code a} are the same reference by construction, independent of any
 * allocation. That is strictly more precise than points-to for the question a null-ness
 * guard actually asks, and it is available where points-to is not.</p>
 *
 * <p>The two are complementary, not competing:</p>
 * <ul>
 *   <li><b>copy equivalence</b> answers "same reference?" and is exact for assignment,
 *       parameter passing, and returns. It cannot see through a container or a field,
 *       because it has no heap model.</li>
 *   <li><b>points-to</b> answers "same object?" and reaches through fields and containers.
 *       It is conservative: it answers "maybe", never "definitely".</li>
 * </ul>
 *
 * <p>A checker that wants to transfer a fact from one name to another must consult both.
 * Using only points-to silently fails on parameters; using only copy equivalence silently
 * fails on {@code list.get(0)} aliases.</p>
 *
 * <h2>Precision and limits</h2>
 *
 * <p>Equivalence is a union-find over (function, variable) pairs. The propagation rules are
 * the ones that make two names provably the same reference:</p>
 *
 * <pre>
 *   Assign       dest and src are the same reference
 *   Call         (deliberately nothing - see below)
 *   Return       (deliberately nothing - see below)
 * </pre>
 *
 * <p>A <em>fresh</em> allocation is a new reference and never merges, so {@code char *x = a;
 * char *y = malloc(n);} keeps {@code x} and {@code y} apart - which is what the negative
 * controls pin.</p>
 *
 * <p>Not modelled: array and container elements, and fields. Those need a heap model and
 * belong to the points-to analysis; this class deliberately stays reference-local so that it
 * remains exact where it applies.</p>
 *
 * <h2>The deliberate omission of the call and return rules</h2>
 *
 * <p>Plumb's version explains why the call-site rule is not implemented, and the reasoning
 * is kept here verbatim because it is the part that is easy to get wrong: unioning the
 * caller's actual with the callee's formal, and the call's destination with the callee's
 * return slot, are both true in isolation - and together they are a bug. Union-find's
 * transitive closure merges the two call sites of one method, so</p>
 *
 * <pre>
 *   a = make(input);
 *   b = make(input);
 *   if (a == NULL) return;
 *   b.length();              // reported as safe, and it is not
 * </pre>
 *
 * <p>The structure cannot express "same origin, different call site, therefore distinct", so
 * the choice is between a wrong answer and no answer. Cross-method identity belongs to the
 * points-to analysis, which qualifies every fact with a call-site context.</p>
 */
public final class CopyEquivalence {

    /**
     * One node: a variable within one function, plus the synthetic
     * return slot of that function.
     *
     * <p>R326: the node is keyed by the <b>versioned</b> name.  "These
     * two names are the same reference" is a statement about values, and
     * a re-binding gives a name a new value - {@code p = malloc(); ...;
     * p = realloc(p, n);} leaves the two values unrelated.  With the
     * base name as the key they were one node, and a null check on the
     * first value silenced a dereference of the second.</p>
     */
    private record Node(String signature, String varName) {}

    /**
     * The union-find's parent links.
     *
     * <p><b>READ-ONLY once {@link #of(Collection)} has returned.</b> One structure is installed on
     * the analysis context and every analysis worker reads it, so a query that writes to the map is
     * a concurrent write from several threads - and a {@code HashMap} does not survive that.
     *
     * <p>The build phase writes here ({@link #add}, {@link #union}); the query phase reads here
     * ({@link #rootOf}) and never touches the map. {@link #compressAll} finishes the build by
     * pointing every node straight at its class's root, so the query needs no write of any kind.
     */
    private final Map<Node, Node> parent = new LinkedHashMap<>();

    /**
     * The variables of a function, by name.
     *
     * <p>{@link #classOf} filters candidates through this and needs the real
     * {@link TacOperand.TacVar} instances, because a checker's guard set is keyed by those
     * objects. Populated by {@link #of(Collection)}, which already walks every function.
     */
    private final Map<String, Map<String, TacOperand.TacVar>> varsBySignature = new LinkedHashMap<>();

    private CopyEquivalence() {}

    /**
     * Build the equivalence over a whole program.
     *
     * <p>A single pass suffices: the constraints are static, and union-find reaches the transitive
     * closure on its own. Unlike the points-to solver there is nothing to iterate to a fixpoint,
     * because no rule depends on a discovered heap fact.
     */
    public static CopyEquivalence of(Collection<TacFunction> program) {
        CopyEquivalence eq = new CopyEquivalence();
        for (TacFunction fn : program) {
            if (fn == null) continue;
            // Make sure every declared local and parameter is a node, so asking about a variable
            // that was never involved in any assignment still returns a singleton class rather
            // than null.
            Map<String, TacOperand.TacVar> vars =
                    eq.varsBySignature.computeIfAbsent(fn.qualifiedName(), k -> new LinkedHashMap<>());
            for (TacOperand.TacVar v : localsOf(fn)) {
                eq.add(new Node(fn.qualifiedName(), v.toString()));
                vars.put(v.toString(), v);
            }
            for (TacOperand.TacVar v : fn.parameters()) {
                eq.add(new Node(fn.qualifiedName(), v.toString()));
                vars.put(v.toString(), v);
            }
            eq.add(new Node(fn.qualifiedName(), RETURN_SLOT));
        }
        for (TacFunction fn : program) {
            if (fn == null) continue;
            for (TacInstruction ins : instructionsOf(fn)) {
                eq.record(fn.qualifiedName(), ins);
            }
        }
        // The forest is fully compressed HERE, while it is still single-threaded, so that the query
        // path never has to write to it. See the note on {@link #rootOf}.
        eq.compressAll();
        return eq;
    }

    /** The synthetic variable standing for a function's return value. */
    public static final String RETURN_SLOT = "<return>";

    // ── construction ──────────────────────────────────────────────────────

    private void record(String signature, TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) {
            // Plumb's MOVE.
            if (a.target() instanceof TacOperand.TacVar d && a.source() instanceof TacOperand.TacVar s) {
                union(new Node(signature, d.toString()), new Node(signature, s.toString()));
            }
        }
        // Plumb's CALL and RETURN cases deliberately do nothing - see the class comment.
        // A fresh allocation, a field read, or an arithmetic op has no reference-copying
        // semantics: field and array access need a heap model and belong to the points-to
        // analysis.
    }

    /** Every local variable of a function, collected from its instructions. */
    private static Collection<TacOperand.TacVar> localsOf(TacFunction fn) {
        Map<String, TacOperand.TacVar> out = new LinkedHashMap<>();
        for (TacInstruction ins : instructionsOf(fn)) {
            TacOperand.TacVar def = definedVar(ins);
            if (def != null) {
                // R326: one node per SSA version, not per base name.
                out.putIfAbsent(def.toString(), def);
            }
        }
        return out.values();
    }

    /** The variable an instruction defines, or null when it defines none. */
    private static TacOperand.TacVar definedVar(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a && a.target() instanceof TacOperand.TacVar v) {
            return v;
        }
        if (ins instanceof TacInstruction.BinaryOp b && b.target() instanceof TacOperand.TacVar v) {
            return v;
        }
        if (ins instanceof TacInstruction.UnaryOp u && u.target() instanceof TacOperand.TacVar v) {
            return v;
        }
        if (ins instanceof TacInstruction.Cast c && c.target() instanceof TacOperand.TacVar v) {
            return v;
        }
        if (ins instanceof TacInstruction.Load l && l.target() instanceof TacOperand.TacVar v) {
            return v;
        }
        if (ins instanceof TacInstruction.MemberLoad m && m.target() instanceof TacOperand.TacVar v) {
            return v;
        }
        if (ins instanceof TacInstruction.ArrayLoad a && a.target() instanceof TacOperand.TacVar v) {
            return v;
        }
        if (ins instanceof TacInstruction.Call c && c.target() instanceof TacOperand.TacVar v) {
            return v;
        }
        // Alloca.target() and GetElementPtr.target() are already declared as TacVar, so an
        // instanceof on them would be an unconditional pattern - a Java 21 form the module
        // does not compile with.
        if (ins instanceof TacInstruction.Alloca a) {
            return a.target();
        }
        if (ins instanceof TacInstruction.GetElementPtr g) {
            return g.target();
        }
        return null;
    }

    /** The instructions of a function, in block order. */
    private static Collection<TacInstruction> instructionsOf(TacFunction fn) {
        List<TacInstruction> out = new ArrayList<>();
        for (TacBasicBlock block : fn.blocks()) {
            out.addAll(block.instructions());
        }
        return out;
    }

    // ── union-find ────────────────────────────────────────────────────────

    private Node add(Node n) {
        return parent.computeIfAbsent(n, x -> x);
    }

    /**
     * The root of a node's class, <b>without touching the structure</b>.
     *
     * <p>{@link #of(Collection)} compresses the whole forest before it hands the structure over, so
     * every node already points at its class's root and the answer is one map read.
     *
     * <p><b>Why the query path must not write.</b> One {@code CopyEquivalence} is installed on the
     * analysis context and every analysis worker reads it, so a query that mutates the map is a
     * concurrent write from several threads. A {@code HashMap} does not survive that: two workers
     * compressing different paths at the same time can leave a node pointing at the wrong root, and
     * two classes that were never related then look like one class.
     *
     * <p>That is not a cosmetic difference. "These two names are the same reference" is what lets a
     * null guard on one name silence a dereference of another, so a class that is merged by accident
     * silences a finding that was real.
     *
     * <p>An unknown node - a variable this analysis never saw - is its own root, which is the
     * singleton class the contract promises.
     */
    private Node rootOf(Node n) {
        Node mapped = parent.get(n);
        return mapped == null ? n : mapped;
    }

    /**
     * The root of a node's class, compressing the path on the way.
     *
     * <p>Build-time only. This WRITES to {@link #parent}, so it must not run while the analysis
     * workers are reading the structure; {@link #compressAll} does the whole job up front instead.
     */
    private Node find(Node n) {
        Node root = add(n);
        // Path compression, iterative: a recursive find is a stack-depth risk on the long
        // assignment chains that a straight-line assignment block produces.
        while (root != parent.get(root)) {
            root = parent.get(root);
        }
        Node cur = add(n);
        while (cur != root) {
            Node next = parent.get(cur);
            parent.put(cur, root);
            cur = next;
        }
        return root;
    }

    /**
     * Point every node straight at its class's root.
     *
     * <p>After this, {@link #rootOf} answers every question with one map read, and the structure is
     * never written again.
     */
    private void compressAll() {
        for (Node n : new ArrayList<>(parent.keySet())) {
            Node root = find(n);
            if (root != n) parent.put(n, root);
        }
    }

    private void union(Node a, Node b) {
        Node ra = find(a);
        Node rb = find(b);
        if (ra == rb) return;
        // Union by lexical order rather than by rank: the result must be deterministic across runs,
        // because a finding's provenance can name a class member and a flaky member name would make
        // findings irreproducible. A record has no compareTo, so compare the rendered form -
        // "signature#var" - which is unique per node.
        Node keep = ra.toString().compareTo(rb.toString()) <= 0 ? ra : rb;
        Node drop = keep == ra ? rb : ra;
        parent.put(drop, keep);
    }

    // ── queries ───────────────────────────────────────────────────────────

    /**
     * Are these two variables of {@code signature} the same reference?
     *
     * <p>Never throws and never returns true on absent information: a variable the analysis never saw
     * forms a singleton class, which answers false.
     */
    public boolean sameReference(String signature, TacOperand.TacVar a, TacOperand.TacVar b) {
        if (signature == null || a == null || b == null) return false;
        return rootOf(new Node(signature, a.toString())).equals(rootOf(new Node(signature, b.toString())));
    }

    /**
     * Every known variable of {@code signature} that is the same reference as {@code seed}.
     *
     * <p>Always contains {@code seed} itself (when it is known to this analysis), so callers can test
     * membership without special-casing it.
     */
    public Set<TacOperand.TacVar> classOf(String signature, TacOperand.TacVar seed) {
        Set<TacOperand.TacVar> out = new LinkedHashSet<>();
        if (signature == null || seed == null) return out;
        Node root = rootOf(new Node(signature, seed.toString()));
        for (Node n : new ArrayList<>(parent.keySet())) {
            if (!signature.equals(n.signature())) continue;
            if (!rootOf(n).equals(root)) continue;
            TacOperand.TacVar v = lookupVariable(signature, n.varName());
            if (v != null) out.add(v);
        }
        return out;
    }

    private TacOperand.TacVar lookupVariable(String signature, String varName) {
        Map<String, TacOperand.TacVar> vars = varsBySignature.get(signature);
        return vars == null ? null : vars.get(varName);
    }
}
