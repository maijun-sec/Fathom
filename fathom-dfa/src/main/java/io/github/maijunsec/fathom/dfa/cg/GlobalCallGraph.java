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

import java.util.List;
import java.util.Optional;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;

/**
 * A read-only, fully-materialized cross-TU call graph built from a
 * {@link GlobalTACStore}.
 *
 * <p>Compared to {@link CallGraph} (a thin read-only wrapper around
 * {@code store.callGraph()}), this interface exposes a richer view:</p>
 * <ul>
 *   <li><b>Forward + reverse edge budgets</b> &mdash;
 *       {@link #calleesOf(GlobalFunctionId)} and
 *       {@link #callersOf(GlobalFunctionId)} are both O(1).</li>
 *   <li><b>Call-site granularity</b> &mdash;
 *       {@link #callSitesFrom(GlobalFunctionId)} and
 *       {@link #callSitesTo(GlobalFunctionId)} return one
 *       {@link CallSite} per actual {@code Call}/{@code Invoke}/{@code VariadicCall}
 *       instruction. Two calls from the same function to the same
 *       callee are two records.</li>
 *   <li><b>Direct vs indirect classification</b> &mdash; each edge is
 *       tagged in the {@link CallSite.Kind} field. Indirect edges carry
 *       a callee id in the {@code "indirect"} namespace, which doesn't
 *       have to correspond to any function actually present in the
 *       store.</li>
 *   <li><b>Graph algorithms</b> &mdash; BFS reachability, reverse
 *       postorder, Tarjan SCC, entry-point discovery, and {@code main}
 *       detection. All O(V+E).</li>
 *   <li><b>Stats snapshot</b> &mdash; {@link #stats()} returns an
 *       immutable value with node/edge counts and SCC sizes.</li>
 * </ul>
 *
 * <p>The concrete implementation is {@link ImmutableGlobalCallGraph};
 * it's built by {@link GlobalCallGraphBuilder} and is immutable
 * thereafter. The store reference is kept so that analyses that need
 * function bodies (e.g. interprocedural transfer functions) can resolve
 * them without re-walking the IR.</p>
 */
public interface GlobalCallGraph {

    /** Every function id present in the graph (in registration order). */
    Set<GlobalFunctionId> allFunctions();

    /** Number of function ids. */
    int size();

    /** Total number of {@link CallSite}s (one per Call/Invoke/VariadicCall). */
    int edgeCount();

    // ───────────────────────── edges ─────────────────────────

    /** Direct + indirect callees of {@code caller}, as a set. O(1). */
    Set<GlobalFunctionId> calleesOf(GlobalFunctionId caller);

    /**
     * R261: every function a call from {@code caller} can reach, as a
     * set. O(1).
     *
     * <p>This is the wider set than {@link #calleesOf} returns: a
     * call site names one callee, but a polymorphic call can reach
     * several, and the graph keeps the whole set in
     * {@link CallSite#candidates()}. Without a resolver installed the
     * two sets are the same, because every call site has exactly one
     * candidate.</p>
     *
     * <p>The graph's <em>edges</em> still follow the selected callee,
     * so the traversals ({@link #reachableFrom}, the reverse
     * postorder, the strongly connected components) are unchanged by
     * this set. A consumer that wants the wider reach has to ask for
     * it.</p>
     */
    Set<GlobalFunctionId> candidateCalleesOf(GlobalFunctionId caller);

    /** Direct + indirect callers of {@code callee}, as a set. O(1). */
    Set<GlobalFunctionId> callersOf(GlobalFunctionId callee);

    /** Every call site in {@code caller}, in source order. */
    List<CallSite> callSitesFrom(GlobalFunctionId caller);

    /** Every call site that reaches {@code callee}. */
    List<CallSite> callSitesTo(GlobalFunctionId callee);

    /** Out-degree of {@code caller} (= number of distinct callees). */
    int outDegree(GlobalFunctionId caller);

    /** In-degree of {@code callee} (= number of distinct callers). */
    int inDegree(GlobalFunctionId callee);

    /** Number of direct (named) call sites. */
    int directEdgeCount();

    /** Number of indirect (function-pointer) call sites. */
    int indirectEdgeCount();

    // ───────────────────────── traversal ─────────────────────────

    /**
     * Forward-reachable set from {@code seed} (including {@code seed}
     * itself), computed with iterative BFS. Returns a stable,
     * insertion-ordered set.
     */
    Set<GlobalFunctionId> reachableFrom(GlobalFunctionId seed);

    /**
     * Forward-reachable set from {@code seed} capped at {@code maxDepth}
     * edges. {@code maxDepth <= 0} returns a singleton set containing
     * only {@code seed}.
     */
    Set<GlobalFunctionId> reachableFrom(GlobalFunctionId seed, int maxDepth);

    /**
     * Reverse postorder over the entire graph (iterative DFS,
     * cycle-safe). For a DAG this is the canonical ordering for
     * <b>forward</b> dataflow analyses &mdash; each predecessor is
     * visited before any of its successors. For cyclic graphs the
     * relative order within an SCC is unspecified.
     *
     * <p>Use {@link #postorder()} if you need callees before
     * callers (bottom-up / backward analysis).</p>
     */
    List<GlobalFunctionId> reversePostorder();

    /**
     * Reverse postorder starting at {@code seed}: only nodes reachable
     * from {@code seed} appear, and {@code seed} is the first node
     * visited (last in the returned list).
     */
    List<GlobalFunctionId> reversePostorderFrom(GlobalFunctionId seed);

    /**
     * Postorder (callees before callers) over the entire graph. The
     * natural bottom-up / backward-analysis order: when a node is
     * visited, all of its successors have already been visited. For
     * cyclic graphs the relative order within an SCC is unspecified.
     */
    List<GlobalFunctionId> postorder();

    /**
     * Postorder starting at {@code seed}: only nodes reachable from
     * {@code seed} appear, and {@code seed} is visited last.
     */
    List<GlobalFunctionId> postorderFrom(GlobalFunctionId seed);

    /**
     * Iterative Tarjan: every node belongs to exactly one SCC.
     * Singletons with no self-loop are returned as size-1 lists so
     * callers don't have to special-case acyclic nodes.
     */
    List<List<GlobalFunctionId>> stronglyConnectedComponents();

    /**
     * Functions in the store that are <b>not called by any other
     * function in the store</b>. External callees (e.g. {@code printf}
     * referenced from the source but never registered as a TU) are
     * not entry points &mdash; they don't exist as nodes in this
     * graph.
     */
    List<GlobalFunctionId> entryPoints();

    /**
     * Try to find a {@code main}-like entry: a function named
     * {@code "main"} that is in the graph.
     */
    Optional<GlobalFunctionId> findMain();

    // ───────────────────────── bookkeeping ─────────────────────────

    /** The store that produced this graph. */
    GlobalTACStore store();

    /**
     * R195: O(1) name-based function lookup. Returns the
     * {@link GlobalFunctionId} registered under {@code symbol},
     * or empty if no function with that name exists in the
     * store. Replaces the {@code for (GlobalFunctionId g :
     * allFunctions()) if (g.symbol().equals(symbol)) ...} idiom
     * that several checkers used (O(F) per call). The lookup is
     * backed by a name → fid map built once at graph
     * construction.
     */
    java.util.Optional<GlobalFunctionId> findBySymbol(String symbol);

    /** Immutable stats snapshot. */
    Stats stats();

    /**
     * Immutable stats value. Computed once at graph construction;
     * {@link #toString()} gives a one-line summary suitable for
     * log output.
     */
    record Stats(
            int nodeCount,
            int edgeCount,
            int directEdgeCount,
            int indirectEdgeCount,
            int sccCount,
            int cyclicSccCount,
            int maxSccSize,
            int entryPointCount) {

        @Override
        public String toString() {
            return "Stats{nodes=" + nodeCount
                    + ", edges=" + edgeCount
                    + " (direct=" + directEdgeCount
                    + ", indirect=" + indirectEdgeCount + ")"
                    + ", sccs=" + sccCount
                    + " (cyclic=" + cyclicSccCount
                    + ", maxScc=" + maxSccSize + ")"
                    + ", entryPoints=" + entryPointCount + "}";
        }
    }
}
