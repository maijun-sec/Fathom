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

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;

/**
 * The immutable, fully-materialized {@link GlobalCallGraph} produced by
 * {@link GlobalCallGraphBuilder}.
 *
 * <p>All derived data (forward/reverse maps, RPO, SCCs, entry points,
 * stats) is computed <b>once</b> in the constructor and held as
 * unmodifiable views. No lazy initialization, no synchronization, and
 * no further store access after construction &mdash; query methods are
 * pure map reads.</p>
 */
public final class ImmutableGlobalCallGraph implements GlobalCallGraph {

    private final GlobalTACStore store;

    /** All functions in registration order. */
    private final List<GlobalFunctionId> nodeList;
    private final Set<GlobalFunctionId> nodeSet;

    /** Forward: caller → all call sites in source order. */
    private final Map<GlobalFunctionId, List<CallSite>> forwardSites;
    /** Forward: caller → distinct callee set (deduplicated). */
    private final Map<GlobalFunctionId, Set<GlobalFunctionId>> forwardCallees;
    /** R261: forward: caller → every function a call from it can
     *  reach (the union of the call sites' candidate sets). Wider than
     *  {@link #forwardCallees} only when a resolver is installed. */
    private final Map<GlobalFunctionId, Set<GlobalFunctionId>> forwardCandidates;

    /** Reverse: callee → all call sites reaching it. */
    private final Map<GlobalFunctionId, List<CallSite>> reverseSites;
    /** Reverse: callee → distinct caller set (deduplicated). */
    private final Map<GlobalFunctionId, Set<GlobalFunctionId>> reverseCallers;

    // R195: name → GlobalFunctionId index. Built once at
    // construction so the O(F) "for (g : allFunctions())
    // if (g.symbol().equals(name))" idiom becomes an O(1)
    // HashMap.get. Used by GlobalCallGraph.findBySymbol and
    // by checker-level caches (NullPtrDereferenceChecker,
    // NullPointerDereferenceNarrowChecker, ...). When the
    // store registers multiple functions with the same name
    // (e.g. the static + global split), the first one wins
    // — the previous code had the same "first wins" behaviour
    // since the loop returned on the first match.
    private final java.util.Map<String, GlobalFunctionId> nameToFid;

    private final int edgeCount;
    private final int directEdgeCount;
    private final int indirectEdgeCount;

    private final List<GlobalFunctionId> rpo;
    private final List<GlobalFunctionId> postorder;
    private final List<List<GlobalFunctionId>> sccs;
    private final List<GlobalFunctionId> entryPoints;
    private final Optional<GlobalFunctionId> main;
    private final Stats stats;

    /**
     * Build the graph from a call-site list (typically produced by
     * {@link GlobalCallGraphBuilder#collectCallSites()}). {@code nodes}
     * is the registration-order list of every function id in the
     * graph (including those that are never called).
     *
     * <p>The edges follow the selected callee of each call site.</p>
     */
    public ImmutableGlobalCallGraph(GlobalTACStore store,
                                    List<GlobalFunctionId> nodes,
                                    List<CallSite> sites) {
        this(store, nodes, sites, false);
    }

    /**
     * Build the graph, optionally letting the edges follow the
     * candidate set.
     *
     * <p>R261: with {@code candidateEdges} on, the forward and
     * reverse edge sets hold every function a call can reach, not only
     * the one the call site points at. The traversals (the reachable
     * set, the reverse postorder, the strongly connected components)
     * then cover the alternatives too, which is what an analysis
     * needs to see the body of an override it may reach.</p>
     *
     * <p>With {@code candidateEdges} off (the default), the edges
     * follow the selected callee and the candidate set is available
     * through {@link #candidateCalleesOf} alone.</p>
     */
    public ImmutableGlobalCallGraph(GlobalTACStore store,
                                    List<GlobalFunctionId> nodes,
                                    List<CallSite> sites,
                                    boolean candidateEdges) {
        this.store = Objects.requireNonNull(store, "store");
        Objects.requireNonNull(nodes, "nodes");
        Objects.requireNonNull(sites, "sites");

        // ── 1. nodes ────────────────────────────────────────────
        this.nodeList = List.copyOf(nodes);
        this.nodeSet  = Collections.unmodifiableSet(new LinkedHashSet<>(nodeList));
        // R195: build the name → fid index in registration order.
        // "First wins" matches the previous O(F) loop's
        // behaviour (return on first match).
        Map<String, GlobalFunctionId> nameIndex = new HashMap<>(nodeList.size() * 2);
        for (GlobalFunctionId n : nodeList) {
            nameIndex.putIfAbsent(n.symbol(), n);
        }
        this.nameToFid = Collections.unmodifiableMap(nameIndex);

        // ── 2. forward + reverse maps (preserve source order) ───
        Map<GlobalFunctionId, List<CallSite>> fwSites = new LinkedHashMap<>();
        Map<GlobalFunctionId, List<CallSite>> rvSites = new LinkedHashMap<>();
        Map<GlobalFunctionId, Set<GlobalFunctionId>> fwCallees = new LinkedHashMap<>();
        Map<GlobalFunctionId, Set<GlobalFunctionId>> rvCallers = new LinkedHashMap<>();
        // R261: the wider "can reach" set, one entry per caller.
        Map<GlobalFunctionId, Set<GlobalFunctionId>> fwCandidates = new LinkedHashMap<>();

        int direct = 0, indirect = 0;
        for (GlobalFunctionId n : nodeList) {
            fwSites.put(n, new ArrayList<>());
            rvSites.put(n, new ArrayList<>());
            fwCallees.put(n, new LinkedHashSet<>());
            rvCallers.put(n, new LinkedHashSet<>());
            fwCandidates.put(n, new LinkedHashSet<>());
        }
        for (CallSite s : sites) {
            fwSites.get(s.caller()).add(s);
            rvSites.get(s.callee()).add(s);
            // R261: with candidate edges on, the edge set holds every
            // function the call can reach; otherwise it holds the one
            // the call site points at.
            if (candidateEdges) {
                fwCallees.get(s.caller()).addAll(s.candidates());
                for (GlobalFunctionId candidate : s.candidates()) {
                    rvCallers.get(candidate).add(s.caller());
                }
            } else {
                fwCallees.get(s.caller()).add(s.callee());
                rvCallers.get(s.callee()).add(s.caller());
            }
            // R261: the candidate set is a superset of the callee, so
            // the selected callee is always in it.
            fwCandidates.get(s.caller()).addAll(s.candidates());
            if (s.kind() == CallSite.Kind.DIRECT) direct++;
            else                                  indirect++;
        }
        // Make read views unmodifiable.
        for (GlobalFunctionId n : nodeList) {
            fwSites.put(n, List.copyOf(fwSites.get(n)));
            rvSites.put(n, List.copyOf(rvSites.get(n)));
            fwCallees.put(n, Collections.unmodifiableSet(fwCallees.get(n)));
            rvCallers.put(n, Collections.unmodifiableSet(rvCallers.get(n)));
            fwCandidates.put(n, Collections.unmodifiableSet(fwCandidates.get(n)));
        }
        this.forwardSites   = Collections.unmodifiableMap(fwSites);
        this.reverseSites   = Collections.unmodifiableMap(rvSites);
        this.forwardCallees = Collections.unmodifiableMap(fwCallees);
        this.reverseCallers = Collections.unmodifiableMap(rvCallers);
        this.forwardCandidates = Collections.unmodifiableMap(fwCandidates);

        this.edgeCount         = sites.size();
        this.directEdgeCount   = direct;
        this.indirectEdgeCount = indirect;

        // ── 3. RPO + postorder + SCC + entry points + main ─────
        List<GlobalFunctionId> po = computePostorder(fwCallees);
        this.postorder    = List.copyOf(po);
        this.rpo          = List.copyOf(reverseList(po));
        this.sccs         = List.copyOf(computeSCCs(fwCallees));
        this.entryPoints  = List.copyOf(computeEntryPoints(rvCallers));
        this.main         = nodes.stream()
                .filter(n -> "main".equals(n.symbol()))
                .findFirst();

        // ── 4. stats ────────────────────────────────────────────
        int cyclic = 0, maxSize = 0;
        for (List<GlobalFunctionId> scc : sccs) {
            if (scc.size() > 1) { cyclic++; maxSize = Math.max(maxSize, scc.size()); }
            else {
                // size-1 SCC: only "cyclic" if self-edge exists
                GlobalFunctionId only = scc.get(0);
                if (fwCallees.get(only).contains(only)) {
                    cyclic++;
                    maxSize = Math.max(maxSize, 1);
                }
                maxSize = Math.max(maxSize, 1);
            }
        }
        this.stats = new Stats(
                nodeList.size(),
                edgeCount,
                directEdgeCount,
                indirectEdgeCount,
                sccs.size(),
                cyclic,
                maxSize,
                entryPoints.size());
    }

    // ────────────────────── queries ──────────────────────

    @Override public Set<GlobalFunctionId> allFunctions() { return nodeSet; }
    @Override public int size()           { return nodeList.size(); }
    @Override public int edgeCount()      { return edgeCount; }
    @Override public int directEdgeCount(){ return directEdgeCount; }
    @Override public int indirectEdgeCount() { return indirectEdgeCount; }

    @Override
    public Set<GlobalFunctionId> calleesOf(GlobalFunctionId caller) {
        Set<GlobalFunctionId> s = forwardCallees.get(caller);
        return s == null ? Set.of() : s;
    }

    @Override
    public Set<GlobalFunctionId> candidateCalleesOf(GlobalFunctionId caller) {
        Set<GlobalFunctionId> s = forwardCandidates.get(caller);
        return s == null ? Set.of() : s;
    }

    @Override
    public Set<GlobalFunctionId> callersOf(GlobalFunctionId callee) {
        Set<GlobalFunctionId> s = reverseCallers.get(callee);
        return s == null ? Set.of() : s;
    }

    @Override
    public List<CallSite> callSitesFrom(GlobalFunctionId caller) {
        List<CallSite> l = forwardSites.get(caller);
        return l == null ? List.of() : l;
    }

    @Override
    public List<CallSite> callSitesTo(GlobalFunctionId callee) {
        List<CallSite> l = reverseSites.get(callee);
        return l == null ? List.of() : l;
    }

    @Override
    public int outDegree(GlobalFunctionId caller) {
        Set<GlobalFunctionId> s = forwardCallees.get(caller);
        return s == null ? 0 : s.size();
    }

    @Override
    public int inDegree(GlobalFunctionId callee) {
        Set<GlobalFunctionId> s = reverseCallers.get(callee);
        return s == null ? 0 : s.size();
    }

    // ────────────────────── traversal ──────────────────────

    @Override
    public Set<GlobalFunctionId> reachableFrom(GlobalFunctionId seed) {
        Objects.requireNonNull(seed, "seed");
        if (!nodeSet.contains(seed)) {
            return Set.of();
        }
        Set<GlobalFunctionId> visited = new LinkedHashSet<>();
        Deque<GlobalFunctionId> queue = new ArrayDeque<>();
        queue.add(seed);
        visited.add(seed);
        while (!queue.isEmpty()) {
            GlobalFunctionId v = queue.poll();
            for (GlobalFunctionId w : forwardCallees.get(v)) {
                if (visited.add(w)) queue.add(w);
            }
        }
        return Collections.unmodifiableSet(visited);
    }

    @Override
    public Set<GlobalFunctionId> reachableFrom(GlobalFunctionId seed, int maxDepth) {
        Objects.requireNonNull(seed, "seed");
        if (maxDepth <= 0 || !nodeSet.contains(seed)) {
            return seed != null && nodeSet.contains(seed)
                    ? Set.of(seed) : Set.of();
        }
        Set<GlobalFunctionId> visited = new LinkedHashSet<>();
        Map<GlobalFunctionId, Integer> depth = new HashMap<>();
        Deque<GlobalFunctionId> queue = new ArrayDeque<>();
        queue.add(seed);
        visited.add(seed);
        depth.put(seed, 0);
        while (!queue.isEmpty()) {
            GlobalFunctionId v = queue.poll();
            int d = depth.get(v);
            if (d >= maxDepth) continue;
            for (GlobalFunctionId w : forwardCallees.get(v)) {
                if (visited.add(w)) {
                    depth.put(w, d + 1);
                    queue.add(w);
                }
            }
        }
        return Collections.unmodifiableSet(visited);
    }

    @Override
    public List<GlobalFunctionId> reversePostorder() { return rpo; }

    @Override
    public List<GlobalFunctionId> reversePostorderFrom(GlobalFunctionId seed) {
        Objects.requireNonNull(seed, "seed");
        if (!nodeSet.contains(seed)) return List.of();
        return List.copyOf(reverseList(dfsPostorderFrom(seed)));
    }

    @Override
    public List<GlobalFunctionId> postorder() { return postorder; }

    @Override
    public List<GlobalFunctionId> postorderFrom(GlobalFunctionId seed) {
        Objects.requireNonNull(seed, "seed");
        if (!nodeSet.contains(seed)) return List.of();
        return List.copyOf(dfsPostorderFrom(seed));
    }

    @Override
    public List<List<GlobalFunctionId>> stronglyConnectedComponents() { return sccs; }

    @Override public List<GlobalFunctionId> entryPoints() { return entryPoints; }
    @Override public Optional<GlobalFunctionId> findMain() { return main; }
    @Override public GlobalTACStore store()   { return store; }

    // R195: O(1) name-based function lookup. Backed by the
    // nameToFid index built at construction.
    @Override
    public Optional<GlobalFunctionId> findBySymbol(String symbol) {
        if (symbol == null || symbol.isEmpty()) return Optional.empty();
        return Optional.ofNullable(nameToFid.get(symbol));
    }
    @Override public Stats stats()             { return stats; }

    // ────────────────────── helpers ──────────────────────

    /**
     * Iterative DFS postorder over the entire graph. Returns the
     * postorder list (callees before callers where possible).
     */
    private static List<GlobalFunctionId> computePostorder(
            Map<GlobalFunctionId, Set<GlobalFunctionId>> fw) {
        List<GlobalFunctionId> postorder = new ArrayList<>();
        Set<GlobalFunctionId> visited = new HashSet<>();
        // Parallel stacks: nodes and "next successor to process" index.
        Deque<GlobalFunctionId> nodeStack = new ArrayDeque<>();
        Deque<int[]>           idxStack  = new ArrayDeque<>();
        for (GlobalFunctionId root : fw.keySet()) {
            if (!visited.add(root)) continue;
            nodeStack.push(root);
            idxStack.push(new int[]{0});
            while (!nodeStack.isEmpty()) {
                GlobalFunctionId v = nodeStack.peek();
                int[] idxRef = idxStack.peek();
                List<GlobalFunctionId> succs = new ArrayList<>(fw.get(v));
                if (idxRef[0] < succs.size()) {
                    GlobalFunctionId w = succs.get(idxRef[0]++);
                    if (visited.add(w)) {
                        nodeStack.push(w);
                        idxStack.push(new int[]{0});
                    }
                } else {
                    nodeStack.pop();
                    idxStack.pop();
                    postorder.add(v);
                }
            }
        }
        return postorder;
    }

    private static <T> List<T> reverseList(List<T> in) {
        List<T> out = new ArrayList<>(in);
        Collections.reverse(out);
        return out;
    }

    /** DFS postorder from a single seed (callees before the seed). */
    private List<GlobalFunctionId> dfsPostorderFrom(GlobalFunctionId seed) {
        List<GlobalFunctionId> postorder = new ArrayList<>();
        Set<GlobalFunctionId> visited = new HashSet<>();
        Deque<GlobalFunctionId> nodeStack = new ArrayDeque<>();
        Deque<int[]>           idxStack  = new ArrayDeque<>();
        visited.add(seed);
        nodeStack.push(seed);
        idxStack.push(new int[]{0});
        while (!nodeStack.isEmpty()) {
            GlobalFunctionId v = nodeStack.peek();
            int[] idxRef = idxStack.peek();
            List<GlobalFunctionId> succs = new ArrayList<>(forwardCallees.get(v));
            if (idxRef[0] < succs.size()) {
                GlobalFunctionId w = succs.get(idxRef[0]++);
                if (visited.add(w)) {
                    nodeStack.push(w);
                    idxStack.push(new int[]{0});
                }
            } else {
                nodeStack.pop();
                idxStack.pop();
                postorder.add(v);
            }
        }
        return postorder;
    }

    /**
     * Iterative Tarjan SCC. The classic recursive algorithm is restated
     * without recursion: each iteration either pushes a new node onto
     * the DFS work stack, advances to the next successor, or finalises
     * the top-of-stack node and updates its parent's lowlink.
     */
    private static List<List<GlobalFunctionId>> computeSCCs(
            Map<GlobalFunctionId, Set<GlobalFunctionId>> fw) {
        List<List<GlobalFunctionId>> sccs = new ArrayList<>();
        Map<GlobalFunctionId, Integer> indices   = new HashMap<>();
        Map<GlobalFunctionId, Integer> lowlinks  = new HashMap<>();
        Deque<GlobalFunctionId>       nodeStack = new ArrayDeque<>();
        Deque<GlobalFunctionId>       sccStack  = new ArrayDeque<>();
        Deque<int[]>                  idxStack  = new ArrayDeque<>();
        Set<GlobalFunctionId>         onSccStack = new HashSet<>();
        int[] counter = {0};

        for (GlobalFunctionId root : fw.keySet()) {
            if (indices.containsKey(root)) continue;
            indices.put(root, counter[0]);
            lowlinks.put(root, counter[0]);
            counter[0]++;
            nodeStack.push(root);
            sccStack.push(root);
            onSccStack.add(root);
            idxStack.push(new int[]{0});

            while (!nodeStack.isEmpty()) {
                GlobalFunctionId v = nodeStack.peek();
                int[] idxRef = idxStack.peek();
                List<GlobalFunctionId> succs = new ArrayList<>(fw.get(v));
                if (idxRef[0] < succs.size()) {
                    GlobalFunctionId w = succs.get(idxRef[0]++);
                    if (!indices.containsKey(w)) {
                        indices.put(w, counter[0]);
                        lowlinks.put(w, counter[0]);
                        counter[0]++;
                        nodeStack.push(w);
                        sccStack.push(w);
                        onSccStack.add(w);
                        idxStack.push(new int[]{0});
                    } else if (onSccStack.contains(w)) {
                        lowlinks.put(v, Math.min(lowlinks.get(v), indices.get(w)));
                    }
                } else {
                    // All successors of v processed; finalise v.
                    nodeStack.pop();
                    idxStack.pop();
                    if (lowlinks.get(v) == indices.get(v)) {
                        List<GlobalFunctionId> scc = new ArrayList<>();
                        while (true) {
                            GlobalFunctionId w = sccStack.pop();
                            onSccStack.remove(w);
                            scc.add(w);
                            if (w.equals(v)) break;
                        }
                        sccs.add(scc);
                    }
                    if (!nodeStack.isEmpty()) {
                        GlobalFunctionId parent = nodeStack.peek();
                        lowlinks.put(parent, Math.min(lowlinks.get(parent), lowlinks.get(v)));
                    }
                }
            }
        }
        return sccs;
    }

    /** Entry points = in-degree 0 within the graph. */
    private static List<GlobalFunctionId> computeEntryPoints(
            Map<GlobalFunctionId, Set<GlobalFunctionId>> rv) {
        List<GlobalFunctionId> out = new ArrayList<>();
        for (Map.Entry<GlobalFunctionId, Set<GlobalFunctionId>> e : rv.entrySet()) {
            if (e.getValue().isEmpty()) out.add(e.getKey());
        }
        return out;
    }
}
