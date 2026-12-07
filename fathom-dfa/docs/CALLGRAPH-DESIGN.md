# Global CallGraph Design Document

> Cross-translation-unit, fully-materialised call graph built on top
> of the [`GlobalTACStore`](STORE-DESIGN.md). Replaces the thin
> `inter.CallGraph` read-only wrapper with a richer structure that
> supports reachability, top-down / bottom-up traversal, SCC
> detection, entry-point discovery, and per-call-site attribution.

## 1. Goals & non-goals

| Goal | How the design serves it |
|------|--------------------------|
| **Precomputed forward + reverse edges** | `calleesOf(id)` and `callersOf(id)` are both O(1) map reads. |
| **Per-call-site granularity** | One `CallSite` record per actual `Call` / `Invoke` / `VariadicCall` instruction, not deduped. SARIF findings can point at the exact line. |
| **Direct vs indirect classification** | Every `CallSite` carries a `Kind` tag (DIRECT/INDIRECT) so the analysis driver can decide which refinement to apply. |
| **Reuse the store's dedup** | The builder iterates `store.allFunctionIds()` (canonical ids) instead of raw TU contents, so identical function bodies in multiple TUs stay one graph node. |
| **Cheap traversal** | RPO, postorder, SCC, and entry points are computed once in the constructor; queries are pure map / list reads. |
| **No reflection / no schema** | Only depends on the `TacInstruction` sealed interface and `TacOperand` records; adding a new call flavour means editing one if/else chain in the builder. |

Non-goals: a real points-to pass, C++ virtual-dispatch resolution,
context-sensitive call graphs, incremental update. Those would live
in a separate `CallGraphRefiner` chain on top of this graph.

## 2. Architecture overview

```
                            ┌──────────────────────────┐
                            │ GlobalTACStore           │
                            │  (allFunctionIds,        │
                            │   function(id), …)       │
                            └─────────┬────────────────┘
                                      │
                                      ▼
            ┌─────────────────────────────────────────────┐
            │ GlobalCallGraphBuilder                       │
            │  collectNodes()    → List<GlobalFunctionId> │
            │  collectCallSites() → List<CallSite>        │
            │  addExtraNode(id)  → manual graph nodes     │
            │  build()           → materialize            │
            └────────────────┬────────────────────────────┘
                             │
                             ▼
            ┌─────────────────────────────────────────────┐
            │ ImmutableGlobalCallGraph                    │
            │  ─ forwardSites: caller → [CallSite,…]      │
            │  ─ reverseSites: callee → [CallSite,…]      │
            │  ─ forwardCallees: caller → {callee,…}      │
            │  ─ reverseCallers: callee → {caller,…}      │
            │  ─ rpo, postorder, sccs                     │
            │  ─ entryPoints, main                        │
            │  ─ stats (immutable value)                  │
            └─────────────────────────────────────────────┘
                             ▲
                             │ implements
                             │
            ┌────────────────┴────────────────────────────┐
            │ GlobalCallGraph (interface)                 │
            │  calleesOf / callersOf / callSitesFrom / To │
            │  reachableFrom(±maxDepth)                   │
            │  reversePostorder(±From)                    │
            │  postorder(±From)                           │
            │  stronglyConnectedComponents                │
            │  entryPoints, findMain                      │
            │  stats(), store()                           │
            └─────────────────────────────────────────────┘
```

Two **separate** read APIs are exposed at the same level:

* `GlobalCallGraph` — the rich, analysis-facing view.
* `inter.CallGraph` (legacy, untouched) — a 1-method wrapper that
  delegates to `store.callGraph()`. Kept for source-compat with any
  external caller; new code should use `GlobalCallGraph`.

## 3. Value types

### 3.1 `CallSite` — one observed call

```java
public record CallSite(
        GlobalFunctionId caller,
        GlobalFunctionId callee,
        TacInstruction callInstruction,
        Kind kind) {
    public enum Kind { DIRECT, INDIRECT }
}
```

* `caller` is the canonical id from the store (`"file:<path>"` namespace).
* `callee` namespace depends on resolution:
  * `"file:<path>"` — direct call merged into a real function id
    when one with the same `symbol` exists in the store.
  * `"inline"` — direct call target that has no matching real
    function in the store (kept as a "phantom" node).
  * `"indirect"` — function-pointer call target, kept when the
    name-based heuristic can't resolve it to a real function.
* `callInstruction` is the actual `Call` / `Invoke` / `VariadicCall`
  record from the TAC IR — the constructor of `CallSite` enforces
  this with an `instanceof` check.
* `kind` is `DIRECT` for both the "merged into real function" and
  the "kept as inline target" cases, and `INDIRECT` for the
  "kept as indirect target" case. This honest classification lets
  the user count imprecise edges at a glance.

### 3.2 `GlobalFunctionId` — already covered by `STORE-DESIGN.md § 2.1`

The graph reuses the same three namespaces. See
[STORE-DESIGN.md § 2.1](STORE-DESIGN.md) for the field-by-field contract.

## 4. `GlobalCallGraph` interface

```java
public interface GlobalCallGraph {
    Set<GlobalFunctionId> allFunctions();
    int size();
    int edgeCount();

    // edges
    Set<GlobalFunctionId> calleesOf(GlobalFunctionId caller);
    Set<GlobalFunctionId> callersOf(GlobalFunctionId callee);
    List<CallSite> callSitesFrom(GlobalFunctionId caller);
    List<CallSite> callSitesTo(GlobalFunctionId callee);
    int outDegree(GlobalFunctionId caller);
    int inDegree(GlobalFunctionId callee);
    int directEdgeCount();
    int indirectEdgeCount();

    // traversal
    Set<GlobalFunctionId> reachableFrom(GlobalFunctionId seed);
    Set<GlobalFunctionId> reachableFrom(GlobalFunctionId seed, int maxDepth);
    List<GlobalFunctionId> reversePostorder();
    List<GlobalFunctionId> reversePostorderFrom(GlobalFunctionId seed);
    List<GlobalFunctionId> postorder();
    List<GlobalFunctionId> postorderFrom(GlobalFunctionId seed);
    List<List<GlobalFunctionId>> stronglyConnectedComponents();
    List<GlobalFunctionId> entryPoints();
    Optional<GlobalFunctionId> findMain();

    // bookkeeping
    GlobalTACStore store();
    Stats stats();

    record Stats(int nodeCount, int edgeCount, int directEdgeCount,
                 int indirectEdgeCount, int sccCount, int cyclicSccCount,
                 int maxSccSize, int entryPointCount) { ... }
}
```

Highlights:

* **Read-only.** No mutator — the graph is built once and queried
  many times.
* **Symmetric forward / reverse.** Both `calleesOf` and `callersOf`
  are O(1) map reads; the asymmetry of the legacy
  `inter.CallGraph.callersOf` (O(N) reverse scan) is gone.
* **Two orderings exposed.** `reversePostorder` is the canonical
  order for *forward* dataflow; `postorder` is the canonical order
  for *backward* / bottom-up dataflow. Each has a `From(seed)`
  variant that restricts the result to the reachable sub-graph.
* **`Stats` is an immutable value.** Safe to log, compare, embed in
  reports; its `toString()` gives a one-line summary.

## 5. `GlobalCallGraphBuilder` — the build pipeline

### 5.1 API

```java
GlobalTACStore store = new InMemoryGlobalTACStore();
store.register(program, "test.c");

GlobalCallGraph cg = new GlobalCallGraphBuilder(store)
        .addExtraNode(new GlobalFunctionId("indirect", "vtable_slot"))
        .build();
```

* `addExtraNode(id)` registers a synthetic node that the store
  doesn't know about (e.g. a vtable slot, an assembly trampoline,
  an entry point discovered later). The id participates in
  reachability, RPO, and SCC just like a real function.
* `build()` is single-shot; the builder is not reused.

### 5.2 Construction phases

```
                ┌────────────────────────────┐
                │  1. collectNodes()         │  registration-order list
                │     (store.allFunctionIds  │  of canonical function
                │      + extraNodes)         │  ids from the store
                └─────────────┬──────────────┘
                              │
                              ▼
                ┌────────────────────────────┐
                │  2. collectCallSites()     │  walk every function
                │     walk every function   │  body once; for every
                │     body; for every       │  Call/Invoke/Variadic-
                │     Call/Invoke/Variadic- │  Call, resolve the
                │     Call, addCallSite()   │  callee and emit one
                │                            │  CallSite
                └─────────────┬──────────────┘
                              │
                              ▼
                ┌────────────────────────────┐
                │  3. add new indirect       │  indirect callees
                │     callees to node list   │  introduced in phase 2
                │                            │  must be in nodeList
                └─────────────┬──────────────┘
                              │
                              ▼
                ┌────────────────────────────┐
                │  4. ImmutableGlobalCall-   │  one constructor pass
                │     Graph(...)            │  precomputes 4 edge
                │                            │  maps, RPO, postorder,
                │                            │  SCCs, entries, main,
                │                            │  stats
                └────────────────────────────┘
```

### 5.3 Callee resolution

The TAC builder doesn't always emit `TacConst` callees. For
`return callee();` it lowers to `Call func=callee_0` (TacVar),
**skipping the explicit `Load`**. The builder has to recover the
real callee from this shape:

| Callee operand             | Resolution                                         | `Kind`     |
|----------------------------|----------------------------------------------------|------------|
| `TacConst(String s)`       | merge to `("file:*", s)` if a real function matches; else `("inline", s)` | DIRECT     |
| `TacVar v` (function ptr)  | name-based: look up a real function whose `symbol == v.name()`. If found → that real id; else `("indirect", v.name())` | DIRECT / INDIRECT |
| anything else              | dropped (silently)                                 | —          |

The **name-based heuristic** is what makes the typical C program
useful. Without it, every call would be `("indirect", X)` because
the TAC builder doesn't carry the original function name in the
`Call` operand. With it, `int b() { return a(); }` produces
`b → a` (direct, resolved) instead of `b → ("indirect", "a")`.

Caveats documented in the source:

* The heuristic is name-based, not points-to. Two functions with
  the same name in different scopes (one in an anonymous namespace,
  one at file scope) would be conflated. The store's content-hash
  dedup doesn't help here because the call site's var is just `a`,
  not a fully-qualified id.
* If the TAC builder later adds explicit `Load` instructions for
  function pointers, the builder should look at the `Load`'s
  source — at that point the name-based heuristic can be retired
  in favour of a real def-use walk.

## 6. `ImmutableGlobalCallGraph` — the engine

The constructor walks `nodeList` once to initialise the four edge
maps, then walks `sites` once to populate them. After that it
computes postorder, RPO, SCCs, entry points, and stats. **All work
happens once; every query is a pure read.**

### 6.1 Data structures

| Map                              | Key          | Value            | Lookup |
|----------------------------------|--------------|------------------|--------|
| `forwardSites`                   | caller       | `List<CallSite>` (source order) | O(1)   |
| `forwardCallees`                 | caller       | `Set<callee>` (deduplicated)    | O(1)   |
| `reverseSites`                   | callee       | `List<CallSite>` (source order) | O(1)   |
| `reverseCallers`                 | callee       | `Set<caller>` (deduplicated)    | O(1)   |

Lists preserve source order (insertion order) so the SAST
reporter can emit findings in the same order as the source file.
Sets are `LinkedHashSet` for the same reason.

### 6.2 Reverse postorder (RPO) and postorder

Both are computed with a **single iterative DFS** that records
nodes in postorder. RPO is the postorder list reversed. Cycle-safe
— no recursion, no JVM-stack-blowing risk on deep call chains.

| Ordering              | First visit   | Use case                                    |
|-----------------------|---------------|---------------------------------------------|
| `reversePostorder()`  | callers first | Forward dataflow: each predecessor has its  |
|                       |               | final fact when the successor is processed  |
| `postorder()`         | callees first | Bottom-up / backward dataflow: each         |
|                       |               | successor has its fact when the predecessor |
|                       |               | is processed                                |

For the call chain `main → b → a`:

* `reversePostorder()` = `[main, b, a]`
* `postorder()`        = `[a, b, main]`

### 6.3 Strongly connected components — iterative Tarjan

`stronglyConnectedComponents()` runs Tarjan's algorithm in an
iterative form to avoid stack overflow. Every node belongs to
exactly one SCC; a singleton with no self-loop is reported as a
size-1 list (no special-casing required at the call site).

The `Stats` value computes `cyclicSccCount` and `maxSccSize` from
the SCC list — a singleton SCC with a self-edge (a self-recursive
function with no other callers) is counted as cyclic.

### 6.4 Entry points & `main`

* `entryPoints()` — nodes whose in-degree in the graph is 0
  (i.e. nobody in the store calls them).
* `findMain()` — first node whose `symbol()` is `"main"`, or empty.
  Built once in the constructor; O(1) query.

### 6.5 Memory budget

For a program with `V` functions and `E` call sites:

* Edge maps: `O(V + E)` entries.
* RPO + postorder: `O(V)`.
* SCCs: `O(V)`.
* Stats: constant.
* Total: `O(V + E)` plus the `CallSite` objects themselves (one per
  call instruction). On `DiskBackedGlobalTACStore` the `TacFunction`
  bodies are pulled in from disk during the builder's walk, then
  held only by the `TUCatalogEntry` references — the graph itself
  doesn't keep function bodies.

## 7. How an analysis uses the graph

### 7.1 Bottom-up taint summary (sketch)

```java
GlobalCallGraph cg = new GlobalCallGraphBuilder(store).build();
TaintSummary[] bottom = new TaintSummary[cg.size()];
Map<GlobalFunctionId, Integer> idx = ... ;  // build a lookup

for (GlobalFunctionId f : cg.postorder()) {     // callees first
    TaintSummary here = analyze(f);             // intra-procedural
    for (CallSite cs : cg.callSitesFrom(f)) {
        int calleeIdx = idx.get(cs.callee());
        if (calleeIdx < 0) continue;            // external
        here = here.meet(bottom[calleeIdx]);    // flow taint back up
    }
    bottom[idx.get(f)] = here;
}
```

* `postorder()` guarantees that when we process `f`, every callee
  has already been processed.
* `callSitesFrom(f)` gives every actual call instruction, so the
  transfer function can distinguish `f()` from `f(x)` and apply
  per-argument summary lookup.
* The lookup map is built once; analyses that hit it on every step
  benefit from the `O(1)` access.

### 7.2 Forward reachability from `main`

```java
GlobalFunctionId main = cg.findMain()
        .orElseThrow(() -> new IllegalStateException("no main"));
Set<GlobalFunctionId> reachable = cg.reachableFrom(main);
// run inter-procedural analysis only on reachable
```

`reachableFrom` is iterative BFS. For very deep chains (e.g. 1M
function library), pass `maxDepth` to cap the walk.

### 7.3 Inter-procedural worklist (SCC-aware)

```java
List<List<GlobalFunctionId>> sccs = cg.stronglyConnectedComponents();
// build a function-id → scc-index map
// for each SCC, run intra-SCC analysis to fixed point
// then process SCCs in topological order of the SCC DAG
```

SCCs group mutually-recursive functions; the SCC DAG topologically
orders them. This is the textbook algorithm for
context-insensitive inter-procedural analysis.

## 8. Trade-off scorecard

| Goal                                       | Approach                                              | Score |
|--------------------------------------------|-------------------------------------------------------|-------|
| O(1) forward / reverse edge queries        | Precomputed `LinkedHashMap` views                     | ★★★★★ |
| Per-call-site granularity                  | One `CallSite` per Call/Invoke/VariadicCall           | ★★★★★ |
| Direct / indirect classification           | `CallSite.Kind` enum                                  | ★★★★★ |
| Graph algorithms (BFS, RPO, SCC, topo)     | All O(V+E) iterative implementations                   | ★★★★  |
| Robust to TAC builder quirks               | Name-based indirect resolution + extra-node list merge | ★★★★  |
| Memory footprint                           | O(V+E) with no function-body retention                | ★★★★★ |
| Stack safety on deep call chains           | Iterative DFS / Tarjan                                | ★★★★★ |
| Cycle handling                             | Iterative Tarjan, size-1 singletons reported          | ★★★★  |
| External call targets (printf, malloc)     | `("inline", name)` and `("indirect", name)` phantom nodes | ★★★★  |
| Reuse of `GlobalTACStore` canonical ids    | `collectCallSites` iterates `allFunctionIds()`        | ★★★★★ |
| Drop-in compat with `inter.CallGraph`      | New graph is a superset; legacy wrapper kept untouched | ★★★★★ |

## 9. Known limitations & improvement ideas

1. **Name-based indirect resolution is unsound for shadowed names.**
   If two functions with the same `symbol` exist in different
   scopes (e.g. `static int a()` and `int a()`), the heuristic
   picks whichever appears first in the store's iteration order.
   A real fix needs a scope-aware id (C++ mangled names).
2. **No real points-to.** A `TacVar` callee is resolved by name
   alone. `void (*fp)() = &callee; fp();` and `void (*fp)() =
   &other; fp();` would both resolve to whichever real function
   happens to match the var name. A future
   `CallGraphRefiner` could do def-use walks to recover the actual
   target(s).
3. **No C++ virtual-dispatch resolution.** Calls through a
   `this->vfn()` are emitted as indirect calls and currently
   resolve only if the vtable slot's name happens to match a real
   function's symbol. A vtable walker is a v2 feature.
4. **`addExtraNode` is one-shot.** The builder doesn't have a
   way to add call sites for external nodes; the user is expected
   to handle that via a separate refinement pass.
5. **`function(id)` is called once per canonical id during the
   build walk.** On `DiskBackedGlobalTACStore` this triggers one
   disk read per function. The store's LRU cache absorbs the
   working set, but a multi-gigabyte codebase will still pay
   cold-cache I/O. A future variant could `parallelStream().map(...)`
   the build walk.
6. **Stats recompute on every construction.** For long-running
   analyses that re-build the graph many times, the `Stats`
   computation adds an O(V) pass that could be cached behind a
   builder flag.
7. **The legacy `inter.CallGraph` still exists.** It's a strict
   subset of `GlobalCallGraph`; future cleanup can delete it
   once all callers (if any) migrate.

## 10. One-line design philosophy

> *The store knows the function bodies; the builder walks them once
> and materialises every edge, every order, every SCC up front; the
> graph is then a read-only, lock-free, O(1)-per-query view that
> analyses hit the way they hit the store — many reads, one build.*

## 11. API at a glance

```java
// Build
GlobalTACStore store = ...;
GlobalCallGraph cg = new GlobalCallGraphBuilder(store)
        .addExtraNode(syntheticId)
        .build();

// Edges
Set<GlobalFunctionId> callees = cg.calleesOf(caller);
Set<GlobalFunctionId> callers = cg.callersOf(callee);
List<CallSite>         sites  = cg.callSitesFrom(caller);
List<CallSite>         into   = cg.callSitesTo(callee);

// Traversal
Set<GlobalFunctionId> reachable = cg.reachableFrom(seed);
List<GlobalFunctionId> rpo      = cg.reversePostorder();
List<GlobalFunctionId> po       = cg.postorder();
List<List<GlobalFunctionId>> sccs = cg.stronglyConnectedComponents();
List<GlobalFunctionId> entries  = cg.entryPoints();
Optional<GlobalFunctionId> main = cg.findMain();

// Bookkeeping
GlobalCallGraph.Stats s = cg.stats();
System.out.println(s);  // "Stats{nodes=12, edges=10 (direct=8, indirect=2), …}"
GlobalTACStore ref = cg.store();
```
