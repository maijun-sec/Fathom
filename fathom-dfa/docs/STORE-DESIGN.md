# Global TAC Store Design Document

> Cross-translation-unit TAC storage and the foundation layer for sparse
> data-flow analysis in `fathom-dfa`. Two interchangeable backends
> (in-memory, disk-backed) share a common interface; analyses see only
> the interface, never the implementation.

## 1. Goals & non-goals

| Goal | How the design serves it |
|------|--------------------------|
| **One store for every TU** | `GlobalTACStore.register(...)` accepts either a lowered `TacProgram` (analysis-side) or a raw `IASTTranslationUnit` (frontend-side); both paths converge on the same `TUCatalogEntry`. |
| **Avoid OOM on large codebases** | `DiskBackedGlobalTACStore` serializes every TU to its own binary file and keeps only a small LRU (default 16) in RAM; the persistent index is a tiny text file. |
| **Sub-millisecond single-function queries** | The disk-backed store caches deserialized TUs in an access-order `LinkedHashMap`; analyses hit the cache on the second visit. |
| **Cheap inter-procedural analysis** | The cross-TU call graph is built *during* `register()`, not lazily; `CallGraph` just reads the precomputed map. |
| **Deduplicate identical bodies** | A SHA-256 fingerprint of the canonical instruction list collapses `static inline`/template-expanded copies of the same function. |
| **Crash-friendly persistence** | `index.idx` is append-only text; TU files are independent. A torn write loses at most one line of the index. |

Non-goals: incremental updates, schema versioning, type-based
deduplication, parallel `register()`, cross-session locking. A second
backend (columnar / LMDB) could be added later behind the same
interface.

## 2. Abstraction layers

```
                ┌─────────────────────────────────────┐
                │  sparse analyses / CallGraph /      │
                │  verify.* (BufferOverflow, Taint…)  │
                └────────────────┬────────────────────┘
                                 │ store.function(id)
                                 │ store.callGraph()
                                 │ store.allFunctionIds()
                ┌────────────────▼────────────────────┐
                │  GlobalTACStore (interface)         │
                │  ─ InMemoryGlobalTACStore           │
                │  ─ DiskBackedGlobalTACStore         │
                └────────────────┬────────────────────┘
                                 │ (GlobalFunctionId, TUCatalogEntry)
                ┌────────────────▼────────────────────┐
                │  TUCatalog (lazy reverse index)     │
                └─────────────────────────────────────┘
                                 │ entry
                ┌────────────────▼────────────────────┐
                │  TUCatalogEntry (one TU)            │
                │  GlobalFunctionId (one function)    │
                └─────────────────────────────────────┘
```

### 2.1 `GlobalFunctionId` — identity only

```java
public record GlobalFunctionId(String namespace, String symbol) { ... }
```

* `record`, not class — `equals`/`hashCode` are auto-generated, which is
  all a key needs.
* `namespace` is **not** the C++ namespace. It is the *scope category*:
  * `file:<path>` for ordinary definitions,
  * `inline` for direct call targets whose name appears as a `TacConst`,
  * `indirect` for function-pointer call targets.
  This folds "function pointer / inline candidate / ordinary function"
  into one table and lets the call graph carry the distinction
  forward into inter-procedural analysis.
* The `ofFileFunction(file, fn)` factory hides the `file:` prefix from
  caller code.

### 2.2 `TUCatalogEntry` — one TU, with or without a file

```java
public final class TUCatalogEntry {
    String sourceFile;
    TacProgram program;        // full IR
    Path serializedPath;       // null for in-memory stores
    long sizeBytes;
    long registeredAtMillis;
}
```

* Same record is used by both backends. `InMemory` always passes
  `serializedPath = null`; `DiskBacked` passes the on-disk location.
  Analyses, `CallGraph`, and `TUCatalog` see the same shape regardless
  of backend.
* `registeredAtMillis` is reserved for future time-based eviction; not
  yet consumed.

### 2.3 `TUCatalog` — lazy reverse index

```java
public final class TUCatalog {
    Map<GlobalFunctionId, TUCatalogEntry> functionToTU = new LinkedHashMap<>();
    void register(entry, id);
    Optional<TUCatalogEntry> lookup(id);
    List<GlobalFunctionId> siblingsOf(id);   // same TU
}
```

* Pure in-memory structure. Not built by the store; built on first
  `store.catalog()` call and cached.
* `siblingsOf(id)` returns every function id whose entry is the *same
  instance*. This is the natural unit for module-local analysis
  (functions defined in the same TU).

### 2.4 `GlobalTACStore` — top-level interface

```java
public interface GlobalTACStore extends AutoCloseable {
    TUCatalogEntry register(TacProgram program, String sourceFile);
    TUCatalogEntry register(IASTTranslationUnit tu, String sourceFile);
    Optional<TacFunction> function(GlobalFunctionId id);
    Set<GlobalFunctionId> allFunctionIds();
    List<TUCatalogEntry> allTUs();
    Map<GlobalFunctionId, Set<GlobalFunctionId>> callGraph();
    TUCatalog catalog();
    long diskBytes();
    @Override void close();
}
```

Key points:

* `extends AutoCloseable` — the disk-backed implementation owns a
  directory, an index file, and an LRU cache. `try-with-resources` is
  the only safe way to use it.
* Two `register()` overloads decouple the **frontend** (CDT AST) from
  the **analysis side** (pre-lowered `TacProgram`). The store is a
  pure IR sink.
* `callGraph()` is a method on the *interface* because it is built
  once at registration time. Making it a method avoids a second walk
  over every TU at analysis time.

## 3. Implementation: `InMemoryGlobalTACStore`

### 3.1 Data structures

```java
Map<GlobalFunctionId, TUCatalogEntry>   byFunctionId;   // LinkedHashMap, insertion order
List<TUCatalogEntry>                    tus;            // registration order
ConcurrentHashMap<String, GlobalFunctionId> contentHashToId;  // content-addressed dedup
Map<GlobalFunctionId, Set<GlobalFunctionId>> callGraph;  // forward edges
TUCatalog                              catalog;        // lazy
```

### 3.2 Content-addressed deduplication

```java
String hash = contentHash(fn);    // SHA-256 of sorted blocks
GlobalFunctionId canonical = contentHashToId.computeIfAbsent(hash, k -> proposed);
```

`contentHash` iterates the function's basic blocks in *alphabetical
label order*, hashing the label and every `instruction.toString()`
between block separators. Two consequences:

* The hash is **stable across CFG reordering** — moving a block does
  not change the fingerprint.
* The hash is **content-only** — the same function in `a.c` and `b.c`
  collapses to one canonical id; only one `TUCatalogEntry` is
  associated with it.
* Trade-off: `instruction.toString()` is a string-allocation hot path.
  For very large codebases, see §7.3.

The two `InMemoryGlobalTACStoreTest` cases
(`deduplicatesSameBody`, `differentBodiesAreSeparate`) pin this
behaviour.

### 3.3 Build the call graph at registration

```java
for (TacInstruction ins : block.instructions()) {
    if (ins instanceof Call c)              extractCallees(c.function(), ...);
    else if (ins instanceof Invoke iv)      extractCallees(iv.function(), ...);
    else if (ins instanceof VariadicCall vc) extractCallees(vc.function(), ...);
}
```

The forward call graph is **eagerly built** as part of `register()`.
`extractCallees` distinguishes:

| Operand            | Callee id namespace | Meaning                       |
|--------------------|---------------------|-------------------------------|
| `TacConst(String)` | `inline`            | Direct call by name           |
| `TacVar`           | `indirect`          | Function pointer / dynamic    |

`inter.CallGraph` later treats these uniformly — reverse edges are
computed on demand; the "indirection" namespace is a soft hint, not a
hard distinction, so it can still match a real `file:` definition with
the same symbol.

### 3.4 Ordering matters

`LinkedHashMap` + `ArrayList` preserve registration order, which is
needed for "report findings in TU/source order" in SAST output.

## 4. Implementation: `DiskBackedGlobalTACStore`

### 4.1 Layout

```
storeRoot/
  index.idx        # text: one line per function
  tu-0000.tacb     # binary: [int length][serialized TacProgram]
  tu-0001.tacb
  ...
```

`index.idx` line format:

```
<contentHash>|<escaped namespace>|<escaped symbol>|<tuFileName>|<sizeBytes>
```

Escape rules: `\` → `\\`, `|` → `\|`. No quoting, no JSON, no SQLite.

### 4.2 Why text for the index

* Append-only `BufferedWriter(..., APPEND)`. A crash loses at most
  one trailing line; the rest of the index is intact.
* No native dependency. No schema to migrate.
* Easy to `cat`, `grep`, `diff` from outside the JVM.

### 4.3 Why a custom binary format for the TU

* `[int length][bytes]` framing is enough for
  `ObjectInputStream.readObject()` to recover the `TacProgram` without
  stream-magic probing.
* `InMemoryGlobalTACStore.serialize/deserialize` is the single source
  of truth for the byte layout — both backends share it.

### 4.4 TU LRU cache

```java
this.tuCache = new LinkedHashMap<>(tuCacheSize, 0.75f, /*accessOrder*/ true);
```

* Default size 16. Configurable via the 2-arg constructor.
* `cacheGet(file)` is the real implementation of `function(id)`:
  cache miss → read `[int length][bytes]` → `ObjectInputStream` →
  insert into cache → return.
* `cachePut` evicts the oldest accessed entry when `tuCacheSize` is
  exceeded.
* Inter-procedural analyses walk the call graph from a seed function.
  This access pattern has high locality: the LRU catches the
  currently-active TU and its immediate neighbours.

### 4.5 Lazy materialization of derived state

```java
@Override public Map<...> callGraph() {
    GlobalTACStore tmp = new InMemoryGlobalTACStore();
    for (TUCatalogEntry e : allTUs()) tmp.register(e.program(), e.sourceFile());
    return tmp.callGraph();
}
```

* Re-uses the in-memory implementation's `register` to (re)build the
  call graph on first call. Logic is shared, not duplicated.
* `catalog()` follows the same pattern: walk every TU, build a
  `TUCatalog`, cache.
* First call is expensive; every subsequent call is O(1).

### 4.6 Recovery

* `loadIndex()` runs in the constructor. After a normal exit, the
  store is fully usable without any TU file being open.
* `DiskBackedGlobalTACStoreTest#persistsAndReloadsAcrossInstances`
  closes one instance, opens a new one, and queries the function
  by id — round-trip is verified end-to-end.

## 5. How the design enables fast analysis

### 5.1 Slow path is one-shot, fast path is steady-state

```
TAC builder  ──►  register()   ──►  SHA-256 + call-graph build + maybe serialize
                                          │
                                          ▼
                              Indexed / on-disk store
                                          │
       ┌──────────────┬───────────────────┼─────────────────┐
       ▼              ▼                   ▼                 ▼
  function(id)   callGraph()      allFunctionIds()      catalog()
   LRU hit       O(1) read        O(1) read            O(N) once, then cached
```

This is the classic SAST shape: **expensive build, cheap queries**.

### 5.2 Sparse analyses depend on O(1) function lookup

```java
// analysis.SparseDataFlowAnalysis
Map<TacOperand.TacVar, V> analyze() {
    for (TacVar v : chains.allVariables()) initial.put(v, initialFact(v));
    Deque<TacVar> work = new ArrayDeque<>(chains.allVariables());
    while (!work.isEmpty()) {
        TacVar v = work.poll();
        for (TacInstruction use : chains.usesOf(v)) { ... }
    }
}
```

* Each step of the worklist pulls facts for a single variable out of
  the chain, then walks *only* the uses of that variable.
* If `function(id)` were O(N) or, worse, blocking on disk, the
  analysis throughput would collapse. The LRU + access-order
  `LinkedHashMap` design is what makes the steady-state cost O(1).

### 5.3 Inter-procedural analyses depend on the prebuilt call graph

```java
// inter.CallGraph
public Set<GlobalFunctionId> calleesOf(GlobalFunctionId caller) {
    return store.callGraph().getOrDefault(caller, Set.of());
}
```

* Direct callees are a single map lookup.
* `callersOf(callee)` does a full scan, but it is called far less
  often than `calleesOf`; the design chooses read efficiency on the
  hot side and accepts a linear scan on the cold side.
* `parameterIndex(id, param)` is **lazily memoised** — first call
  loads the function, builds a `TacVar → int` map; later calls are
  O(1).

## 6. Trade-off scorecard

| Goal                                            | Approach                                       | Score |
|-------------------------------------------------|------------------------------------------------|-------|
| Avoid full in-memory footprint                  | Disk backend + 16-TU LRU + tiny text index     | ★★★★ |
| Cheap serialization                             | Shared `ObjectOutputStream` helpers            | ★★★  |
| Function-body dedup                             | SHA-256 over sorted instruction list           | ★★★★ |
| Single-function lookup (hot)                    | LRU hit                                       | ★★★★ |
| Single-function lookup (worst case)             | Sequential scan of index                       | ★★   |
| Cross-TU call graph                             | Built at register time, exposed on the iface   | ★★★★★|
| Inter-procedural analysis speed                 | Forward prebuilt + reverse on demand + cache   | ★★★★ |
| Crash recovery                                  | Append-only index + independent TU files       | ★★★  |
| Concurrent registration                         | Only `contentHashToId` is thread-safe          | ★★   |

## 7. Known technical debt & improvement ideas

1. **`function(id)` is O(N) on disk** — `DiskBackedGlobalTACStore`
   linearly scans `index.values()` comparing namespace+symbol. Add a
   `Map<GlobalFunctionId, IndexRow>` (or composite key
   `(namespace, symbol)`) so the lookup is O(1) like the in-memory
   store.
2. **No `delete` / incremental update on disk** — rebuilding
   `index.idx` is `truncate + rewrite`. For very large codebases this
   is slow; consider a compact-then-rename strategy.
3. **`ObjectOutputStream` is heavy** — every `TacType` (e.g. `int`)
   is serialized into every TU file. Options:
   * Switch to a length-prefixed custom codec.
   * Normalize types to a stringly-typed registry.
   * Add a `serialVersionUID` (currently absent).
4. **SHA-256 + `toString()` is the registration hot path** — for
   millions of functions, string allocation dominates. Consider
   hashing `(opcode, operand-list)` directly via a `Record`
   serializer rather than going through `toString()`.
5. **`byFunctionId` and `callGraph` are not thread-safe** — only
   `contentHashToId` uses `ConcurrentHashMap`. Wrap mutations under a
   lock or move to a `ConcurrentMap` if concurrent `register()` is
   needed.
6. **`TUCatalog.siblingsOf` is O(N)** — a reverse index
   `Map<TUCatalogEntry, List<GlobalFunctionId>>` would make it O(1)
   and is a one-line change.
7. **No callee-name resolution in the store** — `extractCallees`
   trusts any `TacConst` whose value is a non-blank string. Whether
   the callee is actually a known function in the store is left to
   the analysis layer. If a `verify.*` pass ever needs the store to
   answer "is this callee name in the catalog?" it will have to
   iterate the index today.
8. **No schema version** — the on-disk layout has no magic header.
   A future change to the `TacProgram` IR format will silently break
   old stores. A 4-byte magic + version prefix on `index.idx` and
   `tu-*.tacb` would prevent silent corruption.

## 8. One-line design philosophy

> *Frontend lowers, store registers, store materialises the call
> graph on the way in, the LRU keeps the working set in RAM, and the
> sparse analyser walks def-use chains at O(E) per function — driven
> by O(1) `store.function(id)` lookups and a precomputed call graph.*

`InMemoryGlobalTACStore` is the dev/test backend (every unit test
uses it). `DiskBackedGlobalTACStore` is the production SAST shape.
The two share `TUCatalogEntry`, `GlobalFunctionId`, and the
serialize/deserialize helpers — that's the whole contract — and swap
behind a single interface.
