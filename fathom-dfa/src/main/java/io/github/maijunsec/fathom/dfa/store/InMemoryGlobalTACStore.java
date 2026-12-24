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
package io.github.maijunsec.fathom.dfa.store;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.tac.ir.SourceMap;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * In-memory implementation of {@link GlobalTACStore}.
 *
 * <p>Functions are deduplicated by content hash; globally by
 * (name, linkage, init-shape) hash. All state lives in RAM; no disk
 * I/O is performed.</p>
 */
public final class InMemoryGlobalTACStore implements GlobalTACStore {

    // R172b: thread-safe collections so {@link #register} can be called
    // concurrently from the Fathom-scan TAC build pool without
    // ConcurrentModificationException. Pre-R172b, the three collections
    // below were {@link LinkedHashMap}/{@link ArrayList} — a {@code put} on
    // one thread while another iterates (or {@code resize}s the map's
    // internal table) trips CME.
    //
    // Note: the per-key state inside each map (e.g. the {@code Set} value
    // in {@link #callGraph}) is still updated via {@code merge}, which
    // is atomic per key for {@link ConcurrentHashMap}. The
    // weakly-consistent iterator semantics of CHM mean a reader iterating
    // {@link #allFunctionIds()} may not see a function that was added
    // after iteration started; that's the standard CHM contract and is
    // fine for our use case (callers re-read after all TUs are
    // registered).
    private final Map<GlobalFunctionId, TUCatalogEntry> byFunctionId = new ConcurrentHashMap<>();
    /**
     * R407: the function each id names.  The lookup used to walk the
     * translation unit and recompute the id of every definition in it,
     * which is O(F) per lookup and O(F^2) over a program - and it was
     * the wrong place to put the rule, because the rule belongs to the
     * store, not to the reader.
     */
    private final Map<GlobalFunctionId, TacFunction> functionById = new ConcurrentHashMap<>();
    private final List<TUCatalogEntry> tus = Collections.synchronizedList(new ArrayList<>());
    private final Map<String, GlobalFunctionId> contentHashToId = new ConcurrentHashMap<>();
    private final Map<GlobalFunctionId, Set<GlobalFunctionId>> callGraph = new ConcurrentHashMap<>();
    /** R172b: {@code volatile} so {@link #catalog()} readers see a fresh value. */
    private volatile TUCatalog catalog;
    private final boolean readOnly;

    public InMemoryGlobalTACStore() { this(false); }
    public InMemoryGlobalTACStore(boolean readOnly) { this.readOnly = readOnly; }

    @Override
    public TUCatalogEntry register(TacProgram program, String sourceFile) {
        Objects.requireNonNull(program, "program");
        Objects.requireNonNull(sourceFile, "sourceFile");
        if (readOnly) throw new UnsupportedOperationException("read-only");

        TUCatalogEntry entry = new TUCatalogEntry(sourceFile, program, null, 0L);
        // R407: the leaf names this translation unit holds more than one
        // definition of.  They are the ones where the file alone does not
        // name a definition.
        Set<String> ambiguous = FunctionIds.ambiguousLeafNames(program);
        for (TacFunction fn : program.functions()) {
            String hash = contentHash(fn);
            // R89: use the function's qualifiedName (C++ namespace
            // qualified, e.g. "CWE23_..._ifstream_01::bad") as the
            // GlobalFunctionId symbol. This is the canonical identity
            // for cross-TU call-graph resolution. Two functions with
            // the same leaf name but different C++ namespaces (the
            // Juliet s01 bucket has ..._fopen_01::bad and
            // ..._ifstream_01::bad side by side) get distinct ids
            // automatically, so resolveToRealFunction in
            // GlobalCallGraphBuilder no longer needs to fall back
            // to filename-path heuristics.
            //
            // The legacy bare-name field is still carried for
            // R86-compat code that matches on it (e.g.
            // SuppressionRule patterns in AbstractJulietTestRunner).
            //
            // R407: the id of a definition is decided by ONE reader
            // (FunctionIds), so the id a definition gets here is the id
            // it gets on disk.
            GlobalFunctionId proposed = FunctionIds.of(sourceFile, fn, ambiguous);
            GlobalFunctionId canonical = contentHashToId.computeIfAbsent(hash, k -> {
                callGraph.put(proposed, Collections.emptySet());
                return proposed;
            });
            // R404: the canonical id carries the FILE of the first
            // registration, so the entry has to be that file's entry.
            // The lookup recomputes the id with the entry's own file, and
            // an entry of another file finds nothing - which made the
            // function invisible to the whole analysis, and the defect
            // it holds invisible with it.
            byFunctionId.putIfAbsent(canonical, entry);
            functionById.putIfAbsent(canonical, fn);
            addCallEdges(canonical, fn, program);
        }
        tus.add(entry);
        catalog = null;
        return entry;
    }

    @Override
    public TUCatalogEntry register(IASTTranslationUnit tu, String sourceFile) {
        TacProgram program = new TacBuilder().build(tu);
        return register(program, sourceFile);
    }

    @Override
    public Optional<TacFunction> function(GlobalFunctionId id) {
        TacFunction fn = functionById.get(id);
        return fn == null ? Optional.empty() : Optional.of(fn);
    }

    @Override
    public Optional<SourceMap> sourceMapOf(GlobalFunctionId id) {
        TUCatalogEntry e = byFunctionId.get(id);
        if (e == null) return Optional.empty();
        return Optional.ofNullable(e.program()).map(TacProgram::sourceMap);
    }

    @Override
    public Set<GlobalFunctionId> allFunctionIds() {
        // R614: a sorted set, not the ConcurrentHashMap's key set. The
        // TUs are parsed by a parallel worker pool, so they are
        // registered in whatever order the workers finish, and a
        // ConcurrentHashMap's iteration order depends on the insertion
        // history. That order decides the order the functions are
        // analysed in and therefore the order the findings come out
        // in - so two scans of the same code produced differently
        // ordered reports.
        java.util.Set<GlobalFunctionId> out = new java.util.TreeSet<>(
                java.util.Comparator.comparing(GlobalFunctionId::toString));
        out.addAll(byFunctionId.keySet());
        return Collections.unmodifiableSet(out);
    }

    @Override
    public List<TUCatalogEntry> allTUs() { return List.copyOf(tus); }

    @Override
    public Map<GlobalFunctionId, Set<GlobalFunctionId>> callGraph() {
        return Collections.unmodifiableMap(callGraph);
    }

    /**
     * R172b: thread-safe lazy init. The pre-R172b version had a check-then-
     * act race: two threads could both see {@code catalog == null}, both
     * build one, both write it back. Double-checked locking on the
     * {@code volatile catalog} field is the standard fix; we accept that a
     * stale catalog can be returned for a brief window after a
     * {@link #register} call (the {@code catalog = null} in register
     * triggers a re-build on the next call). In practice {@code catalog()}
     * is only called after all TUs are registered.
     */
    @Override
    public TUCatalog catalog() {
        TUCatalog c = catalog;
        if (c == null) {
            synchronized (this) {
                c = catalog;
                if (c == null) {
                    c = new TUCatalog();
                    for (Map.Entry<GlobalFunctionId, TUCatalogEntry> e : byFunctionId.entrySet()) {
                        c.register(e.getValue(), e.getKey());
                    }
                    catalog = c;
                }
            }
        }
        return c;
    }

    @Override
    public long diskBytes() { return 0L; }

    @Override
    public void close() { /* no-op */ }

    /**
     * R404: the identity of a function, for the content hash.
     *
     * <p>The name alone is not enough.  A method defined inside its class
     * body has a qualified name of just the leaf name - the class is in
     * the enclosing-class field - and a method defined out of line
     * carries the class in the qualified name.  Both are named here, so
     * that two methods of the same name in two classes never share a
     * hash, and never merge into one function.</p>
     *
     * @param fn the function
     * @return the identity, or the empty string when there is none
     */
    private static String identityOf(TacFunction fn) {
        if (fn == null) return "";
        String qualified = fn.qualifiedName();
        String owner = fn.enclosingClass();
        return (qualified == null ? "" : qualified)
                + "|" + (owner == null ? "" : owner);
    }

    /** SHA-256 of the canonical instruction list. */
    static String contentHash(TacFunction fn) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            // R404: the hash says "the same body", and the same body may
            // belong to TWO DIFFERENT functions - two classes may define
            // the same method with the same body.  The identity is part
            // of the hash, so that only the SAME function is merged: the
            // same name in the same class, wherever it is written.
            md.update(identityOf(fn)
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8));
            md.update((byte) 0);
            for (TacBasicBlockExt b : sortedBlocks(fn)) {
                md.update(b.label.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                for (TacInstruction ins : b.instructions) {
                    md.update(ins.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    md.update((byte) "\n".charAt(0));
                }
                md.update((byte) 0);
            }
            return HexFormat.of().formatHex(md.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static List<TacBasicBlockExt> sortedBlocks(TacFunction fn) {
        List<TacBasicBlockExt> out = new ArrayList<>();
        fn.blocks().forEach(b -> out.add(new TacBasicBlockExt(b.label(), b.instructions())));
        out.sort((x, y) -> x.label.compareTo(y.label));
        return out;
    }

    private record TacBasicBlockExt(String label, List<TacInstruction> instructions) {}

    private void addCallEdges(GlobalFunctionId caller, TacFunction fn, TacProgram program) {
        // R614: LinkedHashSet, not HashSet. The call-graph edge set's
        // iteration order feeds the depth-first walk that computes the
        // reverse post-order, which is the order the engine analyses
        // functions in, which is the order the findings come out in.
        // A HashSet's iteration order is unspecified, so the SARIF
        // results came out in a different order on every run and every
        // CI diff was pure noise.
        Set<GlobalFunctionId> succs = new java.util.LinkedHashSet<>();
        for (var block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c) {
                    extractCallees(c.function(), succs);
                } else if (ins instanceof TacInstruction.Invoke iv) {
                    extractCallees(iv.function(), succs);
                } else if (ins instanceof TacInstruction.VariadicCall vc) {
                    extractCallees(vc.function(), succs);
                }
            }
        }
        callGraph.merge(caller, succs, (old, add) -> {
            // R614: keep the insertion order (see above).
            Set<GlobalFunctionId> u = new java.util.LinkedHashSet<>(old);
            u.addAll(add);
            return u;
        });
    }

    private void extractCallees(io.github.maijunsec.fathom.tac.ir.TacOperand callee,
                                Set<GlobalFunctionId> succs) {
        if (callee instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof String s && !s.isBlank()) {
                succs.add(new GlobalFunctionId("inline", s));
            }
        } else if (callee instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar v) {
            succs.add(new GlobalFunctionId("indirect", v.name()));
        }
    }

    public static byte[] serialize(TUCatalogEntry entry) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(baos)) {
            oos.writeObject(entry.program());
        }
        return baos.toByteArray();
    }

    @SuppressWarnings("unchecked")
    public static TacProgram deserialize(byte[] data) throws IOException, ClassNotFoundException {
        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data))) {
            return (TacProgram) ois.readObject();
        }
    }
}
