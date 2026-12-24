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

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.SourceMap;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * Disk-backed implementation of {@link GlobalTACStore}.
 *
 * <h2>Layout</h2>
 * <pre>
 *   storeRoot/
 *     index.idx                # text: one line per function
 *     tu-0001.tacb             # binary: serialized TacProgram
 *     tu-0002.tacb
 * </pre>
 */
public final class DiskBackedGlobalTACStore implements GlobalTACStore {

    private static final int DEFAULT_TU_CACHE_SIZE = 16;
    private static final String INDEX_FILENAME = "index.idx";
    private static final String TU_PREFIX = "tu-";
    private static final String TU_SUFFIX = ".tacb";

    private final Path storeRoot;
    private final int tuCacheSize;

    private final Map<String, IndexRow> index = new LinkedHashMap<>();
    private final Map<Path, TUCatalogEntry> tuCache;
    private long totalDiskBytes;
    private TUCatalog catalog;

    public DiskBackedGlobalTACStore(Path storeRoot) throws IOException {
        this(storeRoot, DEFAULT_TU_CACHE_SIZE);
    }

    public DiskBackedGlobalTACStore(Path storeRoot, int tuCacheSize) throws IOException {
        this.storeRoot = Objects.requireNonNull(storeRoot, "storeRoot");
        this.tuCacheSize = Math.max(1, tuCacheSize);
        this.tuCache = new LinkedHashMap<>(this.tuCacheSize, 0.75f, true);
        Files.createDirectories(storeRoot);
        loadIndex();
    }

    private void loadIndex() throws IOException {
        Path idx = storeRoot.resolve(INDEX_FILENAME);
        if (!Files.exists(idx)) {
            totalDiskBytes = 0;
            return;
        }
        try (BufferedReader r = Files.newBufferedReader(idx, StandardCharsets.UTF_8)) {
            String line;
            long total = 0;
            while ((line = r.readLine()) != null) {
                if (line.isBlank() || line.startsWith("#")) continue;
                IndexRow row = IndexRow.parse(line);
                if (row != null) {
                    // R404: the index is keyed by the content hash, and
                    // the hash carries the function's identity - so two
                    // DIFFERENT functions never share a key.  The first
                    // registration wins, so that the id of a merged
                    // function and the row that describes it name the
                    // same file.
                    index.putIfAbsent(row.contentHash, row);
                    total += row.sizeBytes;
                }
            }
            totalDiskBytes = total;
        }
    }

    private synchronized void appendIndexRow(IndexRow row) throws IOException {
        Path idx = storeRoot.resolve(INDEX_FILENAME);
        try (BufferedWriter w = Files.newBufferedWriter(idx, StandardCharsets.UTF_8,
                java.nio.file.StandardOpenOption.CREATE,
                java.nio.file.StandardOpenOption.APPEND)) {
            w.write(row.serialize());
            w.newLine();
        }
        // R404: the index is keyed by the content hash, and the hash
        // carries the function's identity - so only the SAME function is
        // merged.  The FIRST registration wins: its id carries its own
        // file, and the lookup recomputes the id with the row's file, so
        // a row of another file would find nothing and the function
        // would be invisible to the whole analysis.
        index.putIfAbsent(row.contentHash, row);
        totalDiskBytes += row.sizeBytes;
    }

    @Override
    public TUCatalogEntry register(TacProgram program, String sourceFile) {
        Objects.requireNonNull(program, "program");
        Objects.requireNonNull(sourceFile, "sourceFile");
        try {
            return doRegister(program, sourceFile);
        } catch (IOException ex) {
            throw new RuntimeException("disk-backed register failed: " + ex.getMessage(), ex);
        }
    }

    @Override
    public TUCatalogEntry register(IASTTranslationUnit tu, String sourceFile) {
        TacBuilder b = new TacBuilder();
        return register(b.build(tu), sourceFile);
    }

    private TUCatalogEntry doRegister(TacProgram program, String sourceFile) throws IOException {
        int tuIndex = nextTUIndex();
        Path tuFile = storeRoot.resolve(TU_PREFIX + String.format("%04d", tuIndex) + TU_SUFFIX);

        byte[] data = InMemoryGlobalTACStore.serialize(
                new TUCatalogEntry(sourceFile, program, null, 0));
        try (var out = new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(tuFile)))) {
            out.writeInt(data.length);
            out.write(data);
        }

        TUCatalogEntry entry = new TUCatalogEntry(sourceFile, program, tuFile, data.length);

        // R407: the leaf names this translation unit holds more than one
        // definition of - the ones where the file alone does not name a
        // definition.
        Set<String> ambiguous = FunctionIds.ambiguousLeafNames(program);
        for (TacFunction fn : program.functions()) {
            String hash = InMemoryGlobalTACStore.contentHash(fn);
            // R89: symbol still keyed on bare fn.name() (see
            // the InMemoryGlobalTACStore comment for the R89-2
            // plan to switch to fn.qualifiedName()).
            //
            // R407: the id of a definition is decided by ONE reader
            // (FunctionIds), so the id a definition gets here is the id
            // it gets in RAM.
            GlobalFunctionId id = FunctionIds.of(sourceFile, fn, ambiguous);
            IndexRow row = new IndexRow(hash, id.namespace(), id.symbol(),
                    tuFile.getFileName().toString(), data.length);
            appendIndexRow(row);
        }
        cachePut(tuFile, entry);
        catalog = null;
        return entry;
    }

    private synchronized int nextTUIndex() {
        int n = 0;
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(storeRoot, TU_PREFIX + "*")) {
            for (Path p : ds) {
                String name = p.getFileName().toString();
                String idx = name.substring(TU_PREFIX.length(), name.length() - TU_SUFFIX.length());
                try { n = Math.max(n, Integer.parseInt(idx) + 1); }
                catch (NumberFormatException ignored) { }
            }
        } catch (IOException ex) {
            throw new RuntimeException(ex);
        }
        return n;
    }

    @Override
    public Optional<TacFunction> function(GlobalFunctionId id) {
        IndexRow row = rowOf(id);
        if (row == null) return Optional.empty();
        TUCatalogEntry entry = cacheGet(row.resolveTuFile(storeRoot));
        if (entry == null) return Optional.empty();
        // R407: the identity is recomputed with the SAME rule the
        // registration used, so two classes in one file that define a
        // method of the same name are told apart.
        //
        // The FILE comes from the row, not from the entry: an artifact
        // that was read back from disk does not carry the source file it
        // was built from - the entry knows the name of its own file on
        // disk, and using that one made every reloaded definition
        // unreachable.
        String sourceFile = new GlobalFunctionId(row.namespace, row.symbol).fileName();
        if (sourceFile == null) return Optional.empty();
        Set<String> ambiguous = FunctionIds.ambiguousLeafNames(entry.program());
        for (TacFunction fn : entry.program().functions()) {
            if (FunctionIds.of(sourceFile, fn, ambiguous).equals(id)) {
                return Optional.of(fn);
            }
        }
        return Optional.empty();
    }

    /**
     * The index row that names the given definition.
     *
     * <p>The row carries the id of the definition it was written for, so
     * a file that holds two definitions of the same leaf name has two
     * rows - one for each id - and the lookup picks the one that
     * matches.</p>
     */
    private IndexRow rowOf(GlobalFunctionId id) {
        for (IndexRow r : index.values()) {
            if (r.namespace.equals(id.namespace()) && r.symbol.equals(id.symbol())) {
                return r;
            }
        }
        return null;
    }

    @Override
    public Optional<SourceMap> sourceMapOf(GlobalFunctionId id) {
        IndexRow row = rowOf(id);
        if (row == null) return Optional.empty();
        TUCatalogEntry entry = cacheGet(row.resolveTuFile(storeRoot));
        if (entry == null) return Optional.empty();
        return Optional.ofNullable(entry.program()).map(TacProgram::sourceMap);
    }

    @Override
    public Set<GlobalFunctionId> allFunctionIds() {
        // R614: a sorted set, not a HashSet. The iteration order of
        // this set decides the order the functions are analysed in and
        // therefore the order the findings come out in; a HashSet
        // makes every run produce a differently ordered report.
        java.util.Set<GlobalFunctionId> out = new java.util.TreeSet<>(
                java.util.Comparator.comparing(GlobalFunctionId::toString));
        for (IndexRow r : index.values()) {
            out.add(new GlobalFunctionId(r.namespace, r.symbol));
        }
        return Collections.unmodifiableSet(out);
    }

    @Override
    public List<TUCatalogEntry> allTUs() {
        // R404: the TU FILES are the truth about which translation units
        // the store holds.  The index is about functions, and a function
        // that several TUs share has ONE row for all of them - so a
        // translation unit whose every function is shared with another
        // one used to disappear from here, and with it the class
        // hierarchy and the file-scope facts it carries.
        //
        // The files are listed in their registration order (the names
        // carry the index), so the order does not depend on the file
        // system.
        List<TUCatalogEntry> out = new ArrayList<>();
        List<Path> files = new ArrayList<>();
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(storeRoot,
                TU_PREFIX + "*" + TU_SUFFIX)) {
            for (Path p : ds) {
                if (p.getFileName().toString().endsWith(TU_SUFFIX)) {
                    files.add(p);
                }
            }
        } catch (IOException ignored) {
            // A store that cannot be listed has no TUs to report.
        }
        files.sort(java.util.Comparator.comparing(
                p -> p.getFileName().toString()));
        for (Path p : files) {
            TUCatalogEntry e = cacheGet(p);
            if (e != null) out.add(e);
        }
        return out;
    }

    @Override
    public Map<GlobalFunctionId, Set<GlobalFunctionId>> callGraph() {
        GlobalTACStore inMemory = new InMemoryGlobalTACStore();
        for (TUCatalogEntry e : allTUs()) inMemory.register(e.program(), e.sourceFile());
        return inMemory.callGraph();
    }

    @Override
    public TUCatalog catalog() {
        if (catalog == null) {
            catalog = new TUCatalog();
            // R407: the id of a definition is decided by ONE reader
            // (FunctionIds), and the FILE it needs is the one the
            // registration used.  An entry that was read back from disk
            // does not carry it - it knows the name of its own file on
            // disk - so the file comes from the index row, which was
            // written with the identity the registration used.
            Map<String, String> fileByTu = new java.util.HashMap<>();
            for (IndexRow r : index.values()) {
                String file = new GlobalFunctionId(r.namespace, r.symbol).fileName();
                if (file != null) fileByTu.putIfAbsent(r.tuFileName, file);
            }
            for (TUCatalogEntry e : allTUs()) {
                String sourceFile = e.serializedPath() == null ? null
                        : fileByTu.get(e.serializedPath().getFileName().toString());
                if (sourceFile == null) {
                    // The index does not know this translation unit - the
                    // entry knows the name of its own file on disk, which
                    // is the best that is left.  The definitions are
                    // registered either way: a catalog that names no
                    // function is worse than one that names it wrongly.
                    sourceFile = e.sourceFile();
                }
                Set<String> ambiguous = FunctionIds.ambiguousLeafNames(e.program());
                for (TacFunction fn : e.program().functions()) {
                    catalog.register(e, FunctionIds.of(sourceFile, fn, ambiguous));
                }
            }
        }
        return catalog;
    }

    @Override
    public long diskBytes() { return totalDiskBytes; }

    @Override
    public void close() { tuCache.clear(); }

    private TUCatalogEntry cacheGet(Path file) {
        TUCatalogEntry cached = tuCache.get(file);
        if (cached != null) return cached;
        if (!Files.exists(file)) return null;
        try {
            byte[] data;
            try (var in = new DataInputStream(new BufferedInputStream(Files.newInputStream(file)))) {
                int len = in.readInt();
                data = new byte[len];
                in.readFully(data);
            }
            TacProgram program = InMemoryGlobalTACStore.deserialize(data);
            TUCatalogEntry entry = new TUCatalogEntry(
                    file.getFileName().toString(), program, file, data.length);
            cachePut(file, entry);
            return entry;
        } catch (IOException | ClassNotFoundException ex) {
            // A cache artifact this build cannot read is a miss, never a
            // fatal error: the artifact was written by an incompatible
            // build, or it was truncated by a crash.  Either way the
            // current run re-registers the translation unit, so the
            // scan must not die here.
            purgeUnreadable(file);
            return null;
        }
    }

    /**
     * Drop a cache artifact this build cannot read.
     *
     * <p>The artifact file and every index row that points at it are
     * removed, so the next run does not stumble over them again and the
     * store does not advertise functions it cannot load.  Nothing is
     * printed: the scan may run with {@code --quiet}, and a cache that
     * is rebuilt silently is the normal case after an upgrade.</p>
     */
    private synchronized void purgeUnreadable(Path file) {
        String name = file.getFileName().toString();
        long freed = 0;
        var it = index.entrySet().iterator();
        while (it.hasNext()) {
            IndexRow row = it.next().getValue();
            if (name.equals(row.tuFileName)) {
                freed += row.sizeBytes;
                it.remove();
            }
        }
        totalDiskBytes = Math.max(0, totalDiskBytes - freed);
        catalog = null;
        try {
            Files.deleteIfExists(file);
        } catch (IOException ignored) {
            // Best effort: the rows are gone, so the artifact is no
            // longer reachable through the index.
        }
        rewriteIndex();
    }

    /**
     * Rewrite the on-disk index from the in-memory view.
     *
     * <p>Written to a temporary file and moved into place, so a crash
     * halfway through cannot leave a half-written index behind.</p>
     */
    private synchronized void rewriteIndex() {
        Path idx = storeRoot.resolve(INDEX_FILENAME);
        Path tmp = storeRoot.resolve(INDEX_FILENAME + ".tmp");
        try (BufferedWriter w = Files.newBufferedWriter(tmp, StandardCharsets.UTF_8,
                java.nio.file.StandardOpenOption.CREATE,
                java.nio.file.StandardOpenOption.TRUNCATE_EXISTING)) {
            for (IndexRow row : index.values()) {
                w.write(row.serialize());
                w.newLine();
            }
            try {
                Files.move(tmp, idx,
                        java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            } catch (java.nio.file.AtomicMoveNotSupportedException am) {
                Files.move(tmp, idx,
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException ignored) {
            // The index is a cache too: if it cannot be rewritten the run
            // continues with the in-memory view.
        }
    }

    private void cachePut(Path file, TUCatalogEntry entry) {
        if (tuCache.size() >= tuCacheSize) {
            Path oldest = tuCache.keySet().iterator().next();
            tuCache.remove(oldest);
        }
        tuCache.put(file, entry);
    }

    private record IndexRow(String contentHash, String namespace, String symbol,
                           String tuFileName, long sizeBytes) {
        String serialize() {
            return contentHash + "|" + escape(namespace) + "|" + escape(symbol) + "|"
                    + tuFileName + "|" + sizeBytes;
        }
        Path resolveTuFile(Path root) { return root.resolve(tuFileName); }
        static IndexRow parse(String line) {
            try {
                String[] parts = line.split("\\|", -1);
                if (parts.length < 5) return null;
                return new IndexRow(parts[0], unescape(parts[1]), unescape(parts[2]),
                        parts[3], Long.parseLong(parts[4]));
            } catch (Exception e) { return null; }
        }
    }

    private static String escape(String s) {
        return s.replace("\\", "\\\\").replace("|", "\\|");
    }
    private static String unescape(String s) {
        return s.replace("\\|", "|").replace("\\\\", "\\");
    }
}
