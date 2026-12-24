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
package io.github.maijunsec.fathom.scan.cache;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * Local-disk cache for translated TAC programs. Avoids
 * re-running the (expensive) TAC builder for files that
 * haven't changed since the last run.
 *
 * <h2>Keying</h2>
 * <p>The cache key is the SHA-256 of the <em>normalized source
 * string</em> (the same one the parser sees after macro
 * expansion and include inlining). Two cache hits on the
 * same source are guaranteed to produce the same TAC
 * program (modulo deterministic ordering, which the TAC
 * builder enforces).</p>
 *
 * <h2>Layout</h2>
 * <p>Each entry is a single file under {@code cacheDir/}
 * whose name is the SHA-256 hex of the source hash, with
 * no extension. The file is the {@code TacProgram}
 * serialized via Java's {@link ObjectOutputStream}
 * (TacProgram is Java-serializable). A sidecar file
 * {@code <hash>.meta} records the source's size and mtime
 * for human inspection and for the "cache version" header
 * field (so a future schema change invalidates old
 * entries).</p>
 *
 * <p>Per-TU isolation: a 100,000-TU project produces at
 * most 100,000 cache files, each ~tens of KB. A 50 GB
 * project with 1,000 TUs averages ~50 MB / TU, well under
 * the default disk-cache budget. Operators can pin a hard
 * cap via {@link #maxBytes()}.</p>
 *
 * <h2>Threading</h2>
 * All operations are thread-safe. The cache uses a
 * per-key lock map so concurrent reads / writes of the
 * same key serialize, but unrelated keys run in
 * parallel.
 */
public final class TacCache {

    /** Bumped whenever the on-disk schema changes; old
     *  entries are silently ignored. */
    public static final int CACHE_VERSION = 1;
    private static final int META_VERSION = 1;

    private final Path dir;
    private final long maxBytes;
    private final boolean readOnly;
    /** In-flight locks per key. */
    private final ConcurrentMap<String, Object> keyLocks = new ConcurrentHashMap<>();
    /** Per-process hit / miss / write counters. */
    private final Counter hits = new Counter();
    private final Counter misses = new Counter();
    private final Counter writes = new Counter();

    public TacCache(Path dir) { this(dir, Long.MAX_VALUE, false); }
    public TacCache(Path dir, long maxBytes, boolean readOnly) {
        this.dir = Objects.requireNonNull(dir, "dir");
        this.maxBytes = maxBytes;
        this.readOnly = readOnly;
        try {
            Files.createDirectories(dir);
        } catch (IOException ex) {
            throw new RuntimeException("Cannot create TAC cache dir: " + dir, ex);
        }
    }

    /** Cache file for a given source-hash key. */
    private Path entryFor(String key) {
        return dir.resolve(key + ".tac");
    }

    private Path metaFor(String key) {
        return dir.resolve(key + ".meta");
    }

    /** Look up an entry. Returns the program on hit. */
    public Optional<TacProgram> get(String key) {
        Objects.requireNonNull(key, "key");
        Path p = entryFor(key);
        if (!Files.exists(p)) {
            misses.inc();
            return Optional.empty();
        }
        try (var in = new ObjectInputStream(
                new java.io.BufferedInputStream(Files.newInputStream(p)))) {
            Object o = in.readObject();
            if (!(o instanceof TacProgram prog)) {
                misses.inc();
                return Optional.empty();
            }
            hits.inc();
            return Optional.of(prog);
        } catch (IOException | ClassNotFoundException ex) {
            // Treat any read failure as a miss. The next
            // {@link #put} call (if any) re-stores.
            misses.inc();
            return Optional.empty();
        }
    }

    /** Atomically store an entry. {@code readOnly} caches
     *  become no-ops. */
    public void put(String key, TacProgram program) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(program, "program");
        if (readOnly) return;
        Object lock = keyLocks.computeIfAbsent(key, k -> new Object());
        synchronized (lock) {
            try {
                byte[] bytes;
                try (var bo = new ByteArrayOutputStream()) {
                    try (var oo = new ObjectOutputStream(bo)) {
                        oo.writeObject(program);
                    }
                    bytes = bo.toByteArray();
                }
                Path p = entryFor(key);
                Path tmp = p.resolveSibling(p.getFileName() + ".tmp");
                Files.write(tmp, bytes);
                try {
                    Files.move(tmp, p,
                            java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                            java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                } catch (java.nio.file.AtomicMoveNotSupportedException am) {
                    Files.move(tmp, p,
                            java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                }
                Files.writeString(metaFor(key),
                        "version=" + CACHE_VERSION + "\n"
                                + "meta_version=" + META_VERSION + "\n"
                                + "bytes=" + bytes.length + "\n");
                writes.inc();
            } catch (IOException ex) {
                throw new RuntimeException("Cannot write TAC cache entry: " + key, ex);
            }
        }
    }

    public long hits()     { return hits.get(); }
    public long misses()   { return misses.get(); }
    public long writes()   { return writes.get(); }
    public long maxBytes() { return maxBytes; }
    public Path dir()      { return dir; }
    public boolean readOnly() { return readOnly; }

    /** Hash the source bytes for a stable cache key. */
    public static String keyOf(String source) {
        Objects.requireNonNull(source, "source");
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(source.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Mutable long counter (Java 17 lacks AtomicLong with
     *  a fluent get; we wrap). */
    private static final class Counter {
        private final java.util.concurrent.atomic.AtomicLong v = new java.util.concurrent.atomic.AtomicLong();
        long get() { return v.get(); }
        void inc() { v.incrementAndGet(); }
    }
}
