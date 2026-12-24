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
package io.github.maijunsec.fathom.dfa.analyze.dataflow;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R460-19 (2026-08-12): per-function buffer-size summary.
 *
 * <p>Tracks the size of a buffer (var → known size)
 * so that out-of-bounds access checks can answer
 * "is this index provably within the buffer's
 * size?". Used by the future R460-20 array-bounds
 * analysis with PointsTo and the R460-22
 * OutOfBoundsChecker migration.</p>
 *
 * <h3>What it tracks</h3>
 *
 * <p>Each entry is a {@link Size} record that captures
 * the buffer's size in bytes. A var can have a known
 * size (e.g. {@code char buf[100]} → 100) or an
 * unknown size (default).</p>
 *
 * <h3>How size is computed</h3>
 *
 * <ul>
 *   <li>{@code Alloca target = alloca type[N]} → size
 *       = N * sizeof(type)</li>
 *   <li>{@code Call call = malloc(n)} → size = n
 *       (conservative; doesn't track realloc)</li>
 *   <li>{@code Call call = calloc(n, m)} → size = n * m</li>
 *   <li>Pointer aliasing: if {@code p = q} and q has a
 *       known size, p inherits the size</li>
 * </ul>
 *
 * <h3>Minimal scope (R460-19)</h3>
 *
 * <p>This is the foundation phase. Only Alloca is
 * computed in R460-19. The malloc/calloc and
 * pointer-aliasing propagation is R460-20+.</p>
 */
public class BufferSizeSummary {

    /** Buffer size in bytes. Unknown size is
     *  represented as a null/unknown value. */
    public static final class Size {
        public final long bytes;
        public final boolean known;
        public Size(long bytes, boolean known) {
            this.bytes = bytes;
            this.known = known;
        }
        public static Size unknown() {
            return new Size(0L, false);
        }
        public static Size known(long bytes) {
            return new Size(bytes, true);
        }
        @Override
        public String toString() {
            return known ? ("Size(" + bytes + ")") : "Size(?)";
        }
        @Override
        public boolean equals(Object o) {
            if (!(o instanceof Size s)) return false;
            return known == s.known && bytes == s.bytes;
        }
        @Override
        public int hashCode() {
            return Objects.hash(bytes, known);
        }
    }

    /** Per-function: var name → buffer size. */
    private final Map<String, Size> sizes = new LinkedHashMap<>();

    /**
     * R460-41 (2026-08-14): per-function var name →
     * array dimension sizes (outermost first). For
     * a multi-dim {@code int arr[3][5]}, dimSizes is
     * {@code [3, 5]}; for a flat {@code int buf[10]}
     * it's {@code [10]}. Empty list means the var
     * is not a known-shape array (e.g. Pointer
     * element type). Used by the multi-dim GEP
     * walker in {@code OobProductionChecker} to
     * bound each GEP index against its corresponding
     * dim size.
     */
    private final Map<String, java.util.List<Long>> dimSizes = new LinkedHashMap<>();

    public Size sizeOf(String varName) {
        return sizes.getOrDefault(varName, Size.unknown());
    }

    /** Record a buffer size for a var. Overwrites
     *  if already present. */
    public void record(String varName, Size size) {
        if (varName == null || size == null) return;
        sizes.put(varName, size);
    }

    /**
     * R460-41: record the per-dim sizes for an
     * array var. {@code dims} is outermost-first
     * (e.g. {@code [3, 5]} for {@code int arr[3][5]}).
     * If the Alloca element type is a Pointer (e.g.
     * {@code int *arr[5]}), dims is {@code [5]}
     * (only the outermost dim, since the inner
     * element size is platform-dependent).
     */
    public void recordDimSizes(String varName, java.util.List<Long> dims) {
        if (varName == null || dims == null || dims.isEmpty()) return;
        dimSizes.put(varName, java.util.List.copyOf(dims));
    }

    /**
     * R460-41: per-dim sizes for a var, or
     * empty list if the var is not a known-shape
     * array. Outer-first (e.g. {@code [3, 5]} for
     * {@code int arr[3][5]}).
     */
    public java.util.List<Long> dimSizesOf(String varName) {
        return dimSizes.getOrDefault(varName, java.util.List.of());
    }

    /** Read-only view of the size map. */
    public Map<String, Size> getSizes() {
        return java.util.Collections.unmodifiableMap(sizes);
    }

    @Override
    public String toString() {
        return "BufferSizeSummary" + sizes;
    }
}
