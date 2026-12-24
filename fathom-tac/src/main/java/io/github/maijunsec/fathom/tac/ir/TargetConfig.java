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
package io.github.maijunsec.fathom.tac.ir;

import java.util.Map;

/**
 * Target architecture configuration. Drives primitive-size resolution.
 *
 * <p>Defaults to x86-64 Linux sizes which match what most x86 / x86-64 / ARM64
 * builds use.</p>
 */
public final class TargetConfig {

    public enum Endianness { LITTLE, BIG }

    private final String name;
    private final Endianness endianness;
    private final int pointerSizeBytes;
    private final Map<TacType.PrimitiveKind, Integer> primitiveSizes;

    public TargetConfig(String name, Endianness endianness,
                        int pointerSizeBytes,
                        Map<TacType.PrimitiveKind, Integer> primitiveSizes) {
        this.name = name;
        this.endianness = endianness;
        this.pointerSizeBytes = pointerSizeBytes;
        this.primitiveSizes = Map.copyOf(primitiveSizes);
    }

    public String name()           { return name; }
    public Endianness endianness()  { return endianness; }
    public int pointerSizeBytes()  { return pointerSizeBytes; }

    /** Look up the size of {@code kind} on this target; 0 if unknown. */
    public int sizeOf(TacType.PrimitiveKind kind) {
        return primitiveSizes.getOrDefault(kind, 0);
    }

    @Override
    public String toString() {
        return "TargetConfig(" + name + ", endianness=" + endianness
                + ", ptr=" + pointerSizeBytes + "B)";
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof TargetConfig other
                && name.equals(other.name)
                && endianness == other.endianness
                && pointerSizeBytes == other.pointerSizeBytes
                && primitiveSizes.equals(other.primitiveSizes);
    }

    @Override
    public int hashCode() {
        return name.hashCode() ^ endianness.hashCode() ^ pointerSizeBytes;
    }

    /** X86-64 Linux defaults — 4-byte int, 8-byte long, etc. */
    public static final TargetConfig X86_64_LINUX = builder("x86_64-linux")
            .put(TacType.PrimitiveKind.BOOL, 1)
            .put(TacType.PrimitiveKind.CHAR, 1)
            .put(TacType.PrimitiveKind.SCHAR, 1)
            .put(TacType.PrimitiveKind.UCHAR, 1)
            .put(TacType.PrimitiveKind.SHORT, 2)
            .put(TacType.PrimitiveKind.USHORT, 2)
            .put(TacType.PrimitiveKind.INT, 4)
            .put(TacType.PrimitiveKind.UINT, 4)
            .put(TacType.PrimitiveKind.LONG, 8)
            .put(TacType.PrimitiveKind.ULONG, 8)
            .put(TacType.PrimitiveKind.LONGLONG, 8)
            .put(TacType.PrimitiveKind.ULONGLONG, 8)
            .put(TacType.PrimitiveKind.INT128, 16)
            .put(TacType.PrimitiveKind.FLOAT, 4)
            .put(TacType.PrimitiveKind.DOUBLE, 8)
            .put(TacType.PrimitiveKind.LONGDOUBLE, 16)
            .put(TacType.PrimitiveKind.FLOAT128, 16)
            .put(TacType.PrimitiveKind.WCHAR, 4)
            .put(TacType.PrimitiveKind.CHAR16, 2)
            .put(TacType.PrimitiveKind.CHAR32, 4)
            .put(TacType.PrimitiveKind.HALF, 2)
            .put(TacType.PrimitiveKind.BFLOAT16, 2)
            .build();

    public static Builder builder(String name) {
        return new Builder(name);
    }

    public static final class Builder {
        private final String name;
        private Endianness endianness = Endianness.LITTLE;
        private int pointerSizeBytes = 8;
        private final Map<TacType.PrimitiveKind, Integer> sizes = new java.util.HashMap<>();

        private Builder(String name) { this.name = name; }

        public Builder endianness(Endianness e) { this.endianness = e; return this; }
        public Builder pointerSize(int b) { this.pointerSizeBytes = b; return this; }
        public Builder put(TacType.PrimitiveKind k, int size) {
            sizes.put(k, size);
            return this;
        }
        public TargetConfig build() {
            return new TargetConfig(name, endianness, pointerSizeBytes, sizes);
        }
    }
}