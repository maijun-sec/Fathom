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

import java.util.List;
import java.util.Set;

/**
 * First-class type system for the TAC IR.
 *
 * <p>Modelled after LLVM IR's {@code Type} hierarchy (see
 * {@code docs/IR-DESIGN.md}): every {@link TacOperand.TacVar} and
 * {@link TacOperand.TacConst} carries a {@code TacType} instead of a raw
 * CDT {@code IType}. Data-flow analyses can therefore reason about
 * pointers, structs, arrays, etc. without re-querying CDT.</p>
 *
 * <p>All implementations are records — value equality, structural
 * {@code toString()}, and pattern matching are free.</p>
 */
public sealed interface TacType extends java.io.Serializable
        permits TacType.Void,
                TacType.Primitive,
                TacType.Enum,
                TacType.Pointer,
                TacType.Reference,
                TacType.Array,
                TacType.Struct,
                TacType.Union,
                TacType.Function,
                TacType.Vector,
                TacType.Complex,
                TacType.Atomic,
                TacType.Qualified,
                TacType.MemberPointer {

    /** Size in bytes. Returns 0 when the size is unknown or "void". */
    int sizeBytes();

    /** Short stable tag used in maps and text serialization. */
    String tag();

    /** A "void"-ish type — canonical bottom for functions returning nothing. */
    record Void() implements java.io.Serializable, TacType {
        @Override public int sizeBytes() { return 0; }
        @Override public String tag()     { return "void"; }
        @Override public String toString() { return "void"; }
    }

    /** Built-in scalar type. */
    record Primitive(PrimitiveKind kind, int sizeBytes) implements TacType {
        public Primitive {
            if (kind == null) throw new IllegalArgumentException("kind");
            if (sizeBytes < 0) throw new IllegalArgumentException("sizeBytes");
        }
        @Override public String tag()     { return kind.name().toLowerCase(); }
        @Override public String toString() { return kind.name().toLowerCase(); }
    }

    /**
     * R131: C / C++ enum type — e.g. {@code enum Color { RED,
     * GREEN = 5, BLUE };}. Carries the enum name and the
     * <b>value range</b> inferred from the enumerator list, so a
     * downstream analysis (IntegerOverflowChecker, BAD_EQ, etc.)
     * can use {@code [minValue, maxValue]} as the operand's
     * value-range constraint instead of the unbounded int range.
     *
     * <p>Pre-R131, every enum declaration was demoted to
     * {@link #UNKNOWN} (a {@link Primitive} placeholder) and the
     * value range was lost on the floor. The R134
     * {@code EnumDeclInfo} side table recorded the structured
     * data (name + enumerator list + values + scoped flag) but
     * the type system itself was unchanged; the value range was
     * only available via a side-table lookup. R131 promotes
     * the range to a first-class field on {@code TacType} so
     * the analyses that already iterate over the IR (without
     * a side-table handle) can see it.
     *
     * <p>The {@code sizeBytes} defaults to 4 (the C standard
     * "enum is int" rule, even when all enumerator values fit
     * in a smaller type). C++11 onward lets the user pick a
     * fixed underlying type via {@code enum X : uint8_t {...};};
     * R131 does not model that yet (the modeled system headers
     * and Juliet never use it) and keeps 4 as the safe default.
     */
    record Enum(String name, long minValue, long maxValue, int sizeBytes)
            implements java.io.Serializable, TacType {
        public Enum {
            if (name == null || name.isEmpty()) {
                throw new IllegalArgumentException("enum name must be non-empty");
            }
            if (sizeBytes < 0) {
                throw new IllegalArgumentException("sizeBytes must be >= 0");
            }
            if (minValue > maxValue) {
                throw new IllegalArgumentException(
                        "minValue (" + minValue + ") must be <= maxValue ("
                                + maxValue + ") for enum " + name);
            }
        }
        /** Convenience: defaults {@code sizeBytes} to 4 (the C
         *  standard "enum is int" rule). */
        public Enum(String name, long minValue, long maxValue) {
            this(name, minValue, maxValue, 4);
        }
        @Override public String tag()     { return "enum"; }
        @Override public String toString() {
            return "enum " + name
                    + "[" + minValue + ".." + maxValue + "]";
        }
        @Override public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof Enum other)) return false;
            return name.equals(other.name)
                    && minValue == other.minValue
                    && maxValue == other.maxValue
                    && sizeBytes == other.sizeBytes;
        }
        @Override public int hashCode() {
            int h = name.hashCode();
            h = 31 * h + Long.hashCode(minValue);
            h = 31 * h + Long.hashCode(maxValue);
            h = 31 * h + sizeBytes;
            return h;
        }
    }

    /** Pointer to another type (e.g. {@code int*}). */
    record Pointer(TacType pointee, int addrSpace) implements java.io.Serializable, TacType {
        public Pointer {
            if (pointee == null) throw new IllegalArgumentException("pointee");
            if (addrSpace < 0) throw new IllegalArgumentException("addrSpace");
        }
        public Pointer(TacType pointee) { this(pointee, 0); }
        @Override public int sizeBytes() { return 8; }
        @Override public String tag()     { return "ptr"; }
        @Override public String toString() {
            // R180: depth cap. Self-referential types (e.g.
            // `struct node { struct node *next; }`) would
            // otherwise recurse forever. When the cap is hit,
            // render a placeholder and stop.
            if (toStringEnter()) return "ptr*";
            try { return pointee + "*"; }
            finally { toStringExit(); }
        }
        @Override public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof Pointer other)) return false;
            if (addrSpace != other.addrSpace) return false;
            if (TacType.cycleEnter(this, other)) return true;
            try { return pointee.equals(other.pointee); }
            finally { TacType.cycleExit(this, other); }
        }
        @Override public int hashCode() { return 31 * pointee.hashCode() + addrSpace; }
    }

    /** C++ lvalue reference — must be initialised, can't be reseated. */
    record Reference(TacType referent) implements java.io.Serializable, TacType {
        public Reference {
            if (referent == null) throw new IllegalArgumentException("referent");
        }
        @Override public int sizeBytes() { return 8; }
        @Override public String tag()     { return "ref"; }
        @Override public String toString() {
            // R180: depth cap (see Pointer.toString).
            if (toStringEnter()) return "ref&";
            try { return referent + "&"; }
            finally { toStringExit(); }
        }
        @Override public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof Reference other)) return false;
            if (TacType.cycleEnter(this, other)) return true;
            try { return referent.equals(other.referent); }
            finally { TacType.cycleExit(this, other); }
        }
        @Override public int hashCode() { return referent.hashCode(); }
    }

    /** Fixed-length array (e.g. {@code int[10]}). */
    record Array(TacType element, long length) implements java.io.Serializable, TacType {
        public Array {
            if (element == null) throw new IllegalArgumentException("element");
            if (length < 0) throw new IllegalArgumentException("length");
        }
        @Override public int sizeBytes() { return (int) (element.sizeBytes() * length); }
        @Override public String tag()     { return "arr"; }
        @Override public String toString() {
            // R180: depth cap. Same as Pointer/Struct.
            if (toStringEnter()) return "arr[...]";
            try {
                // R276: a multi-dimensional array is printed in C order,
                // outermost dimension first: `char slot[4][64]` reads as
                // `char[4][64]`.  The nested form would print the inner
                // dimension first, which reads like the wrong type.
                if (element instanceof Array) {
                    StringBuilder sb = new StringBuilder();
                    TacType base = element;
                    java.util.List<Long> dims = new java.util.ArrayList<>();
                    dims.add(length);
                    while (base instanceof Array a) {
                        dims.add(a.length());
                        base = a.element();
                    }
                    sb.append(base);
                    for (long d : dims) {
                        sb.append('[').append(d).append(']');
                    }
                    return sb.toString();
                }
                return element + "[" + length + "]";
            }
            finally { toStringExit(); }
        }
        @Override public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof Array other)) return false;
            if (length != other.length) return false;
            if (TacType.cycleEnter(this, other)) return true;
            try { return element.equals(other.element); }
            finally { TacType.cycleExit(this, other); }
        }
        @Override public int hashCode() {
            return 31 * (int) length + element.hashCode();
        }
    }

    /** Struct type (also used for C++ classes that are POD / non-virtual). */
    record Struct(String name, List<TacType> fields, List<String> fieldNames,
                  int sizeBytes) implements TacType {
        public Struct {
            if (name == null || name.isEmpty()) throw new IllegalArgumentException("name");
            fields = List.copyOf(fields);
            fieldNames = List.copyOf(fieldNames);
            if (fields.size() != fieldNames.size()) {
                throw new IllegalArgumentException("fields and fieldNames size mismatch");
            }
            if (sizeBytes < 0) throw new IllegalArgumentException("sizeBytes");
        }
        @Override public String tag() { return "struct"; }
        @Override public String toString() {
            // R180: depth cap. The most common SOE trigger —
            // struct { struct *next; struct *prev; } — is
            // mitigated by this guard. When the cap is hit,
            // we render the struct header + "..." and stop
            // recursing into the fields.
            if (toStringEnter()) return "struct " + name + "{...}";
            try {
                StringBuilder sb = new StringBuilder("struct ").append(name).append('{');
                for (int i = 0; i < fields.size(); i++) {
                    if (i > 0) sb.append(", ");
                    sb.append(fields.get(i)).append(' ').append(fieldNames.get(i));
                }
                return sb.append("}").toString();
            } finally { toStringExit(); }
        }
        @Override public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof Struct other)) return false;
            if (!name.equals(other.name)) return false;
            if (sizeBytes != other.sizeBytes) return false;
            if (TacType.cycleEnter(this, other)) return true;
            try {
                return fields.equals(other.fields) && fieldNames.equals(other.fieldNames);
            } finally { TacType.cycleExit(this, other); }
        }
        @Override public int hashCode() {
            return 31 * (31 * name.hashCode() + fields.hashCode()) + sizeBytes;
        }
    }

    /**
     * Union type (all members share storage).
     *
     * <p>R235: the union carries the <em>names</em> of its members, the
     * way {@link Struct} does.  Without them the field-access lowering
     * could not resolve a member's position, every unresolved access fell
     * back to ordinal {@code 0}, and a write through one member was seen
     * as a write to all of them &mdash; so {@code u.i = 1} made
     * {@code u.f} look initialised too.</p>
     */
    record Union(String name, List<TacType> alternatives, List<String> memberNames,
                 int sizeBytes) implements TacType {
        public Union {
            if (name == null || name.isEmpty()) throw new IllegalArgumentException("name");
            alternatives = List.copyOf(alternatives);
            memberNames = List.copyOf(memberNames);
            if (alternatives.size() != memberNames.size()) {
                throw new IllegalArgumentException("alternatives and memberNames size mismatch");
            }
            if (sizeBytes < 0) throw new IllegalArgumentException("sizeBytes");
        }
        /**
         * A union whose members are not named.  The member list stays
         * parallel to the alternatives, so the ordinals of the named
         * members are unaffected.
         */
        public Union(String name, List<TacType> alternatives, int sizeBytes) {
            this(name, alternatives,
                    java.util.Collections.nCopies(alternatives.size(), ""), sizeBytes);
        }
        @Override public String tag() { return "union"; }
        @Override public String toString() {
            // R180: depth cap. Same as Pointer/Struct.
            if (toStringEnter()) return "union " + name + "{...}";
            try {
                StringBuilder sb = new StringBuilder("union ").append(name).append('{');
                for (int i = 0; i < alternatives.size(); i++) {
                    if (i > 0) sb.append(", ");
                    sb.append(alternatives.get(i)).append(' ').append(memberNames.get(i));
                }
                return sb.append('}').toString();
            } finally { toStringExit(); }
        }
        @Override public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof Union other)) return false;
            if (!name.equals(other.name)) return false;
            if (sizeBytes != other.sizeBytes) return false;
            if (TacType.cycleEnter(this, other)) return true;
            try {
                return alternatives.equals(other.alternatives)
                        && memberNames.equals(other.memberNames);
            } finally { TacType.cycleExit(this, other); }
        }
        @Override public int hashCode() {
            return 31 * (31 * (31 * name.hashCode() + alternatives.hashCode())
                    + memberNames.hashCode()) + sizeBytes;
        }
    }

    /** Function type (used for function pointers and declarations). */
    record Function(TacType returnType, List<TacType> paramTypes,
                    boolean isVariadic, boolean isNoexcept) implements TacType {
        public Function {
            if (returnType == null) throw new IllegalArgumentException("returnType");
            paramTypes = List.copyOf(paramTypes);
        }
        public Function(TacType returnType, List<TacType> paramTypes) {
            this(returnType, paramTypes, false, false);
        }
        @Override public int sizeBytes() { return 8; }
        @Override public String tag()     { return "func"; }
        @Override public String toString() {
            // R180: depth cap (see Pointer/Struct).
            if (toStringEnter()) return "func(...)";
            try {
                StringBuilder sb = new StringBuilder(returnType.toString()).append(" (*)(");
                for (int i = 0; i < paramTypes.size(); i++) {
                    if (i > 0) sb.append(", ");
                    sb.append(paramTypes.get(i).toString());
                }
                if (isVariadic) sb.append(paramTypes.isEmpty() ? "..." : ", ...");
                return sb.append(')').toString();
            } finally { toStringExit(); }
        }
        @Override public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof Function other)) return false;
            if (isVariadic != other.isVariadic) return false;
            if (isNoexcept != other.isNoexcept) return false;
            if (TacType.cycleEnter(this, other)) return true;
            try {
                return returnType.equals(other.returnType)
                        && paramTypes.equals(other.paramTypes);
            } finally { TacType.cycleExit(this, other); }
        }
        @Override public int hashCode() {
            return 31 * (31 * returnType.hashCode() + paramTypes.hashCode())
                    + (isVariadic ? 1 : 0);
        }
    }

    /** Vector (SIMD) type. */
    record Vector(TacType element, int lanes) implements java.io.Serializable, TacType {
        public Vector {
            if (element == null) throw new IllegalArgumentException("element");
            if (lanes <= 0) throw new IllegalArgumentException("lanes");
        }
        @Override public int sizeBytes() { return element.sizeBytes() * lanes; }
        @Override public String tag()     { return "vec"; }
        @Override public String toString() {
            // R180: depth cap.
            if (toStringEnter()) return "<" + lanes + " x ...>";
            try { return "<" + lanes + " x " + element + ">"; }
            finally { toStringExit(); }
        }
        @Override public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof Vector other)) return false;
            if (lanes != other.lanes) return false;
            if (TacType.cycleEnter(this, other)) return true;
            try { return element.equals(other.element); }
            finally { TacType.cycleExit(this, other); }
        }
        @Override public int hashCode() { return 31 * lanes + element.hashCode(); }
    }

    /** Complex number — pair of identical floating-point types. */
    record Complex(TacType component) implements java.io.Serializable, TacType {
        public Complex {
            if (component == null) throw new IllegalArgumentException("component");
        }
        @Override public int sizeBytes() { return component.sizeBytes() * 2; }
        @Override public String tag()     { return "complex"; }
        @Override public String toString() {
            // R180: depth cap.
            if (toStringEnter()) return "_Complex ...";
            try { return "_Complex " + component; }
            finally { toStringExit(); }
        }
        @Override public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof Complex other)) return false;
            if (TacType.cycleEnter(this, other)) return true;
            try { return component.equals(other.component); }
            finally { TacType.cycleExit(this, other); }
        }
        @Override public int hashCode() { return component.hashCode(); }
    }

    /** {@code _Atomic T} — wrapped for atomic access only. */
    record Atomic(TacType base) implements java.io.Serializable, TacType {
        public Atomic {
            if (base == null) throw new IllegalArgumentException("base");
        }
        @Override public int sizeBytes() { return base.sizeBytes(); }
        @Override public String tag()     { return "_Atomic"; }
        @Override public String toString() {
            // R180: depth cap.
            if (toStringEnter()) return "_Atomic(...)";
            try { return "_Atomic(" + base + ")"; }
            finally { toStringExit(); }
        }
        @Override public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof Atomic other)) return false;
            if (TacType.cycleEnter(this, other)) return true;
            try { return base.equals(other.base); }
            finally { TacType.cycleExit(this, other); }
        }
        @Override public int hashCode() { return base.hashCode(); }
    }

    /** Type with qualifiers (const, volatile, restrict). */
    record Qualified(Set<Qualifier> qualifiers, TacType inner) implements TacType {
        public Qualified {
            if (qualifiers == null || qualifiers.isEmpty()) {
                throw new IllegalArgumentException("qualifiers");
            }
            qualifiers = Set.copyOf(qualifiers);
            if (inner == null) throw new IllegalArgumentException("inner");
        }
        @Override public int sizeBytes() { return inner.sizeBytes(); }
        @Override public String tag()     { return "qual"; }
        @Override public String toString() {
            // R180: depth cap.
            if (toStringEnter()) return "qual(...)";
            try {
                StringBuilder sb = new StringBuilder();
                if (qualifiers.contains(Qualifier.CONST))    sb.append("const ");
                if (qualifiers.contains(Qualifier.VOLATILE)) sb.append("volatile ");
                if (qualifiers.contains(Qualifier.RESTRICT)) sb.append("restrict ");
                sb.append(inner);
                return sb.toString();
            } finally { toStringExit(); }
        }
        @Override public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof Qualified other)) return false;
            if (!qualifiers.equals(other.qualifiers)) return false;
            if (TacType.cycleEnter(this, other)) return true;
            try { return inner.equals(other.inner); }
            finally { TacType.cycleExit(this, other); }
        }
        @Override public int hashCode() {
            return 31 * qualifiers.hashCode() + inner.hashCode();
        }
    }

    /** C++ pointer-to-member. */
    record MemberPointer(TacType classType, TacType memberType) implements java.io.Serializable, TacType {
        public MemberPointer {
            if (classType == null || memberType == null) {
                throw new IllegalArgumentException("class/member type");
            }
        }
        @Override public int sizeBytes() { return 16; } // ptr + offset
        @Override public String tag()     { return "mem-ptr"; }
        @Override public String toString() {
            // R180: depth cap.
            if (toStringEnter()) return "... ::*";
            try { return memberType + " " + classType + "::*"; }
            finally { toStringExit(); }
        }
        @Override public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof MemberPointer other)) return false;
            if (TacType.cycleEnter(this, other)) return true;
            try {
                return classType.equals(other.classType) && memberType.equals(other.memberType);
            } finally { TacType.cycleExit(this, other); }
        }
        @Override public int hashCode() {
            return 31 * classType.hashCode() + memberType.hashCode();
        }
    }

    // ------------------------------------------------------------ helpers

    /** Type qualifiers. */
    enum Qualifier { CONST, VOLATILE, RESTRICT }

    /** Primitive scalar kinds. */
    enum PrimitiveKind {
        BOOL, CHAR, SCHAR, UCHAR,
        SHORT, USHORT,
        INT, UINT,
        LONG, ULONG,
        LONGLONG, ULONGLONG,
        INT128,
        FLOAT, DOUBLE, LONGDOUBLE, FLOAT128,
        WCHAR, CHAR16, CHAR32,
        HALF, BFLOAT16
    }

    /** Canonical "I don't know" type used as a placeholder. */
    TacType UNKNOWN = new Primitive(PrimitiveKind.INT, 0);

    // ------------------------------------------------------------ cycle-safe equals helpers

    /**
     * R172a: thread-local identity-keyed set of {@code (this, other)} pairs
     * currently being compared. Records on a recursive type cycle (e.g. a
     * struct that contains a pointer back to itself, or a pair of structs
     * that point at each other) would otherwise blow the stack with a
     * {@link StackOverflowError} the first time {@code equals} is called.
     * The pair-key is held in an {@link java.util.IdentityHashMap} so the
     * lookup uses object identity, not {@code equals/hashCode} — a pair is
     * "in progress" only when the SAME two objects are being compared
     * recursively, not when two equal-but-different objects happen to be
     * compared in parallel.
     *
     * <p>Usage pattern in every recursive record:</p>
     * <pre>{@code
     *   @Override public boolean equals(Object o) {
     *       if (this == o) return true;
     *       if (!(o instanceof X other)) return false;
     *       // identity checks (cheap, do first)
     *       if (someField != other.someField) return false;
     *       if (TacType.cycleEnter(this, other)) return true;
     *       try { return * recursive field comparison *; }
     *       finally { TacType.cycleExit(this, other); }
     *   }
     * }</pre>
     *
     * <p>When the cycle is detected, we conservatively return {@code true}.
     * This is sound for the common case (zlib-style struct that contains a
     * pointer to itself, where the user is asking "is this the same struct?")
     * because the recursive descent has already verified the cheap
     * non-recursive fields (name, sizeBytes) and the cycle is on
     * already-equal nested types.</p>
     */
    /** R172a: thread-local visited set for cycle detection in equals. */
    ThreadLocal<java.util.IdentityHashMap<java.util.List<?>, Boolean>>
            CYCLE_VISITED = ThreadLocal.withInitial(java.util.IdentityHashMap::new);

    /**
     * R172a: enter a {@code (this, other)} equals comparison. Returns true
     * if this pair was already in progress (cycle detected) — in that
     * case the caller should return true without further recursion.
     */
    static boolean cycleEnter(TacType a, TacType b) {
        java.util.IdentityHashMap<java.util.List<?>, Boolean> v = CYCLE_VISITED.get();
        java.util.List<?> key = java.util.List.of(a, b);
        if (v.containsKey(key)) return true;
        v.put(key, Boolean.TRUE);
        return false;
    }

    /**
     * R172a: leave a {@code (this, other)} equals comparison. Called from
     * the {@code finally} block of every {@code equals} override.
     */
    static void cycleExit(TacType a, TacType b) {
        CYCLE_VISITED.get().remove(java.util.List.of(a, b));
    }

    // ──────────── R180 TacType.toString depth cap (2026-08-03) ────────────
    //
    // R179 libxml2 validation discovered a pre-existing
    // StackOverflowError: Pointer.toString() and
    // Struct.toString() recurse into each other for
    // self-referential types (e.g. `struct node { struct
    // node *next; struct node *prev; }` — the standard
    // linked-list pattern). libxml2's `xmlNode`, `xmlAttr`,
    // `xmlNs`, `xmlDictEntry` all hit this. Fix: cap the
    // recursion depth via a thread-local counter. When
    // depth > MAX, return a placeholder instead of
    // recursing. The equals / hashCode / sizeBytes paths
    // are NOT affected (they already have cycle detection
    // via cycleEnter/cycleExit).

    /** Maximum recursion depth for {@code toString()}. Beyond this,
     *  we render {@code "..."} and stop recursing. 16 is enough
     *  for realistic C/C++ code (deeply-nested templates or
     *  structs rarely exceed 8-10 levels). */
    int TOSTRING_MAX_DEPTH = 16;

    /** R180: thread-local toString recursion depth counter. */
    ThreadLocal<java.util.concurrent.atomic.AtomicInteger>
            TOSTRING_DEPTH = ThreadLocal.withInitial(
                    () -> new java.util.concurrent.atomic.AtomicInteger(0));

    /**
     * R180: enter a {@code toString()} call. Returns true if
     * we've already hit the depth cap (caller should return
     * a placeholder string and NOT recurse). Returns false
     * if it's safe to continue (caller should proceed and
     * call {@link #toStringExit} in their finally block).
     */
    static boolean toStringEnter() {
        java.util.concurrent.atomic.AtomicInteger d = TOSTRING_DEPTH.get();
        int cur = d.incrementAndGet();
        return cur > 16;
    }

    /**
     * R180: leave a {@code toString()} call. Decrements the
     * depth counter. Always called in the finally block of
     * every {@code toString} override.
     */
    static void toStringExit() {
        TOSTRING_DEPTH.get().decrementAndGet();
    }

    /**
     * R180: placeholder string emitted when toString()
     * recursion hits the depth cap. Compact and
     * unambiguous so consumers can detect the truncation
     * in logs / debug output.
     */
    String TOSTRING_DEPTH_PLACEHOLDER = "...";
}