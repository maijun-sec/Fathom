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

import java.io.Serializable;

/**
 * Operand of a TAC instruction.
 *
 * <p>Either a {@link TacVar SSA variable} (the LHS of any assignment) or a
 * {@link TacConst constant literal / address constant}.</p>
 *
 * <p>Instances are immutable; equality and hashing use the {@code name} +
 * {@code version} for variables and the boxed value for constants.</p>
 */
public sealed interface TacOperand extends java.io.Serializable permits TacOperand.TacVar, TacOperand.TacConst {

    /** The TAC type of this operand. May be {@code null} when unknown. */
    TacType type();

    /**
     * R607: the payload of an address-of constant.
     *
     * <p>Before R607 the address of a named object was lowered to a
     * <em>string literal</em> ({@code TacConst("&data")}). That made
     * the address indistinguishable from a genuine string constant and
     * forced every downstream analysis to re-parse the {@code "&"}
     * prefix by hand (eight separate string-matching sites in
     * {@code fathom-dfa}). It also lost the object entirely for
     * non-identifier lvalues: {@code &s.field} and {@code &arr[3]}
     * both degraded to the useless literal {@code "&?"}.</p>
     *
     * <p>An {@code AddressOf} names the storage it designates:</p>
     * <ul>
     *   <li>{@code baseName} — the root C identifier of the lvalue
     *       ({@code "data"} for {@code &data}, {@code &data[3]} and
     *       {@code &data.field}); {@code ""} when the address does not
     *       designate a named object.</li>
     *   <li>{@code memberPath} — the path from the root object to the
     *       designated member: {@code ""} for the object itself,
     *       {@code ".field"} for {@code &obj.field}, {@code "[3]"} for
     *       {@code &arr[3]}.</li>
     * </ul>
     *
     * <p>Instances are immutable and compare structurally.</p>
     */
    record AddressOf(String baseName, String memberPath) implements java.io.Serializable {
        public AddressOf {
            baseName = baseName == null ? "" : baseName;
            memberPath = memberPath == null ? "" : memberPath;
        }

        /** True when this address designates a named object. */
        public boolean designatesNamedObject() { return !baseName.isEmpty(); }

        /**
         * The <em>designated variable</em> — the name a downstream
         * analysis should treat as written when the pointer is
         * dereferenced.
         *
         * <p>Deliberately asymmetric:</p>
         * <ul>
         *   <li>an array element ({@code &arr[3]}) designates the
         *       <em>array</em> ({@code "arr"}), because the buffer is
         *       the unit the array analyses reason about;</li>
         *   <li>a struct field ({@code &obj.f}) designates the
         *       <em>field</em> ({@code "obj.f"}), not the whole struct.
         *       Resolving it to {@code "obj"} would taint every field
         *       of the struct and manufacture false positives; the
         *       qualified name matches no plain variable, so the
         *       behaviour stays conservative until field-level taint
         *       tracking exists.</li>
         * </ul>
         */
        public String designatedVariable() {
            if (memberPath.startsWith(".")) return baseName + memberPath;
            return baseName;
        }

        /** Rendered form used by {@link TacConst#toString()}. */
        public String render() { return "&" + baseName + memberPath; }

        @Override
        public String toString() { return render(); }
    }

    /**
     * SSA variable: a name with a monotonically increasing version number.
     * Two {@code TacVar}s are equal iff both name and version match.
     *
     * <p>R6.M1: optionally carries a non-negative {@code globalVersion}
     * assigned by {@code GlobalSsaNumbering} for cross-TU equivalence.
     * The default is {@code -1} (not globally numbered). When either
     * side of an equality check has {@code globalVersion < 0}, the
     * comparison falls back to {@code name + version} for backward
     * compatibility with existing call-sites that pre-date R6.</p>
     */
    record TacVar(String name, int version, TacType type, int globalVersion) implements TacOperand {
        public TacVar {
            if (name == null || name.isEmpty()) {
                throw new IllegalArgumentException("TacVar name must be non-empty");
            }
            if (version < 0) {
                throw new IllegalArgumentException("TacVar version must be non-negative");
            }
            // globalVersion: -1 sentinel = not globally numbered (backward-compat default)
        }

        /** Backward-compat 3-arg constructor: {@code globalVersion = -1}. */
        public TacVar(String name, int version, TacType type) {
            this(name, version, type, -1);
        }

        /** True iff this var has been assigned a global SSA version. */
        public boolean isGloballyNumbered() { return globalVersion >= 0; }

        /** Pretty-print: {@code name_version} (or {@code name_version@gN}
         *  when globally numbered). */
        @Override
        public String toString() {
            if (globalVersion < 0) return name + "_" + version;
            return name + "_" + version + "@g" + globalVersion;
        }

        @Override
        public boolean equals(Object o) {
            if (!(o instanceof TacVar other)) return false;
            // Backward-compat: if either side lacks a global version,
            // fall back to the original name+version+type comparison.
            if (this.globalVersion < 0 || other.globalVersion < 0) {
                return this.name.equals(other.name)
                        && this.version == other.version
                        && java.util.Objects.equals(this.type, other.type);
            }
            // Both globally numbered: include globalVersion in equality
            return this.name.equals(other.name)
                    && this.version == other.version
                    && this.globalVersion == other.globalVersion
                    && java.util.Objects.equals(this.type, other.type);
        }

        @Override
        public int hashCode() {
            int h = name.hashCode();
            h = 31 * h + version;
            if (globalVersion >= 0) h = 31 * h + globalVersion;
            h = 31 * h + java.util.Objects.hashCode(type);
            return h;
        }
    }

    /**
     * Constant value. {@code value} is a boxed primitive, a {@link String},
     * an {@link AddressOf} (R607: the address of a named object), or a
     * sentinel such as {@link #NULL} for the {@code nullptr} / {@code NULL}
     * constant. Two {@code TacConst}s are equal iff both value and type match;
     * we treat {@code Double.NaN} as equal to itself for the benefit of
     * downstream data-flow analyses.
     *
     * <p>R330 adds a third component: {@code pointeeSizeBytes} says
     * whether this constant is the size of a <b>pointer</b> type, and how
     * big the data behind that pointer is.  {@code sizeof(p)} and
     * {@code sizeof(*p)} are two different constants by value only when
     * the element is bigger than a byte, and the front end folds both into
     * a plain number - so the fact that one of them was taken on a
     * POINTER is lost, and the analysis cannot rebuild it.  The front end
     * records it here.</p>
     *
     * <p>The equality of a constant deliberately ignores this component,
     * exactly as it ignores the type: a constant is a value, and the
     * constant-folding and the data-flow analyses compare values.</p>
     */
    record TacConst(Object value, TacType type, int pointeeSizeBytes)
            implements Serializable, TacOperand {

        /** Sentinel constant for {@code NULL}/{@code nullptr}. */
        public static final Object NULL = new Object();

        /**
         * R330: this constant is not the size of a pointer.
         */
        public static final int NOT_A_POINTER_SIZE = 0;

        /**
         * R330: this constant is the size of a pointer, but the size of
         * the data behind it is not known.
         */
        public static final int UNKNOWN_POINTEE_SIZE = -1;

        /**
         * The constant that carries no pointer fact.
         */
        public TacConst(Object value, TacType type) {
            this(value, type, NOT_A_POINTER_SIZE);
        }

        /**
         * R19: sentinel constant emitted by Mem2Reg when a promotable
         * Alloca has a Load with no preceding Store in the same block.
         * The IR still has to provide a value for the Load's
         * replacement Assign (so the rest of the analysis can keep
         * going), but the special UNINIT value lets
         * {@code UninitializedReadChecker} flag the use site as
         * "CWE-457 read of an uninitialised variable". Sentinel-based
         * (not type-based) so it never collides with a real integer
         * literal the user wrote.
         */
        public static final Object UNINIT = new Object();

        public TacConst {
            // value may legitimately be null (e.g. when the AST literal was "this"-like);
            // callers should never produce that, but we don't want to crash here.
        }

        @Override
        public boolean equals(Object o) {
            if (!(o instanceof TacConst other)) return false;
            if (this.value == other.value) return true;
            if (this.value == null || other.value == null) return false;
            if (this.value instanceof Double a && other.value instanceof Double b) {
                return Double.doubleToRawLongBits(a) == Double.doubleToRawLongBits(b);
            }
            if (this.value instanceof Float a && other.value instanceof Float b) {
                return Float.floatToRawIntBits(a) == Float.floatToRawIntBits(b);
            }
            return this.value.equals(other.value);
        }

        @Override
        public int hashCode() {
            int h = (value == null) ? 0 : value.hashCode();
            if (value instanceof Double d) h = Double.hashCode(d);
            else if (value instanceof Float f) h = Float.hashCode(f);
            return h;
        }

        /**
         * R330: whether this constant is the size of a POINTER type.
         *
         * <p>{@code sizeof(p)} where {@code p} is a pointer, and
         * {@code sizeof(int *)} - both are the size of the pointer, and
         * both are the CWE-467 shape when the developer meant the size of
         * the data behind it.</p>
         */
        public boolean isSizeOfPointer() {
            return pointeeSizeBytes != NOT_A_POINTER_SIZE;
        }

        @Override
        public String toString() {
            if (value == null) return "null";
            if (value instanceof AddressOf a) return a.render();
            if (value instanceof String s) return "\"" + s.replace("\"", "\\\"") + "\"";
            if (value instanceof Character c) return "'" + c + "'";
            return value.toString();
        }
    }
}