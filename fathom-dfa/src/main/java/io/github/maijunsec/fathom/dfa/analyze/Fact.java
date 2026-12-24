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
package io.github.maijunsec.fathom.dfa.analyze;

import java.util.Objects;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R460 v3 (2026-08-11): a single data-flow fact attached
 * to a {@link DfaState} (or propagated across function
 * boundaries via {@link FunctionAnnotation}).
 *
 * <p>Modeled after Cooddy's {@code Annotation} (Huawei's
 * open-source static analyzer). A Fact is the unit of
 * data-flow communication:</p>
 *
 * <ul>
 *   <li>Within a function: facts are stored in
 *       {@link DfaState}, indexed by {@link FactKind}.
 *       The engine's per-trait join logic merges
 *       facts across control-flow edges.</li>
 *   <li>Across functions: facts are summarized in
 *       {@link FunctionAnnotation} (per-function,
 *       per-parameter). The engine applies the
 *       callee's summary to the caller's state at
 *       the call site.</li>
 * </ul>
 *
 * <p>Each Fact has:
 * <ul>
 *   <li>{@link FactKind} — the kind of fact (e.g.
 *       UntrustedSource, AllocSource, Nullability)</li>
 *   <li>Origin — where the fact was set (the
 *       instruction pointer, plus a node pointer for
 *       source-range reporting)</li>
 *   <li>Memory offset — for struct/class field
 *       annotations (e.g. "x.field is null")</li>
 *   <li>Argument info — for cross-function call
 *       annotations (which arg, source range)</li>
 *   <li>User data — 8 bytes for domain-specific data
 *       (e.g. the source function name, a numeric
 *       bound, etc.)</li>
 * </ul>
 */
public final class Fact {

    /** The fact's kind (UntrustedSource, AllocSource, etc.). */
    public final FactKind kind;

    /** The TAC instruction that produced the fact. May be null for
     *  facts derived from function summary. */
    public final TacInstruction origin;

    /** Memory offset within the annotated value (for struct
     *  fields, array elements, deref). 0 for the value
     *  itself. */
    public final int memoryOffset;

    /** Argument info: which call argument this fact is
     *  attached to (for cross-function propagation). */
    public final ArgInfo argInfo;

    /** 8 bytes of user-defined data. Domain-specific:
     *  source function name (long), numeric bound (long),
     *  pointer value (long), etc. */
    public final long userData;

    public Fact(FactKind kind, TacInstruction origin, int memoryOffset,
                ArgInfo argInfo, long userData) {
        this.kind = Objects.requireNonNull(kind, "kind");
        this.origin = origin;
        this.memoryOffset = memoryOffset;
        this.argInfo = argInfo == null ? ArgInfo.NONE : argInfo;
        this.userData = userData;
    }

    /** Convenience: build a fact for a specific kind at
     *  a given instruction. */
    public static Fact at(FactKind kind, TacInstruction origin) {
        return new Fact(kind, origin, 0, ArgInfo.NONE, 0L);
    }

    /** Convenience: build a fact with user data. */
    public static Fact at(FactKind kind, TacInstruction origin,
                           long userData) {
        return new Fact(kind, origin, 0, ArgInfo.NONE, userData);
    }

    /** Convenience: build a fact for a call argument
     *  (used by cross-function propagation). */
    public static Fact forArg(FactKind kind, int argPos,
                               TacInstruction callInstruction) {
        return new Fact(kind, callInstruction, 0,
                new ArgInfo(argPos, ArgInfo.MAX_INDEX, true, 0), 0L);
    }

    @Override
    public boolean equals(Object o) {
        if (!(o instanceof Fact f)) return false;
        return kind.equals(f.kind)
                && memoryOffset == f.memoryOffset
                && userData == f.userData
                && argInfo.equals(f.argInfo);
    }

    @Override
    public int hashCode() {
        return Objects.hash(kind, memoryOffset, userData, argInfo);
    }

    @Override
    public String toString() {
        String s = "Fact{" + kind.name();
        if (origin != null) s += "@" + origin;
        if (memoryOffset != 0) s += "+0x" + Integer.toHexString(memoryOffset);
        if (argInfo.argPos != ArgInfo.MAX_ARG_POS) {
            s += ",arg=" + argInfo.argPos;
        }
        if (userData != 0) s += ",ud=0x" + Long.toHexString(userData);
        return s + "}";
    }

    /**
     * Per-argument info for cross-function facts.
     * Modeled after Cooddy's {@code Annotation::ArgInfo}.
     */
    public static final class ArgInfo {
        public static final int MAX_ARG_POS = 0xFF;
        public static final int MAX_INDEX = 0xFFFF;

        /** Sentinel for "no arg info" (e.g. local var
         *  fact, not a call arg). */
        public static final ArgInfo NONE = new ArgInfo(
                MAX_ARG_POS, MAX_INDEX, true, 0);

        /** Argument position in the callee function
         *  context (0-based, MAX_ARG_POS = "no arg"). */
        public final int argPos;

        /** Index in the callee's arg-annotations array
         *  (MAX_INDEX = "not part of arg annotations"). */
        public final int indexInArgAnnotations;

        /** True if the fact was set inside the current
         *  function (vs propagated from elsewhere). */
        public final boolean isSourceRange;

        /** Index of the overridden function context
         *  (for virtual methods). */
        public final int indexOfOverridden;

        public ArgInfo(int argPos, int indexInArgAnnotations,
                       boolean isSourceRange, int indexOfOverridden) {
            this.argPos = argPos;
            this.indexInArgAnnotations = indexInArgAnnotations;
            this.isSourceRange = isSourceRange;
            this.indexOfOverridden = indexOfOverridden;
        }

        @Override
        public boolean equals(Object o) {
            if (!(o instanceof ArgInfo a)) return false;
            return argPos == a.argPos
                    && indexInArgAnnotations == a.indexInArgAnnotations
                    && isSourceRange == a.isSourceRange
                    && indexOfOverridden == a.indexOfOverridden;
        }

        @Override
        public int hashCode() {
            return Objects.hash(argPos, indexInArgAnnotations,
                    isSourceRange, indexOfOverridden);
        }

        @Override
        public String toString() {
            if (argPos == MAX_ARG_POS) return "ArgInfo(NONE)";
            return "ArgInfo(pos=" + argPos + ",idx="
                    + indexInArgAnnotations + ",src=" + isSourceRange
                    + ")";
        }
    }
}
