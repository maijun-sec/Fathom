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

import java.util.Collections;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacInstruction;

/**
 * A typed data-flow fact that an analysis {@link Checker} attaches to
 * instructions. Every fact kind names a semantic property the analysis
 * cares about (e.g. {@code "UntrustedSource"} for a value coming from
 * outside the trust boundary, {@code "Deref"} for the program
 * dereferencing a pointer here, {@code "AllocSource"} for a heap
 * allocation site). A fact kind is owned by a single checker; when two
 * checkers want to share a fact kind, they should agree on its name
 * (look it up via {@link CheckerContext#findKind(String)} or register
 * it through {@link Builder#build()}).
 *
 * <h2>Trait</h2>
 *
 * <p>{@link Trait} controls <i>how</i> dataflow facts of this kind
 * propagate through the program. They are the engine's declarative
 * expression of "propagation rules". The trait set is a
 * superset of Cooddy's {@code Annotation::Trait} (Huawei's
 * open-source static analyzer), with one Fathom-specific
 * addition ({@link Trait#TAINT_SOURCE_POINT}).</p>
 *
 * <h3>Core propagation traits</h3>
 * <ul>
 *   <li>{@link Trait#PROPAGATED_BY_DECL} — flows from an SSA
 *       def to all uses along the variable.</li>
 *   <li>{@link Trait#PROPAGATED_THROUGH_CALL} — may propagate
 *       across function call boundaries.</li>
 *   <li>{@link Trait#PROPAGATED_BY_POINTER} — propagates
 *       through pointer dereferences.</li>
 *   <li>{@link Trait#PROPAGATED_BY_ALIAS} — propagates through
 *       alias analysis.</li>
 *   <li>{@link Trait#PROPAGATED_BY_RETVALUE} — propagates to
 *       the function's return value.</li>
 * </ul>
 *
 * <h3>Scope traits</h3>
 * <ul>
 *   <li>{@link Trait#NOT_PROPAGATED_THROUGH_LOOP} — the
 *       fact is dropped on loop back-edges.</li>
 *   <li>{@link Trait#NOT_PROPAGATED_TO_SUB_SCOPES} — the
 *       fact is dropped when entering a sub-scope.</li>
 *   <li>{@link Trait#PROPAGATED_TO_FIELDS} — propagates
 *       into struct/class fields.</li>
 *   <li>{@link Trait#NOT_PROPAGATED_BY_STATIC_VAR} — the
 *       fact is NOT propagated through static (global)
 *       variable references.</li>
 *   <li>{@link Trait#NOT_PROPAGATED_FROM_PARAMETER} — the
 *       fact is NOT propagated from a parameter to its
 *       source.</li>
 * </ul>
 *
 * <h3>Combine trait</h3>
 * <ul>
 *   <li>{@link Trait#JOINED_BY_AND} — facts of this kind
 *       are joined with AND (intersection) instead of OR
 *       (union) at control-flow merge points.</li>
 * </ul>
 *
 * <h3>Role traits</h3>
 * <ul>
 *   <li>{@link Trait#UNTRUSTED_SOURCE} — marks the value
 *       as coming from outside the trust boundary.</li>
 *   <li>{@link Trait#UNTRUSTED_SINK} — marks call sites /
 *       use sites that consume sensitive values.</li>
 *   <li>{@link Trait#IS_PATH_SINK} — marks the instruction
 *       as a candidate path sink.</li>
 *   <li>{@link Trait#ANNOTATE_CALL_INSTRUCTION} — the
 *       fact is set on the whole call instruction, not
 *       on individual arguments.</li>
 *   <li>{@link Trait#TAINT_SOURCE_POINT} — Fathom-specific:
 *       marks the instruction as a taint source (where
 *       untrusted data enters). Distinct from
 *       {@link #UNTRUSTED_SOURCE}.</li>
 * </ul>
 */
public final class FactKind {

    /**
     * How dataflow facts of this kind propagate through
     * the IR. The traits are inspired by Cooddy's
     * {@code Annotation::Trait} (Huawei's open-source
     * static analyzer) and cover the same propagation
     * scenarios.
     */
    public enum Trait {
        /** Flows from an SSA def to all uses along the
         *  variable (the standard "taint" propagation). */
        PROPAGATED_BY_DECL,
        /** May propagate across function call
         *  boundaries (via the function's summary). */
        PROPAGATED_THROUGH_CALL,
        /** Marks the value as coming from outside the
         *  trust boundary (e.g. user input, network). */
        UNTRUSTED_SOURCE,
        /** Marks call sites / use sites that consume
         *  sensitive values (e.g. exec, sql query). */
        UNTRUSTED_SINK,
        /** When set, the fact is dropped on loop
         *  back-edges (the fact is per-iteration, not
         *  loop-invariant). */
        NOT_PROPAGATED_THROUGH_LOOP,
        /** Facts of this kind are joined with AND
         *  (intersection) instead of OR (union) at
         *  control-flow merge points. */
        JOINED_BY_AND,
        /** Marks the instruction as a candidate path
         *  sink — the solver's path-sensitive analysis
         *  will check if any source can reach this
         *  instruction. */
        IS_PATH_SINK,
        // ── Cooddy-style additions ──
        /** Propagates through pointer dereferences
         *  (e.g. assigning *p = 5 propagates the fact to
         *  whatever p points to). */
        PROPAGATED_BY_POINTER,
        /** Propagates through alias analysis — when
         *  two pointers may alias, a fact on one
         *  propagates to the other. */
        PROPAGATED_BY_ALIAS,
        /** The fact is dropped when entering a sub-
         *  scope (e.g. a function body, a block).
         *  Default for most facts; some (e.g. type
         *  info) propagate to sub-scopes. */
        NOT_PROPAGATED_TO_SUB_SCOPES,
        /** The fact propagates into struct/class
         *  fields. A fact on a struct propagates to
         *  every field of the struct. */
        PROPAGATED_TO_FIELDS,
        /** The fact is NOT propagated from a parameter
         *  to its source. Default for facts like
         *  "AllocSource" (the alloc happened outside
         *  the function, don't propagate out). */
        NOT_PROPAGATED_FROM_PARAMETER,
        /** The fact is set on the whole call
         *  instruction, not on individual arguments.
         *  Used for facts that describe the call as
         *  a whole (e.g. "the call may throw"). */
        ANNOTATE_CALL_INSTRUCTION,
        /** The fact is NOT propagated through static
         *  (global) variable references. Default for
         *  most facts. */
        NOT_PROPAGATED_BY_STATIC_VAR,
        /** The fact should propagate to the return
         *  value of the function. Used for facts like
         *  "Nullability" (if param is null, return is
         *  null). */
        PROPAGATED_BY_RETVALUE,
        // ── Fathom-specific ──
        /** Marks the instruction as a taint SOURCE
         *  (where untrusted data enters). Distinct
         *  from {@link #UNTRUSTED_SOURCE}: that marks
         *  the fact's *value* as untrusted; this marks
         *  the *instruction* as a source point. */
        TAINT_SOURCE_POINT
    }

    private final String name;
    private final EnumSet<Trait> traits;
    private final Checker owner;

    private FactKind(String name, EnumSet<Trait> traits, Checker owner) {
        this.name = Objects.requireNonNull(name, "name");
        this.traits = traits == null ? EnumSet.noneOf(Trait.class)
                                     : EnumSet.copyOf(traits);
        this.owner = owner;
    }

    /** Globally unique name (used for kind lookup). */
    public String name() { return name; }

    /** Immutable set of traits. Never null. */
    public Set<Trait> traits() { return Collections.unmodifiableSet(traits); }

    public boolean has(Trait t) { return traits.contains(t); }

    /** The checker that registered this fact kind; null for system kinds. */
    public Checker owner() { return owner; }

    @Override public String toString() { return "FactKind{" + name + "}"; }

    @Override
    public int hashCode() { return name.hashCode(); }

    @Override
    public boolean equals(Object o) {
        return o instanceof FactKind k && k.name.equals(name);
    }

    /** Builder entry point for creating a new fact kind. */
    public static Builder builder(String name) {
        return new Builder(name);
    }

    /** Fluent builder for {@link FactKind}. */
    public static final class Builder {
        private final String name;
        private final EnumSet<Trait> traits = EnumSet.noneOf(Trait.class);
        private Checker owner;

        private Builder(String name) { this.name = name; }

        public Builder with(Trait t) { traits.add(t); return this; }
        public Builder with(Trait t1, Trait t2) { traits.add(t1); traits.add(t2); return this; }
        public Builder withAll(Iterable<Trait> ts) { for (Trait t : ts) traits.add(t); return this; }
        public Builder owner(Checker c) { this.owner = c; return this; }

        public FactKind build() {
            return new FactKind(name, traits, owner);
        }
    }

    // ────────────────────────── Convenience predicates ──────────────────────────

    public boolean propagatedByDecl()      { return has(Trait.PROPAGATED_BY_DECL); }
    public boolean propagatedThroughCall() { return has(Trait.PROPAGATED_THROUGH_CALL); }
    public boolean untrustedSource()       { return has(Trait.UNTRUSTED_SOURCE); }
    public boolean untrustedSink()         { return has(Trait.UNTRUSTED_SINK); }
    public boolean notPropagatedThroughLoop() { return has(Trait.NOT_PROPAGATED_THROUGH_LOOP); }
    public boolean joinedByAnd()           { return has(Trait.JOINED_BY_AND); }
    public boolean isPathSink()            { return has(Trait.IS_PATH_SINK); }
    public boolean propagatedByPointer()   {
        // Cooddy semantics: a fact is propagated through
        // a pointer if it's propagated by decl OR by
        // pointer. PROPAGATED_BY_DECL is the
        // "stronger" condition (it implies pointer
        // propagation too).
        return has(Trait.PROPAGATED_BY_POINTER) || has(Trait.PROPAGATED_BY_DECL);
    }
    public boolean propagatedByAlias()     { return has(Trait.PROPAGATED_BY_ALIAS); }
    public boolean propagatedToSubScopes()  { return !has(Trait.NOT_PROPAGATED_TO_SUB_SCOPES); }
    public boolean propagatedToFields()    { return has(Trait.PROPAGATED_TO_FIELDS); }
    public boolean propagatedFromParameter() {
        return !has(Trait.NOT_PROPAGATED_FROM_PARAMETER);
    }
    public boolean annotateCallInstruction() { return has(Trait.ANNOTATE_CALL_INSTRUCTION); }
    public boolean propagatedByStaticVar()  { return !has(Trait.NOT_PROPAGATED_BY_STATIC_VAR); }
    public boolean propagatedByRetValue()   { return has(Trait.PROPAGATED_BY_RETVALUE); }
    public boolean taintSourcePoint()      { return has(Trait.TAINT_SOURCE_POINT); }

    /** Pointer to the TAC instruction that produced the fact. */
    public interface Origin {
        TacInstruction instruction();
    }
}
