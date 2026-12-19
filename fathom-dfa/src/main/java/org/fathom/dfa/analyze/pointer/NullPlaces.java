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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
package org.fathom.dfa.analyze.pointer;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.fathom.dfa.analyze.SafeVarAnalysis;
import org.fathom.tac.ir.TacAddresses;
import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;
import org.fathom.tac.ir.TacType;

/**
 * R302: the <b>null channel</b> of the points-to model.
 *
 * <p>Ported from Plumb's {@code org.plumb.dfa.points.PointsToSolver}.
 * Plumb keeps the nullness of a program in a channel of its own, parallel
 * to the channel that records which object a name points at, and the reason
 * is a good one: <em>null is not an object</em>.  Two null references are
 * not the same object, so giving null an identity would make every null in
 * the program compare equal, and a guard that covers one null would cover
 * all of them.  The channel therefore has one set per kind of place - a
 * variable ({@code nullVars}), a field ({@code nullFields}), an array cell
 * ({@code nullArrayCells}) - and one rule that reads them:</p>
 *
 * <pre>
 *   a load of a place that holds null makes the loaded value null
 * </pre>
 *
 * <p>Fathom's null check had the rule for <em>variables</em> only, and the
 * set it used was keyed by the <em>name</em> of a variable.  A null that
 * lives in a <em>place</em> - a struct member, an array element, the slot
 * behind a pointer to a pointer - was therefore invisible, and so was the
 * dereference that read it back.  This class is the missing half: the
 * places that hold null, and the rule that reads them.</p>
 *
 * <h2>The three shapes</h2>
 * <p>Each shape is one TAC idiom, and the store side and the load side of
 * a shape have to name the <em>same</em> place - that is the whole
 * difficulty:</p>
 * <pre>
 *   p = 0; pp = &amp;p; q = *pp;      the slot of p        (a VARIABLE place)
 *   s.p = 0; x = s.p;                the field p of s     (a FIELD place)
 *   a[0] = 0; x = a[0];              the cell 0 of a      (a CELL place)
 * </pre>
 *
 * <h2>How a place is named</h2>
 * <p>A place is an <em>object</em> plus a <em>step</em> inside it.  The
 * object is named by the source name of its root - {@code p}, {@code s},
 * {@code a} - because that is the only identity the IR carries: an
 * address-of operand holds a name and nothing else, and a variable's
 * version suffix is a property of one function rather than of the
 * object.  Two locals of one function that share a name therefore share a
 * place, which is the same imprecision the name-keyed null set already
 * has; it costs recall, and it is deliberate rather than accidental.</p>
 *
 * <p>The step is what tells the kinds apart: the empty step is the
 * variable's own value, a dotted list of ordinals is a path into an
 * aggregate, and a bracketed index is an element of an array.  An index
 * the analysis cannot pin down is written {@value #ANY_INDEX}, and - as
 * in Plumb - a read at a <em>known</em> index sees a write at an
 * <em>unknown</em> one, while a read at an unknown index does not see a
 * write at a known one.</p>
 *
 * <h2>Scope</h2>
 * <p>The model is per function and not flow-sensitive.  It answers "which
 * place holds null" and "which value was read out of a place that holds
 * null", nothing more.  A value that is assigned inside a loop may no
 * longer be null after the loop, and the caller keeps that judgement:
 * this model adds names to the caller's null set, it never removes any,
 * and the caller's loop handling runs after this model has run.</p>
 */
public final class NullPlaces {

    /** The kinds of place the channel knows. */
    private enum Kind {
        /** The value of a variable - Plumb's {@code nullVars}. */
        VARIABLE,
        /** A field of an aggregate - Plumb's {@code nullFields}. */
        FIELD,
        /** An element of an array - Plumb's {@code nullArrayCells}. */
        CELL,
        /**
         * R323: the slot of a file-scope variable.
         *
         * <p>The object is the variable's <b>scope key</b>, not its name:
         * a name is not an object, and two translation units' statics of
         * the same name are two objects.</p>
         */
        GLOBAL
    }

    /**
     * One place: an object, and a step inside it.
     *
     * <p>{@code object} is the source name of the root object; {@code step}
     * is the empty string for a variable, a dotted list of ordinals for a
     * field, and an index (or {@value #ANY_INDEX}) for a cell.</p>
     */
    private record Place(Kind kind, String object, String step) {}

    /** The step of a cell whose index the analysis cannot pin down. */
    private static final String ANY_INDEX = "*";

    /** Guards the producer chain against a cycle. */
    private static final int MAX_DEPTH = 32;

    /** How many rounds the fixed point may take. */
    private static final int MAX_ROUNDS = 8;

    private final TacFunction fn;

    /**
     * R323: the scope table of the program's file-scope variables.
     *
     * <p>It is what tells a file-scope variable from a local one, and
     * the key it hands out is the key the program-wide facts are keyed
     * by - so the two sides name the same object.</p>
     */
    private final GlobalVarScopes scopes;

    /**
     * R323: what the slot of each file-scope variable holds.
     */
    private final GlobalSlotFacts slots;

    /** The producer map: who defined which variable. */
    private final Map<String, TacInstruction> producers;

    /**
     * R320: the address test's answer per variable.
     *
     * <p>The producer chain of a variable is fixed for the whole
     * function, so the answer is too - and the fixed point asks the
     * question again in every round.</p>
     */
    private final Map<String, Boolean> addressMemo = new java.util.HashMap<>();

    /**
     * R320: whether the chain of the answer being computed was cut
     * short by the depth guard.
     *
     * <p>A cut chain has no verdict: the walk stopped before it
     * reached the end, so the answer depends on the depth it started
     * at.  Such an answer is not memoised.</p>
     */
    private boolean chainTruncated;

    /** The places that hold the null literal. */
    private final Set<Place> nullPlaces = new LinkedHashSet<>();

    /**
     * The names the caller already knew to be null - the seed.
     *
     * <p>The model reads this set and never writes to it; what it
     * concludes is in {@link #derived}.</p>
     */
    private final Set<String> nullVars = new LinkedHashSet<>();

    /**
     * The names this model derived: a value that was read out of a place
     * that holds null.
     *
     * <p>Kept apart from {@link #nullVars} because the two are not the
     * same kind of fact. The seed is the caller's set, and the caller's
     * set is keyed by a variable's <em>name</em>; the names derived here
     * are backed by a place that holds the null literal, and they are
     * the only ones this model propagates.</p>
     */
    private final Set<String> derived = new LinkedHashSet<>();

    /**
     * R323: the <b>values</b> this model derived to be null, keyed by
     * the versioned name.
     *
     * <p>{@link #derived} is keyed by the base name, and a base name is
     * not an object: two SSA values of one function can share it -
     * {@code deref_0} and {@code deref_1} are two different pointers
     * that the compiler happened to call the same thing.  The rules
     * inside this model reason about names, so they keep using names;
     * but a <em>caller</em> asks about a value, and this set is the
     * answer to that question.</p>
     */
    private final Set<String> derivedValues = new LinkedHashSet<>();

    /**
     * R319: the places that hold a value that is <em>not</em> null.
     *
     * <p>The null channel is one direction of a three-valued fact: a
     * place either holds the null literal, holds a value that is known
     * not to be null, or the analysis does not know.  The third state
     * is the one that decides a pointer that came out of a load: it is
     * not a null pointer unless the place it was read from holds null -
     * so a place that holds a known non-null value makes the value
     * read out of it a non-null pointer, and a dereference through it
     * is not a defect.</p>
     *
     * <p>As in Plumb, the two directions are one fact: a slot is
     * tri-valued by construction, and "not known" is a state of its
     * own rather than the absence of a fact.</p>
     */
    private final Set<Place> nonNullPlaces = new LinkedHashSet<>();

    /**
     * R319: the names of the variables that hold a value that is not
     * null.
     *
     * <p>A variable's own slot is a place too, and it is kept here
     * rather than in {@link #nonNullPlaces} because the name is what
     * identifies it - the same way the caller's null set is keyed by
     * name.</p>
     */
    private final Set<String> nonNullVars = new LinkedHashSet<>();

    /**
     * R323: the <b>values</b> this model knows to hold a value that is
     * not null, keyed by the versioned name.
     *
     * <p>The same distinction as {@link #derivedValues}: a name is not
     * an object, and a caller that asks about a value deserves an
     * answer about that value.</p>
     */
    private final Set<String> nonNullValues = new LinkedHashSet<>();

    private NullPlaces(TacFunction fn, Collection<String> seed,
                       GlobalVarScopes scopes, GlobalSlotFacts slots) {
        this.fn = fn;
        this.scopes = scopes;
        this.slots = slots;
        this.producers = producerMap(fn);
        if (seed != null) nullVars.addAll(seed);
    }

    /**
     * The model of {@code fn}, with no prior knowledge.
     *
     * @param fn the function
     * @return the model
     */
    public static NullPlaces of(TacFunction fn) {
        return of(fn, Set.of(), null, null);
    }

    /**
     * The model of {@code fn}, seeded with the names that are already
     * known to be null.
     *
     * <p>The seed is what makes the rule work: a load reads a
     * <em>variable's</em> slot when the address is the address of a
     * variable, and that slot holds null exactly when the variable is
     * null.  The caller knows which variables are null - it has already
     * resolved the cross-function and the global cases - and this model
     * needs that answer for the places it reads.</p>
     *
     * @param fn          the function
     * @param seedNullVars the names that are already known to be null
     * @return the model
     */
    public static NullPlaces of(TacFunction fn, Collection<String> seedNullVars) {
        return of(fn, seedNullVars, null, null);
    }

    /**
     * The model of {@code fn}, with the program's file-scope tables.
     *
     * <p>R323: the file-scope variables' slots are places too, and the
     * facts about them are properties of the <em>program</em> - so they
     * come from the program-wide tables and not from this function.</p>
     *
     * @param fn           the function
     * @param seedNullVars the names that are already known to be null
     * @param scopes       the scope table, or null when the program has
     *                     none
     * @param slots        what the file-scope slots hold, or null
     * @return the model
     */
    public static NullPlaces of(TacFunction fn, Collection<String> seedNullVars,
                                GlobalVarScopes scopes, GlobalSlotFacts slots) {
        NullPlaces places = new NullPlaces(fn, seedNullVars, scopes, slots);
        places.solve();
        return places;
    }

    /**
     * The names of the variables that hold the null literal.
     *
     * <p>The set contains the seed, so a caller can read it as "every
     * name that is null in this function".</p>
     */
    public Set<String> nullVarNames() {
        Set<String> out = new LinkedHashSet<>(nullVars);
        out.addAll(derived);
        return Collections.unmodifiableSet(out);
    }

    /**
     * The names this model derived: the values that were read out of a
     * place that holds the null literal.
     *
     * <p>These are the model's own conclusions, and they are the ones a
     * caller wants: the seed is the caller's own set, which it already
     * has.</p>
     */
    public Set<String> derivedNullNames() {
        return Collections.unmodifiableSet(derived);
    }

    /**
     * R319: the names of the variables that hold a value that is not
     * null.
     *
     * <p>This is the third state of the tri-valued fact: a name that is
     * in the caller's null set is null, a name that is in this set is
     * not null, and a name that is in neither is unknown.  A pointer
     * that is unknown is a potential null dereference; a pointer that
     * is known not to be null is not one.</p>
     */
    public Set<String> nonNullVarNames() {
        return Collections.unmodifiableSet(nonNullVars);
    }

    /**
     * R323: does the model know that this exact value is null?
     *
     * <p>The question a caller asks about a <em>value</em>, and the
     * answer the name-keyed sets cannot give: two SSA values of one
     * function can share a name, and only one of them may be null.</p>
     *
     * @param op the operand
     * @return true when the model derived this value to be null
     */
    public boolean derivedNull(TacOperand op) {
        return op instanceof TacOperand.TacVar tv
                && derivedValues.contains(tv.toString());
    }

    /**
     * R323: does the model know that this exact value holds a value
     * that is not null?
     *
     * @param op the operand
     * @return true when the model derived this value to be not null
     */
    public boolean derivedNonNull(TacOperand op) {
        return op instanceof TacOperand.TacVar tv
                && nonNullValues.contains(tv.toString());
    }

    /**
     * True when the place the address designates holds the null literal.
     *
     * @param address the address operand
     * @return true when the place holds null
     */
    public boolean placeHoldsNull(TacOperand address) {
        Place place = placeOf(address);
        return place != null && holdsNull(place);
    }

    /**
     * True when the field of the aggregate holds the null literal.
     *
     * @param aggregate the aggregate operand
     * @param ordinal   the field's ordinal
     * @return true when the field holds null
     */
    public boolean fieldHoldsNull(TacOperand aggregate, int ordinal) {
        Place place = fieldPlace(aggregate, List.of(ordinal));
        return place != null && holdsNull(place);
    }

    // ─── the fixed point ─────────────────────────────────────────────

    /**
     * Run the channel to its fixed point.
     *
     * <p>Three passes per round: the writes record the places that hold
     * null, the reads turn those places into null names, and the
     * assignments that copy a name carry the null along.  A null that
     * a read derived is therefore propagated to the names that hold it,
     * so a chain of reads reaches its end.</p>
     */
    private void solve() {
        if (fn == null) return;
        for (int round = 0; round < MAX_ROUNDS; round++) {
            boolean changed = false;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (recordNullPlace(ins)) changed = true;
                    // R319: the same round records the other
                    // direction of the tri-valued fact.
                    if (recordNonNullPlace(ins)) changed = true;
                }
            }
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (deriveNullName(ins)) changed = true;
                    if (propagate(ins)) changed = true;
                    if (deriveNonNullName(ins)) changed = true;
                }
            }
            if (!changed) return;
        }
    }

    /**
     * Carry a null from the value an assignment copies to the name it
     * copies it into.
     *
     * <p>The three shapes of the copy are the ones the null set already
     * knows: a plain assignment, a cast, and the element pointer - whose
     * result is null when the pointer it walks is null.</p>
     *
     * <p><b>Only the model's own conclusions are carried.</b> The seed
     * is the caller's null set, and the caller's set is keyed by the
     * <em>name</em> of a variable - so two variables of one function
     * that share a name are one entry in it, and a name that is null
     * for one of them says nothing about the other. Carrying the seed
     * would therefore re-derive the caller's conclusions with a rule
     * the caller does not use, and a name the caller had not yet
     * propagated would travel further than the caller propagates it.
     * The names this model derives are the ones it can vouch for: a
     * value read out of a place that holds null.</p>
     */
    private boolean propagate(TacInstruction ins) {
        TacOperand target;
        TacOperand source;
        if (ins instanceof TacInstruction.Assign asg) {
            target = asg.target();
            source = asg.source();
        } else if (ins instanceof TacInstruction.Cast c) {
            target = c.target();
            source = c.source();
        } else if (ins instanceof TacInstruction.GetElementPtr gep) {
            target = gep.target();
            source = gep.base();
        } else {
            return false;
        }
        if (!(target instanceof TacOperand.TacVar tv)) return false;
        if (!(source instanceof TacOperand.TacVar sv)) return false;
        boolean changed = false;
        // R323: the exact chain.  The value the assignment copies is
        // null by THIS version, so the copy is null by this version -
        // and the versioned answer is the one a caller can use.
        if (derivedValues.contains(sv.toString())) {
            changed |= derivedValues.add(tv.toString());
        }
        // The name-keyed chain is the model's own imprecision - two
        // values of one function can share a name - and it stays, for
        // the rules that reason about names.
        if (derived.contains(sv.name())) {
            changed |= derived.add(tv.name());
        }
        return changed;
    }

    /**
     * Record the place a write puts the null literal into.
     *
     * <p>Only the literal counts, as in Plumb: a write of a value that is
     * null <em>somewhere</em> is not a write of null, and the channel is
     * not flow-sensitive enough to tell the two apart.</p>
     */
    private boolean recordNullPlace(TacInstruction ins) {
        if (ins instanceof TacInstruction.InsertValue iv) {
            if (!SafeVarAnalysis.isNullLiteral(fn, iv.value())) return false;
            Place place = fieldPlace(iv.aggregate(), iv.indices());
            return place != null && nullPlaces.add(place);
        }
        if (ins instanceof TacInstruction.Store st) {
            if (!SafeVarAnalysis.isNullLiteral(fn, st.value())) return false;
            Place place = placeOf(st.address());
            return place != null && nullPlaces.add(place);
        }
        if (ins instanceof TacInstruction.ArrayStore as) {
            if (!SafeVarAnalysis.isNullLiteral(fn, as.value())) return false;
            Place place = cellPlace(as.base(), List.of(as.index()));
            return place != null && nullPlaces.add(place);
        }
        return false;
    }

    /**
     * Turn a read of a place that holds null into a null name.
     *
     * <p>The loaded value has to be a <em>pointer</em>. A place that
     * holds a zero <em>character</em> holds a null pointer nowhere:
     * {@code buf[99] = '\0'} writes the byte that terminates a string,
     * and reading it back yields the character NUL - a value, not an
     * address. The type of the loaded value is what tells the two
     * apart, and the type is the one the instruction itself carries.</p>
     */
    private boolean deriveNullName(TacInstruction ins) {
        if (ins instanceof TacInstruction.Load ld) {
            if (!isPointerValue(ld.target())) return false;
            Place place = placeOf(ld.address());
            if (place == null || !holdsNull(place)) return false;
            return addDerived(ld.target());
        }
        if (ins instanceof TacInstruction.ExtractValue ev) {
            if (!isPointerValue(ev.target())) return false;
            Place place = fieldPlace(ev.aggregate(), ev.indices());
            if (place == null || !holdsNull(place)) return false;
            return addDerived(ev.target());
        }
        if (ins instanceof TacInstruction.ArrayLoad al) {
            if (!isPointerValue(al.target())) return false;
            Place place = cellPlace(al.base(), List.of(al.index()));
            if (place == null || !holdsNull(place)) return false;
            return addDerived(al.target());
        }
        return false;
    }

    /**
     * Whether the value an operand holds is a pointer.
     *
     * <p>A value of an unknown type is <em>not</em> a pointer: a null
     * pointer is a property of an address, and a value the analysis
     * cannot type may well be a character. Silence is the safe
     * direction here - the other one is a finding on a correct
     * program.</p>
     */
    private static boolean isPointerValue(TacOperand target) {
        if (!(target instanceof TacOperand.TacVar tv)) return false;
        return tv.type() instanceof TacType.Pointer;
    }

    /**
     * Record that a variable holds the null literal.
     *
     * @param target the operand that holds the value
     * @return true when the name was not derived before
     */
    private boolean addDerived(TacOperand target) {
        if (!(target instanceof TacOperand.TacVar tv)) return false;
        boolean changed = derived.add(tv.name());
        changed |= derivedValues.add(tv.toString());
        return changed;
    }

    /**
     * Does the place hold the null literal?
     *
     * <p>A variable's place holds null when the variable is null; a
     * field's or a cell's place holds null when a write put the literal
     * there.  As in Plumb, a read at a known index also sees a write at
     * an unknown one - a write at an unknown index may have landed on
     * this cell - while a read at an unknown index does not see a write
     * at a known one.</p>
     */
    private boolean holdsNull(Place place) {
        if (place.kind() == Kind.VARIABLE) {
            return nullVars.contains(place.object())
                    || derived.contains(place.object());
        }
        if (place.kind() == Kind.GLOBAL) {
            // R323: the program-wide answer about the file-scope slot.
            // The slot of a file-scope pointer that is initialised with
            // the address of another variable holds that address, and
            // the slot of the variable it points at holds the value.
            return slots != null
                    && slots.valueOf(place.object()) == GlobalSlotFacts.Value.NULL;
        }
        if (nullPlaces.contains(place)) return true;
        if (place.kind() == Kind.CELL && !ANY_INDEX.equals(place.step())) {
            return nullPlaces.contains(
                    new Place(Kind.CELL, place.object(), ANY_INDEX));
        }
        return false;
    }

    // ─── the non-null direction ──────────────────────────────────────

    /**
     * R319: is the value this operand holds the address of an object?
     *
     * <p>The address of an object is never a null pointer, so it is the
     * base fact of the non-null direction.  The three shapes are the
     * ones the IR has: the target of an allocation, the address of a
     * named object, and the element pointer - whose result is an
     * address when its base is one.</p>
     *
     * <p>R320: the answer is <b>memoised</b>.  The producer chain of a
     * variable does not change while the fixed point runs, but the
     * chain was walked again in every round and for every write - so a
     * chain of n assignments was walked n times per round.  The memo
     * makes the walk happen once per variable.</p>
     *
     * <p>The memo is keyed by the <em>entry depth</em>: it is read and
     * written only at depth 0, and it is written only when the chain was
     * <em>not</em> cut short by the depth guard.</p>
     *
     * <p>Both restrictions are there for the same reason - the answer
     * must be the one the unmemoised walk gives.  A chain that the depth
     * guard cut short has no verdict: the answer depends on the depth
     * the walk started at, so it is not an answer at all.  And a memo
     * read at a depth below 0 would answer a <em>different</em> question
     * than the walk it replaces: at depth d the walk has a smaller
     * budget, so it may run out of depth where the memoised answer
     * still has one.  The memoisation changes the work, not the
     * verdicts.</p>
     */
    private boolean isAddress(TacOperand op, int depth) {
        if (op == null) return false;
        if (depth > MAX_DEPTH) {
            chainTruncated = true;
            return false;
        }
        TacOperand.AddressOf addr = TacAddresses.addressOf(op);
        if (addr != null) return addr.designatesNamedObject();
        if (op instanceof TacOperand.TacConst c
                && c.value() instanceof String legacy
                && legacy.startsWith("&")) {
            return legacy.length() > 1;
        }
        if (!(op instanceof TacOperand.TacVar tv)) return false;
        if (depth > 0) return computeIsAddress(tv, depth);
        String key = tv.toString();
        Boolean cached = addressMemo.get(key);
        if (cached != null) return cached;
        chainTruncated = false;
        boolean answer = computeIsAddress(tv, depth);
        if (!chainTruncated) {
            addressMemo.put(key, answer);
        }
        return answer;
    }

    /**
     * R320: the address test for one variable, without the memo.
     */
    private boolean computeIsAddress(TacOperand.TacVar tv, int depth) {
        TacInstruction producer = producers.get(tv.toString());
        if (producer instanceof TacInstruction.Alloca) return true;
        if (producer instanceof TacInstruction.GetElementPtr gep) {
            return isAddress(gep.base(), depth + 1);
        }
        if (producer instanceof TacInstruction.Assign asg) {
            return isAddress(asg.source(), depth + 1);
        }
        if (producer instanceof TacInstruction.Cast cst) {
            return isAddress(cst.source(), depth + 1);
        }
        return false;
    }

    /**
     * R319: does this value hold something that is not null?
     *
     * <p>Two ways to know: the value is the address of an object, or it
     * is a variable this model has already concluded holds a value that
     * is not null.</p>
     */
    private boolean isNonNullValue(TacOperand op) {
        if (op == null) return false;
        if (isAddress(op, 0)) return true;
        if (op instanceof TacOperand.TacVar tv) {
            // R323: the versioned answer first - it is the exact one -
            // and the name-keyed set after it.
            return nonNullValues.contains(tv.toString())
                    || nonNullVars.contains(tv.name());
        }
        return false;
    }

    /**
     * R319: record the place a write puts a value that is not null into.
     *
     * <p>The four shapes are the ones the IR has: a member of an
     * aggregate, a cell of an array, the slot behind a pointer, and a
     * variable's own slot.</p>
     */
    private boolean recordNonNullPlace(TacInstruction ins) {
        if (ins instanceof TacInstruction.InsertValue iv) {
            if (!isNonNullValue(iv.value())) return false;
            return recordNonNullPlace(fieldPlace(iv.aggregate(), iv.indices()));
        }
        if (ins instanceof TacInstruction.Store st) {
            if (!isNonNullValue(st.value())) return false;
            return recordNonNullPlace(placeOf(st.address()));
        }
        if (ins instanceof TacInstruction.ArrayStore as) {
            if (!isNonNullValue(as.value())) return false;
            return recordNonNullPlace(cellPlace(as.base(), List.of(as.index())));
        }
        if (ins instanceof TacInstruction.Assign asg) {
            if (!isNonNullValue(asg.source())) return false;
            return recordNonNullPlace(variablePlace(asg.target()));
        }
        if (ins instanceof TacInstruction.Cast cst) {
            if (!isNonNullValue(cst.source())) return false;
            return recordNonNullPlace(variablePlace(cst.target()));
        }
        return false;
    }

    /**
     * R319: record one place as holding a value that is not null.
     *
     * <p>A variable's slot is kept by name and a member or a cell by
     * the place itself, so the two kinds stay apart.</p>
     */
    private boolean recordNonNullPlace(Place place) {
        if (place == null) return false;
        if (place.kind() == Kind.VARIABLE) {
            return nonNullVars.add(place.object());
        }
        return nonNullPlaces.add(place);
    }

    /**
     * R319: turn a read of a place that holds a value that is not null
     * into a name that is not null.
     *
     * <p>The rule is the mirror image of the null rule: a load of a
     * place that holds null makes the loaded value null, and a load of
     * a place that holds something else makes the loaded value
     * something else.</p>
     */
    private boolean deriveNonNullName(TacInstruction ins) {
        if (ins instanceof TacInstruction.Load ld) {
            if (!isPointerValue(ld.target())) return false;
            if (!holdsNonNull(placeOf(ld.address()))) return false;
            return addNonNull(ld.target());
        }
        if (ins instanceof TacInstruction.ExtractValue ev) {
            if (!isPointerValue(ev.target())) return false;
            if (!holdsNonNull(fieldPlace(ev.aggregate(), ev.indices()))) return false;
            return addNonNull(ev.target());
        }
        if (ins instanceof TacInstruction.ArrayLoad al) {
            if (!isPointerValue(al.target())) return false;
            if (!holdsNonNull(cellPlace(al.base(), List.of(al.index())))) return false;
            return addNonNull(al.target());
        }
        return false;
    }

    /**
     * R319: record that a variable holds a value that is not null.
     */
    private boolean addNonNull(TacOperand target) {
        if (!(target instanceof TacOperand.TacVar tv)) return false;
        boolean changed = nonNullVars.add(tv.name());
        changed |= nonNullValues.add(tv.toString());
        return changed;
    }

    /**
     * R319: does the place hold a value that is not null?
     *
     * <p>A variable's slot holds what the variable holds, and a
     * member's or a cell's place holds what was written into it.  The
     * index rule is the mirror image of the null one: a read at a
     * known index does NOT see a write at an unknown one, because such
     * a write may have put something else into this cell.</p>
     */
    private boolean holdsNonNull(Place place) {
        if (place == null) return false;
        if (place.kind() == Kind.VARIABLE) {
            return nonNullVars.contains(place.object());
        }
        if (place.kind() == Kind.GLOBAL) {
            // R323: the program-wide answer about the file-scope slot.
            return slots != null
                    && slots.valueOf(place.object()) == GlobalSlotFacts.Value.NON_NULL;
        }
        if (!nonNullPlaces.contains(place)) return false;
        if (place.kind() == Kind.CELL
                && nonNullPlaces.contains(
                        new Place(Kind.CELL, place.object(), ANY_INDEX))) {
            return false;
        }
        return true;
    }

    /**
     * R319: the place of a variable's own slot.
     */
    private Place variablePlace(TacOperand op) {
        if (!(op instanceof TacOperand.TacVar tv)) return null;
        return new Place(Kind.VARIABLE, tv.name(), "");
    }

    // ─── naming a place ─────────────────────────────────────────────

    /**
     * The place an address operand designates, or {@code null} when the
     * address does not name a place this model can speak about.
     */
    private Place placeOf(TacOperand op) {
        if (op == null) return null;
        TacOperand.AddressOf addr = TacAddresses.addressOf(op);
        if (addr != null) {
            if (!addr.designatesNamedObject()) return null;
            String path = addr.memberPath();
            if (path.isEmpty()) {
                return new Place(Kind.VARIABLE, addr.baseName(), "");
            }
            if (path.startsWith("[")) {
                String index = path.substring(1, path.length() - 1).trim();
                return new Place(Kind.CELL, addr.baseName(), index);
            }
            // A field named by its source name: the read side speaks in
            // ordinals, so the two sides would not meet.
            return null;
        }
        if (op instanceof TacOperand.TacConst c
                && c.value() instanceof String legacy
                && legacy.startsWith("&")) {
            String rest = legacy.substring(1).trim();
            if (rest.indexOf('[') >= 0 || rest.indexOf('.') >= 0) return null;
            return rest.isEmpty() ? null : new Place(Kind.VARIABLE, rest, "");
        }
        if (!(op instanceof TacOperand.TacVar tv)) return null;
        TacInstruction producer = producers.get(tv.toString());
        if (producer == null) {
            // R323: a variable with no definition in this function is
            // either a local that was never assigned, a parameter, or a
            // file-scope variable read from outside.  The program-wide
            // tables tell the last one apart - and a file-scope
            // variable's value designates the slot of the variable it
            // points at.
            return fileScopePlace(tv);
        }
        if (producer instanceof TacInstruction.Assign asg) {
            return placeOf(asg.source());
        }
        if (producer instanceof TacInstruction.Load ld) {
            // R323: the value is what the load read, so the place it
            // designates is the place that content designates.  A load
            // out of a file-scope slot is how a chain of slots is
            // walked: `**g_pp` reads the slot of `g_pp`, whose content
            // is the address of another variable.
            return designatedBy(placeOf(ld.address()));
        }
        if (producer instanceof TacInstruction.Cast c) {
            return placeOf(c.source());
        }
        if (producer instanceof TacInstruction.GetElementPtr gep) {
            return cellPlace(gep.base(), gep.indices());
        }
        return null;
    }

    /**
     * R323: the place a file-scope variable's value designates.
     *
     * <p>A file-scope pointer that is initialised with the address of
     * another file-scope variable - {@code char **g_pp = &g_null;} -
     * holds that address, so reading through it reads the <em>other</em>
     * variable's slot.  The program-wide table knows the alias, and it
     * is keyed by the scope key, so the two sides name the same
     * object.</p>
     *
     * <p>A variable that is a parameter of this function is not a
     * file-scope variable: its value comes from the caller, and the
     * caller's side is what decides it.</p>
     *
     * @param tv the variable
     * @return the place, or null when the variable is not a file-scope
     *     one, or when its value designates a place the program does
     *     not name
     */
    private Place fileScopePlace(TacOperand.TacVar tv) {
        if (scopes == null || slots == null || fn == null) return null;
        for (TacOperand p : fn.parameters()) {
            if (p instanceof TacOperand.TacVar pv
                    && pv.name().equals(tv.name())) {
                return null;
            }
        }
        String key = scopes.keyOfInFunction(fn.name(), tv.name());
        if (key == null) return null;
        return designatedBy(new Place(Kind.GLOBAL, key, ""));
    }

    /**
     * R323: the place that the <em>content</em> of a place designates.
     *
     * <p>The content of a file-scope pointer's slot is, when the
     * pointer was initialised with the address of another file-scope
     * variable, the address of that variable - so the place it
     * designates is that variable's slot.  A content the program does
     * not name (the address of a local, of a string literal, of a heap
     * block) designates a place this model cannot speak about.</p>
     *
     * @param place the place whose content is asked about
     * @return the place, or null when the content designates nothing
     *     the program names
     */
    private Place designatedBy(Place place) {
        if (place == null || slots == null) return null;
        if (place.kind() != Kind.GLOBAL) return null;
        String target = slots.pointsToOf(place.object());
        if (target == null) return null;
        return new Place(Kind.GLOBAL, target, "");
    }

    /**
     * The place of an array element.
     */
    private Place cellPlace(TacOperand base, List<TacOperand> indices) {
        if (base == null || indices == null || indices.isEmpty()) return null;
        String object = rootName(base, 0);
        if (object == null) return null;
        Long index = constOf(indices.get(indices.size() - 1));
        return new Place(Kind.CELL, object,
                index == null ? ANY_INDEX : Long.toString(index));
    }

    /**
     * The place of an aggregate's field.
     */
    private Place fieldPlace(TacOperand aggregate, List<Integer> indices) {
        if (aggregate == null || indices == null || indices.isEmpty()) return null;
        String object = rootName(aggregate, 0);
        if (object == null) return null;
        StringBuilder step = new StringBuilder();
        for (Integer index : indices) {
            if (step.length() > 0) step.append('.');
            step.append(index);
        }
        return new Place(Kind.FIELD, object, step.toString());
    }

    /**
     * The source name of the object an operand belongs to.
     *
     * <p>Follows the producer chain to the root: an address-of constant
     * names its object directly, an assignment copies the object of its
     * source, and an aggregate value belongs to the object its
     * aggregate operand belongs to.</p>
     */
    private String rootName(TacOperand op, int depth) {
        if (op == null || depth > MAX_DEPTH) return null;
        TacOperand.AddressOf addr = TacAddresses.addressOf(op);
        if (addr != null) {
            return addr.designatesNamedObject() ? addr.baseName() : null;
        }
        if (!(op instanceof TacOperand.TacVar tv)) return null;
        TacInstruction producer = producers.get(tv.toString());
        if (producer instanceof TacInstruction.Assign asg) {
            return rootName(asg.source(), depth + 1);
        }
        if (producer instanceof TacInstruction.Cast c) {
            return rootName(c.source(), depth + 1);
        }
        if (producer instanceof TacInstruction.GetElementPtr g) {
            return rootName(g.base(), depth + 1);
        }
        if (producer instanceof TacInstruction.InsertValue iv) {
            return rootName(iv.aggregate(), depth + 1);
        }
        return tv.name();
    }

    /**
     * The producer map of {@code fn}: the shared reader's map, plus the
     * aggregate kinds this model needs to walk.
     *
     * <p>R323: a <b>load</b> produces a value too, and the model has to
     * know where the value came from - a chain of slots is walked
     * through loads ({@code **g_pp} reads the slot of {@code g_pp},
     * whose content is the address of another variable).  The shared
     * reader is left alone: it answers "which object does this pointer
     * designate", and following a load there would lose true positives
     * for no gain.</p>
     */
    private static Map<String, TacInstruction> producerMap(TacFunction fn) {
        Map<String, TacInstruction> out =
                new LinkedHashMap<>(AddressOfResolver.producerMap(fn));
        if (fn == null) return out;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.InsertValue iv) {
                    out.put(iv.target().toString(), iv);
                }
                // R319: the target of an allocation holds the ADDRESS
                // of the storage, and that address is never null.
                if (ins instanceof TacInstruction.Alloca al) {
                    out.put(al.target().toString(), al);
                }
                // R323: the target of a load holds what the place held.
                if (ins instanceof TacInstruction.Load ld
                        && ld.target() instanceof TacOperand.TacVar ltv) {
                    out.put(ltv.toString(), ld);
                }
            }
        }
        return out;
    }

    /** The value of a literal constant operand, or {@code null}. */
    private static Long constOf(TacOperand op) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Number n) return n.longValue();
        }
        return null;
    }
}
