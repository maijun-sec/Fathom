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
package io.github.maijunsec.fathom.dfa.analyze.pointer;

import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.NullSourceDetector;
import io.github.maijunsec.fathom.dfa.analyze.SafeVarAnalysis;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.TUCatalogEntry;
import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * R323: what the slot of a file-scope variable holds.
 *
 * <p>A file-scope variable is an <em>object</em> with static storage
 * duration, and its slot is a place like any other - but the place model
 * ({@link NullPlaces}) is per function, and it could not name a
 * file-scope variable's slot at all.  So a read of such a slot came out
 * as "a value from nowhere", and the only thing the null checker could do
 * with it was the conservative report: a pointer that came out of a
 * load was always maybe-null.</p>
 *
 * <p>This class is the program's answer to the two questions the place
 * model needs:</p>
 *
 * <ul>
 *   <li><b>which slot does the variable's value designate?</b>  A
 *       file-scope pointer initialised with the address of another
 *       file-scope variable - {@code char **g_pp = &g_null;} - holds
 *       the <em>address</em> of that variable, so reading the slot of
 *       {@code g_pp} reads the <em>slot of {@code g_null}</em>.  That
 *       is an aliasing fact, and it is a property of the program;</li>
 *   <li><b>what does that slot hold?</b>  Three states: the null
 *       pointer, a value that is not null, or unknown.</li>
 * </ul>
 *
 * <p>The second question is answered from two sources: the initializer
 * the global table carries, and the assignments the program makes.
 * The rules are the ones C gives:</p>
 *
 * <ul>
 *   <li>an object with static storage duration and no initializer is
 *       zero-initialised, so a file-scope <b>pointer</b> with no
 *       initializer <em>is</em> the null pointer;</li>
 *   <li>an initializer that is an address, a string literal or a
 *       non-zero number is a value that is not null;</li>
 *   <li>an assignment decides the value at the point it runs, so a
 *       variable that is assigned something unknown is unknown, and a
 *       variable whose only assignment writes null holds null.</li>
 * </ul>
 *
 * <p>Everything is keyed by the <b>scope key</b> of the variable - the
 * same key the taint side uses ({@link GlobalVarScopes}) - so two
 * analyses cannot name the same object differently, and two translation
 * units' statics of the same name are two objects.</p>
 */
public final class GlobalSlotFacts {

    /**
     * The three states of a slot's content.
     *
     * <p>R422: the states are the states of the slot, and a slot that
     * the program writes into may hold different values at different
     * points.  NULL therefore says the slot <em>may</em> hold the null
     * pointer - it holds it after a write of the null pointer, and it
     * may hold something else before that write runs.  The question
     * "does the slot hold null <em>wherever the program is</em>" is a
     * different one, and {@link GlobalSlotFacts#nullThroughoutGlobals()}
     * is its answer.</p>
     */
    public enum Value {
        /** The slot may hold the null pointer. */
        NULL,
        /** The slot never holds the null pointer. */
        NON_NULL,
        /** Nothing is known about the slot's content. */
        UNKNOWN
    }

    /**
     * The scope key of the file-scope variable whose slot a variable's
     * value designates.
     *
     * <p>Only the variables whose initializer is the address of another
     * file-scope variable appear here: the address of a local, of a
     * string literal or of a heap block designates a place the program
     * does not name.</p>
     */
    private final Map<String, String> pointsTo;

    /** The value of each file-scope variable's own slot. */
    private final Map<String, Value> values;

    /**
     * R422: the scope keys of the variables whose slot holds the null
     * pointer THROUGHOUT the program.
     *
     * <p>It is a question the merged value cannot answer.  The merged
     * value answers "may this slot hold null": a variable that starts
     * out holding an address and is set to null in another function
     * holds null <em>somewhere</em>, and the merged value says so.  This
     * set answers the stricter question - "does this slot hold null
     * wherever the program is" - and it is the one a reader of the
     * variable can rely on: a copy of such a variable is the null
     * pointer, wherever the copy is made.</p>
     */
    private final Set<String> nullThroughout;

    private GlobalSlotFacts(Map<String, String> pointsTo,
                            Map<String, Value> values,
                            Set<String> nullThroughout) {
        this.pointsTo = pointsTo;
        this.values = values;
        this.nullThroughout = nullThroughout;
    }

    /**
     * R422: the variables whose slot holds the null pointer throughout.
     *
     * <p>The slot holds null at every point of the program when its
     * initializer is the null pointer - or it has no initializer at all,
     * and an object with static storage duration is zero-initialised -
     * and every write the program makes into it writes the null pointer
     * too.  A write of anything else means the slot holds something
     * else at some point, and the fact is not a fact about every
     * read.</p>
     *
     * @param initialValues the value each slot holds when the program
     *                      starts
     * @param writes        what the program writes into each slot
     * @return the scope keys of the slots that hold null throughout
     */
    private static Set<String> nullThroughoutOf(Map<String, Value> initialValues,
                                                Map<String, Set<Value>> writes) {
        Set<String> out = new LinkedHashSet<>();
        for (Map.Entry<String, Value> e : initialValues.entrySet()) {
            if (e.getValue() != Value.NULL) continue;
            Set<Value> w = writes.get(e.getKey());
            if (w == null || w.isEmpty()
                    || (w.size() == 1 && w.contains(Value.NULL))) {
                out.add(e.getKey());
            }
        }
        return Collections.unmodifiableSet(out);
    }

    /**
     * The slot facts of the program.
     *
     * @param store  the program's TAC store
     * @param scopes the scope table of the program's file-scope variables
     * @param copies the file-scope variables that are copies of another
     *               one
     * @return the facts
     */
    public static GlobalSlotFacts of(GlobalTACStore store, GlobalVarScopes scopes,
                                      GlobalCopies copies) {
        Map<String, String> pointsTo = new HashMap<>();
        Map<String, Value> values = new HashMap<>();
        // What the assignments write, per variable.  A variable whose
        // writes disagree is unknown.
        Map<String, Set<Value>> writes = new HashMap<>();
        if (store == null) {
            return new GlobalSlotFacts(pointsTo, values, Set.of());
        }

        readInitializers(store, scopes, pointsTo, values);
        // R421: a COPY holds what the variable it copies holds - and it
        // took that value when the program started, so the fact is read
        // before the writes decide anything.
        if (copies != null) readCopies(copies, pointsTo, values);
        readAssignments(store, scopes, writes);

        // R422: the strict answer - "this slot holds null wherever the
        // program is" - is read BEFORE the merge, because the merge
        // replaces the initial values with the merged ones.
        Set<String> nullThroughout = nullThroughoutOf(values, writes);

        for (Map.Entry<String, Set<Value>> e : writes.entrySet()) {
            String key = e.getKey();
            Set<Value> w = e.getValue();
            Value init = values.getOrDefault(key, Value.UNKNOWN);
            if (w.contains(Value.UNKNOWN)) {
                values.put(key, Value.UNKNOWN);
            } else if (w.size() == 1 && w.contains(Value.NULL)) {
                // Every write is the null pointer, so the slot holds it
                // wherever the program is.
                values.put(key, Value.NULL);
            } else if (w.size() == 1 && w.contains(Value.NON_NULL)
                    && init == Value.NON_NULL) {
                // Every write is a value that is not null, and so was
                // the initializer - so the slot never holds null.
                values.put(key, Value.NON_NULL);
            } else {
                // A write that is not null, but an initializer that may
                // be null: the slot may be null before the write runs.
                values.put(key, Value.UNKNOWN);
            }
        }
        return new GlobalSlotFacts(pointsTo, values, nullThroughout);
    }

    /**
     * The initializers of the file-scope variables.
     *
     * <p>The initializer lives in the unit that <em>defines</em> the
     * variable, and the scope key is the one that unit uses - so a unit
     * that only declares the variable agrees with the unit that defines
     * it.</p>
     *
     * <p>R323: a unit that only <b>declares</b> the variable says
     * nothing about its value, and the IR does not tell a declaration
     * from a tentative definition - both carry no initializer.  The
     * program settles it: the unit that gives the variable a value is
     * the one that defines it, and a variable that no unit gives a
     * value to is zero-initialised.  Reading the declaration as
     * "zero-initialised" would overwrite the definition's value with
     * the null pointer, and every reading of the variable would then
     * look like a null dereference.</p>
     */
    private static void readInitializers(GlobalTACStore store,
                                          GlobalVarScopes scopes,
                                          Map<String, String> pointsTo,
                                          Map<String, Value> values) {
        // The variables some unit gives a value to.
        Set<String> withValue = new HashSet<>();
        for (TUCatalogEntry tu : store.allTUs()) {
            if (tu == null || tu.program() == null) continue;
            String file = tu.sourceFile();
            for (TacProgram.GlobalVariable g : tu.program().globals()) {
                if (g == null || g.name() == null) continue;
                if (!(g.type() instanceof TacType.Pointer)) continue;
                String key = scopes.keyOfInFile(g.name(), file);
                if (key == null) continue;
                TacOperand init = g.initializer();
                if (init == null) {
                    // No initializer: this unit says nothing about the
                    // variable's value.  It may be the unit that
                    // defines it - a tentative definition - or a unit
                    // that only declares it; the program decides below.
                    continue;
                }
                withValue.add(key);
                TacOperand.AddressOf addr = TacAddresses.addressOf(init);
                if (addr != null) {
                    if (!addr.designatesNamedObject()) {
                        values.put(key, Value.NON_NULL);
                        continue;
                    }
                    // The address of a file-scope variable of this unit:
                    // reading the slot reads THAT variable's slot.
                    String target = scopes.keyOfInFile(addr.baseName(), file);
                    if (target != null) {
                        pointsTo.put(key, target);
                        // The slot holds an address, so it is not null.
                        values.put(key, Value.NON_NULL);
                    } else {
                        // The address of something the program does not
                        // name: it is an address, and an address is not
                        // null.
                        values.put(key, Value.NON_NULL);
                    }
                    continue;
                }
                if (SafeVarAnalysis.isNullLiteral(init)) {
                    values.put(key, Value.NULL);
                    continue;
                }
                if (GlobalNullFacts.isNonNullConstant(init)) {
                    values.put(key, Value.NON_NULL);
                    continue;
                }
                values.put(key, Value.UNKNOWN);
            }
        }
        // The variables no unit gives a value to: an object with static
        // storage duration and no initializer is zero-initialised, and
        // a zero-initialised pointer is the null pointer.
        for (TUCatalogEntry tu : store.allTUs()) {
            if (tu == null || tu.program() == null) continue;
            String file = tu.sourceFile();
            for (TacProgram.GlobalVariable g : tu.program().globals()) {
                if (g == null || g.name() == null) continue;
                if (!(g.type() instanceof TacType.Pointer)) continue;
                String key = scopes.keyOfInFile(g.name(), file);
                if (key == null || withValue.contains(key)) continue;
                values.putIfAbsent(key, Value.NULL);
            }
        }
    }

    /**
     * R421: a COPY holds what the variable it copies holds.
     *
     * <p>The copy took that value when the program started - the
     * initializer of a file-scope object runs before the program does -
     * so the fact is the <em>initial</em> value of the variable at the
     * bottom of the chain, and the writes the program makes later do
     * not change it.  A copy of a variable that is set to null later
     * still holds the value it started with.</p>
     *
     * <p>Two facts travel along the edge: the value of the slot, and
     * the place that value designates.  A copy of a pointer to a
     * variable that holds the null pointer points at that variable too,
     * and a copy of a pointer that holds a value that is not null holds
     * one too.</p>
     *
     * @param copies   the file-scope variables that are copies
     * @param pointsTo the place each variable's value designates
     * @param values   the value of each variable's own slot
     */
    private static void readCopies(GlobalCopies copies,
                                   Map<String, String> pointsTo,
                                   Map<String, Value> values) {
        for (String key : copies.copyKeys()) {
            String source = copies.sourceOf(key);
            if (source == null) continue;
            Value sourceValue = values.get(source);
            if (sourceValue != null) {
                values.put(key, sourceValue);
            }
            String sourcePoint = pointsTo.get(source);
            if (sourcePoint != null) {
                pointsTo.put(key, sourcePoint);
            }
        }
    }

    /**
     * The assignments the program makes to the file-scope variables.
     *
     * <p>Only the value the write carries matters: a write of the null
     * literal, a write of a value that cannot be null, or a write whose
     * value is not known.</p>
     */
    private static void readAssignments(GlobalTACStore store,
                                        GlobalVarScopes scopes,
                                        Map<String, Set<Value>> writes) {
        for (GlobalFunctionId gid : store.allFunctionIds()) {
            TacFunction fn = store.function(gid).orElse(null);
            if (fn == null) continue;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (!(ins instanceof TacInstruction.Assign asg)) continue;
                    if (!(asg.target() instanceof TacOperand.TacVar dst)) continue;
                    String key = scopes.keyOfInFunction(fn.name(), dst.name());
                    if (key == null) continue;
                    Set<Value> set = writes.computeIfAbsent(key,
                            k -> new HashSet<>());
                    set.add(writtenValue(asg.source(), fn));
                }
            }
        }
    }

    /**
     * The state of a value that is written into a slot.
     */
    private static Value writtenValue(TacOperand source, TacFunction fn) {
        if (source == null) return Value.UNKNOWN;
        if (SafeVarAnalysis.isNullLiteral(fn, source)) return Value.NULL;
        if (NullSourceDetector.isNullSource(source, fn)) return Value.NULL;
        if (GlobalNullFacts.isNonNullConstant(source)) return Value.NON_NULL;
        return Value.UNKNOWN;
    }

    /**
     * The file-scope variable whose slot the variable's value designates.
     *
     * @param scopeKey the scope key of the variable
     * @return the scope key of the variable it points at, or null when
     *     the value designates a place the program does not name
     */
    public String pointsToOf(String scopeKey) {
        if (scopeKey == null) return null;
        return pointsTo.get(scopeKey);
    }

    /**
     * The value of the variable's own slot.
     *
     * @param scopeKey the scope key of the variable
     * @return the state of the slot
     */
    public Value valueOf(String scopeKey) {
        if (scopeKey == null) return Value.UNKNOWN;
        return values.getOrDefault(scopeKey, Value.UNKNOWN);
    }

    /**
     * R422: the scope keys of the variables whose slot holds the null
     * pointer throughout the program.
     *
     * <p>A slot that holds the null pointer holds it wherever the
     * program is: its initializer is the null pointer (or it has no
     * initializer at all, and an object with static storage duration
     * is zero-initialised) and nothing ever writes a value that is not
     * null into it.  A reader of such a variable therefore reads the
     * null pointer - and a copy of it is the null pointer too.</p>
     *
     * <p>The set is the difference between the two halves of the null
     * bridge: a variable that is <em>written</em> null somewhere may or
     * may not be null when it is read, and a variable whose slot holds
     * null is null when it is read.  The first is the caller's business
     * ({@link GlobalNullFacts}); the second is the slot's.</p>
     *
     * @return the scope keys of the variables whose slot holds null
     */
    public Set<String> nullThroughoutGlobals() {
        return nullThroughout;
    }

    /** The states no variable has - the set a reader can compare against. */
    public static Set<Value> allStates() {
        return Collections.unmodifiableSet(EnumSet.allOf(Value.class));
    }
}
