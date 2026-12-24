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
package io.github.maijunsec.fathom.dfa.analyze.pointer;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.NullSourceDetector;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.TUCatalogEntry;
import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R320: the null facts about the program's file-scope variables.
 *
 * <p>A file-scope pointer that is initialised with the address of an
 * object - {@code char *g = &storage;} - holds a value that is <em>not
 * null</em>, and the fact is about the <em>program</em>: the
 * initializer is read once, at the start of the program, and every
 * function that reads the global reads the same value.  Nothing inside
 * the reading function says so, and the conservative fallback of the
 * null checker ("the IR does not show where this pointer came from, so
 * it may be null") fires on it.</p>
 *
 * <p>This class holds the two facts the question needs, both keyed by
 * the <b>scope key</b> of the variable - the same key the taint side
 * uses ({@link GlobalVarScopes}), so two analyses cannot name the same
 * object differently:</p>
 *
 * <ul>
 *   <li><b>the initializer is not null</b> - the global starts out
 *       holding the address of an object ({@code char *g = &storage;},
 *       {@code char *g = arr;}, {@code char *g = "abc";}), so it is
 *       not null;</li>
 *   <li><b>somewhere in the program the global is assigned null</b> -
 *       the value can change, so the first fact no longer holds.</li>
 * </ul>
 *
 * <p>The two facts are read together: a global is known not to be null
 * when its initializer is an address <em>and</em> nothing assigns null
 * to it.  The second half is not decoration: a global that starts out
 * holding an address and is set to null in another function may well
 * be null at the point it is read, and a checker that only looked at
 * the initializer would miss the defect.</p>
 *
 * <p>The table is a property of the program, so it is built once per
 * run and shared - see {@link ProgramTables}.  The scan it needs (the
 * assignments of null) is the scan the null checker used to do for
 * itself, so the program is not walked one more time than before.</p>
 */
public final class GlobalNullFacts {

    /** The scope keys of the globals that are assigned null somewhere. */
    private final Set<String> nullAssigned = new LinkedHashSet<>();

    /**
     * The scope keys of the globals whose initializer is a value that is
     * not null.
     *
     * <p>R321: that is more than an address: a string literal is an
     * address too, and the TAC represents it by its text.</p>
     */
    private final Set<String> nonNullInitial = new LinkedHashSet<>();

    private GlobalNullFacts() { }

    /**
     * The null facts of the program.
     *
     * @param store  the program's TAC store
     * @param scopes the scope table of the program's file-scope variables
     * @param copies the file-scope variables that are copies of another
     *               one
     * @return the facts
     */
    public static GlobalNullFacts of(GlobalTACStore store, GlobalVarScopes scopes,
                                     GlobalCopies copies) {
        GlobalNullFacts facts = new GlobalNullFacts();
        if (store == null) return facts;
        facts.readInitializers(store, scopes, copies);
        facts.readNullAssignments(store, scopes);
        return facts;
    }

    /**
     * The globals whose initializer is a value that is not null.
     *
     * <p>The initializer lives in the unit that <em>defines</em> the
     * global, and the scope key is the one the defining unit uses - so
     * a unit that only declares the global agrees with the unit that
     * defines it.</p>
     *
     * <p>R421: a COPY of another file-scope variable starts out holding
     * what that variable holds - the initializer of a file-scope object
     * runs before the program does - so a copy of a global whose
     * initializer is not null starts out not null too.  The fact the
     * program states about the copy is not "the initializer is a
     * constant" but "the initializer is the value of that variable",
     * and the two meet here.</p>
     */
    private void readInitializers(GlobalTACStore store, GlobalVarScopes scopes,
                                  GlobalCopies copies) {
        for (TUCatalogEntry tu : store.allTUs()) {
            if (tu == null || tu.program() == null) continue;
            String file = tu.sourceFile();
            for (TacProgram.GlobalVariable g : tu.program().globals()) {
                if (g == null || g.name() == null) continue;
                if (!isNonNullConstant(g.initializer())) continue;
                String key = scopes.keyOfInFile(g.name(), file);
                if (key != null) nonNullInitial.add(key);
            }
        }
        if (copies == null) return;
        for (String key : copies.copyKeys()) {
            String source = copies.sourceOf(key);
            if (source == null) continue;
            if (nonNullInitial.contains(source)) nonNullInitial.add(key);
        }
    }

    /**
     * R321: whether the initializer is a constant that is not null.
     *
     * <p>Three shapes, and they are all the same fact - the pointer
     * starts out holding something that cannot be null:</p>
     *
     * <ul>
     *   <li>an <b>address</b> ({@code &storage}, or the decay of an
     *       array) - the address of an object;</li>
     *   <li>a <b>string literal</b> - the TAC represents it by its
     *       text, and the literal's address is never null;</li>
     *   <li>a <b>non-zero number</b> - a pointer that is not the null
     *       pointer.</li>
     * </ul>
     *
     * <p>The null pointer constant (0) is the one value that is NOT
     * known not to be null, and it is the one the second fact of this
     * class is about: a global that is initialised with a non-null
     * value and set to null somewhere else is null at the point it is
     * read.</p>
     *
     * <p>R323: the test is shared with {@link GlobalSlotFacts}, which
     * asks the same question about the same initializers - one reader
     * for one shape.</p>
     */
    static boolean isNonNullConstant(TacOperand init) {
        if (init == null) return false;
        if (TacAddresses.addressOf(init) != null) return true;
        if (!(init instanceof TacOperand.TacConst c)) return false;
        Object value = c.value();
        if (value instanceof String) return true;
        if (value instanceof Number n) return n.longValue() != 0L;
        return false;
    }

    /**
     * The globals that are assigned null somewhere in the program.
     *
     * <p>This is the scan the null checker used to do for itself.  It
     * is a property of the program, so it belongs here.</p>
     */
    private void readNullAssignments(GlobalTACStore store, GlobalVarScopes scopes) {
        for (GlobalFunctionId gid : store.allFunctionIds()) {
            TacFunction fn = store.function(gid).orElse(null);
            if (fn == null) continue;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (!(ins instanceof TacInstruction.Assign asg)) continue;
                    if (!(asg.target() instanceof TacOperand.TacVar dst)) continue;
                    if (!NullSourceDetector.isNullSource(asg.source(), fn)) continue;
                    String key = scopes.keyOfInFunction(fn.name(), dst.name());
                    if (key != null) nullAssigned.add(key);
                }
            }
        }
    }

    /**
     * Whether the global is known to hold a value that is not null.
     *
     * @param scopeKey the scope key of the global
     * @return true when the global starts out holding an address and
     *         nothing assigns null to it
     */
    public boolean isKnownNonNull(String scopeKey) {
        if (scopeKey == null) return false;
        return nonNullInitial.contains(scopeKey)
                && !nullAssigned.contains(scopeKey);
    }

    /**
     * The scope keys of the globals that are assigned null somewhere.
     */
    public Set<String> nullAssignedGlobals() {
        return Collections.unmodifiableSet(nullAssigned);
    }

    /**
     * The scope keys of the globals whose initializer is not null.
     */
    public Set<String> nonNullInitialGlobals() {
        return Collections.unmodifiableSet(nonNullInitial);
    }
}
