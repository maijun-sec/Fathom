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
import java.util.LinkedHashMap;
import java.util.Map;

import io.github.maijunsec.fathom.dfa.analyze.GlobalLengthSource;
import io.github.maijunsec.fathom.dfa.analyze.StringBoundTracker;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R428: how long is the string behind a file-scope pointer?
 *
 * <p>A string length is a fact about a <em>buffer</em>, and a buffer that
 * lives behind a file-scope pointer was filled in <em>another</em>
 * function:</p>
 *
 * <pre>
 *   void fill(void) { char *b = alloca(100); memset(b, 'A', 99);
 *                      global = b; }        // the length is established HERE
 *   void sink(void) { char *d = global;    // and read HERE
 *                      memcpy(dest, d, strlen(d)); }
 * </pre>
 *
 * <p>The reader of that fact is {@link StringBoundTracker}, and it reads
 * the body of <em>one</em> function - so the length did not travel, and
 * the copy was measured against nothing.  The whole family of the corpus
 * that hands its data over through a file-scope variable was silent
 * because of it.</p>
 *
 * <p>This class is the program-level table: for every file-scope variable
 * of the program it holds the tightest bound on the length of the string
 * that variable's content holds.  It is keyed by the <b>scope key</b> -
 * the same key the taint side uses ({@link GlobalVarScopes}) - so two
 * analyses cannot name the same object differently, and a variable with
 * external linkage is one object for the whole program while a
 * {@code static} one is one object per translation unit.</p>
 *
 * <h3>How the table is built</h3>
 *
 * <p>A <b>writer</b> of a file-scope variable is an assignment to it:
 * {@code global = value}.  The writer says how long the string it stores
 * is, because the tracker of the writer's own body knows the length of
 * the value it stores.  The table takes the <b>tightest</b> of the writers'
 * answers.</p>
 *
 * <p>The tightest is the right rule, and the reason is that the bound is
 * read as an UPPER bound on the size of a copy: a smaller bound only
 * makes the check quieter.  Two writers therefore cannot invent an
 * overflow - the copy is measured against the shorter of the two
 * contents, which is a content the program really can hold.</p>
 *
 * <p>A writer whose length the program does not say is <b>not</b> counted:
 * its content could be longer, and a bound that is too small would hide a
 * real defect.  The bound stays valid as an upper bound - the content
 * that is read comes from one of the writers, and every writer that says
 * anything says it is at most that long - so the table never over-reports.
 * It under-reports instead, which is the safe direction.</p>
 *
 * <h3>What the table does not know</h3>
 *
 * <ul>
 *   <li>The <b>initializer</b> of a variable is not a writer here.  It
 *       runs before the program does, and a writer that runs later
 *       replaces the content - so counting it would only ever make the
 *       bound smaller, and smaller is a missed finding rather than a
 *       wrong one.  A variable that is never written keeps its
 *       initializer's content, and the table says nothing about it.</li>
 *   <li>A writer that changes the <b>content</b> of the buffer in place
 *       ({@code strcat(global, ...)}) is not seen either.  Such a write
 *       can only make the content LONGER, so the table's bound stays an
 *       upper bound - the finding is missed, not invented.</li>
 *   <li>A variable that is written by <b>two</b> functions gets the
 *       tightest of the two answers.  Which of them ran last is a
 *       question about the order of two calls, and this table does not
 *       answer it.</li>
 * </ul>
 *
 * <p>The table is built once per run and shared - see {@link ProgramTables}.
 * A writer's value may itself be a file-scope variable, so the table is
 * built to a <b>fixed point</b>: the rounds repeat until the answers stop
 * changing, and a bounded number of rounds keeps a cycle between two
 * globals from spinning.</p>
 */
public final class GlobalStringLengths implements GlobalLengthSource {

    /** How many rounds the fixed point runs at most. */
    private static final int MAX_ROUNDS = 4;

    /** The scope key -> the tightest narrow length the writers establish. */
    private final Map<String, Long> narrow = new LinkedHashMap<>();

    /** The scope key -> the tightest wide length the writers establish. */
    private final Map<String, Long> wide = new LinkedHashMap<>();

    /** The scope table of the program's file-scope variables. */
    private final GlobalVarScopes scopes;

    private GlobalStringLengths(GlobalVarScopes scopes) {
        this.scopes = scopes;
    }

    /**
     * The lengths of the program's file-scope variables.
     *
     * @param store  the program's TAC store
     * @param scopes the scope table of the program's file-scope variables
     * @return the table
     */
    public static GlobalStringLengths of(GlobalTACStore store,
                                         GlobalVarScopes scopes) {
        GlobalStringLengths current = new GlobalStringLengths(scopes);
        if (store == null || scopes == null) return current;
        for (int round = 0; round < MAX_ROUNDS; round++) {
            GlobalStringLengths next = build(store, scopes, current);
            if (next.sameAs(current)) return current;
            current = next;
        }
        return current;
    }

    /**
     * One round of the table: every writer of every file-scope variable,
     * measured by the tracker of its own function.
     *
     * @param store    the program's TAC store
     * @param scopes   the scope table
     * @param previous the table of the previous round - the trackers of
     *                 this round consult it, so a writer whose value is
     *                 itself a file-scope variable can be measured
     * @return the new table
     */
    private static GlobalStringLengths build(GlobalTACStore store,
                                             GlobalVarScopes scopes,
                                             GlobalLengthSource previous) {
        GlobalStringLengths out = new GlobalStringLengths(scopes);
        for (GlobalFunctionId gid : store.allFunctionIds()) {
            TacFunction fn = store.function(gid).orElse(null);
            if (fn == null) continue;
            StringBoundTracker tracker = StringBoundTracker.forFunction(fn);
            tracker.setGlobalLengths(previous);
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (!(ins instanceof TacInstruction.Assign asg)) continue;
                    if (!(asg.target() instanceof TacOperand.TacVar dst)) continue;
                    String gname = fn.globalRefOf(dst);
                    if (gname == null) continue;
                    String key = scopes.keyOfInFunction(fn.name(), gname);
                    if (key == null) continue;
                    out.record(key, tracker.strlenBoundOf(asg.source()), false);
                    out.record(key, tracker.wcslenBoundOf(asg.source()), true);
                }
            }
        }
        return out;
    }

    /**
     * The tightest length a writer establishes.
     *
     * <p>A writer whose length the program does not say is left out: the
     * bound has to stay an upper bound, and a content that could be
     * longer must not be hidden by a writer that says nothing.</p>
     *
     * @param key   the scope key of the file-scope variable
     * @param bound the length the writer establishes
     * @param wide  true for the wide length
     */
    private void record(String key, long bound, boolean wide) {
        if (bound == StringBoundTracker.UNKNOWN_BOUND || bound <= 0) return;
        Map<String, Long> map = wide ? this.wide : this.narrow;
        Long current = map.get(key);
        if (current == null || bound < current) {
            map.put(key, bound);
        }
    }

    /**
     * The tightest bound on the length of the string the file-scope
     * variable's content holds.
     *
     * @param fn   the function the use is in
     * @param var  the variable the use is of
     * @param wide true for the wide length
     * @return the bound, or {@link StringBoundTracker#UNKNOWN_BOUND}
     */
    @Override
    public long boundOf(TacFunction fn, TacOperand.TacVar var, boolean wide) {
        if (fn == null || var == null || scopes == null) {
            return StringBoundTracker.UNKNOWN_BOUND;
        }
        String gname = fn.globalRefOf(var);
        if (gname == null) return StringBoundTracker.UNKNOWN_BOUND;
        String key = scopes.keyOfInFunction(fn.name(), gname);
        if (key == null) return StringBoundTracker.UNKNOWN_BOUND;
        Long bound = (wide ? this.wide : this.narrow).get(key);
        return bound == null ? StringBoundTracker.UNKNOWN_BOUND : bound;
    }

    /** The narrow lengths, keyed by scope key. */
    public Map<String, Long> narrowBounds() {
        return Collections.unmodifiableMap(narrow);
    }

    /** The wide lengths, keyed by scope key. */
    public Map<String, Long> wideBounds() {
        return Collections.unmodifiableMap(wide);
    }

    /**
     * Whether two tables say the same thing.
     *
     * @param other the other table
     * @return true when the answers are the same
     */
    private boolean sameAs(GlobalStringLengths other) {
        return narrow.equals(other.narrow) && wide.equals(other.wide);
    }
}
