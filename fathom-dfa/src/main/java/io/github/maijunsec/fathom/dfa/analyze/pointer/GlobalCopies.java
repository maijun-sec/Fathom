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
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.TUCatalogEntry;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R421: the file-scope variables that are COPIES of another one.
 *
 * <p>A file-scope pointer may be initialised from another file-scope
 * pointer: {@code static char **g_copy = g_pp;}.  The initializer
 * names the variable whose value the copy takes - so the copy is an
 * EDGE, and the edge is a fact about the program that the IR carries
 * (R420).</p>
 *
 * <p><b>Why the edge has to be read.</b>  A copy holds what the variable
 * it copies holds: the same value, and the same place.  Without the
 * edge, a copy of a pointer to a variable that holds the null pointer
 * points at nothing, and a copy of a pointer that holds a value that is
 * not null looks like a pointer of unknown provenance - so the engine
 * misses the first and reports the second.</p>
 *
 * <p><b>Why the chain is resolved here.</b>  The copy of a copy of a copy
 * still holds the value at the bottom, so the question is not "which
 * variable does this one copy?" but "which variable does this one
 * ultimately take its value from?".  The chain is followed once, here,
 * and every reader of the shape gets the same answer - a shape read
 * twice is a shape read wrongly twice.</p>
 *
 * <p>Everything is keyed by the <b>scope key</b> of the variable - the
 * same key the taint side uses ({@link GlobalVarScopes}) - so two
 * analyses cannot name the same object differently.</p>
 */
public final class GlobalCopies {

    /** How many copies a chain may have before it counts as a cycle. */
    private static final int MAX_CHAIN = 32;

    /** The scope key of a copy, to the scope key of the variable it copies. */
    private final Map<String, String> edge;

    private GlobalCopies(Map<String, String> edge) {
        this.edge = edge;
    }

    /**
     * The copies of the program's file-scope variables.
     *
     * @param store  the program's TAC store
     * @param scopes the scope table of the program's file-scope variables
     * @return the copies
     */
    public static GlobalCopies of(GlobalTACStore store, GlobalVarScopes scopes) {
        Map<String, String> edges = new HashMap<>();
        if (store == null || scopes == null) return new GlobalCopies(edges);
        for (TUCatalogEntry tu : store.allTUs()) {
            if (tu == null || tu.program() == null) continue;
            String file = tu.sourceFile();
            for (TacProgram.GlobalVariable g : tu.program().globals()) {
                if (g == null || g.name() == null) continue;
                // R420: the initializer of a COPY is the VARIABLE it
                // takes its value from - and it is the only shape that
                // carries a variable rather than a constant.
                TacOperand init = g.initializer();
                if (!(init instanceof TacOperand.TacVar tv)) continue;
                String key = scopes.keyOfInFile(g.name(), file);
                if (key == null) continue;
                String source = scopes.keyOfInFile(tv.name(), file);
                // A variable that copies itself says nothing, and a
                // source the program does not name is not a copy of a
                // file-scope variable at all.
                if (source == null || source.equals(key)) continue;
                edges.putIfAbsent(key, source);
            }
        }
        return new GlobalCopies(edges);
    }

    /**
     * The variable whose value this one takes.
     *
     * <p>The chain is followed to its end, so the answer is the
     * variable at the bottom - the one whose own initializer states the
     * value.  A variable that copies nothing has no answer, and neither
     * has a chain that never ends.</p>
     *
     * @param scopeKey the scope key of the variable
     * @return the scope key of the variable it takes its value from, or
     *         null when it copies nothing
     */
    public String sourceOf(String scopeKey) {
        if (scopeKey == null) return null;
        String current = scopeKey;
        for (int step = 0; step < MAX_CHAIN; step++) {
            String next = edge.get(current);
            if (next == null) {
                // The chain ends here.  A variable that copies nothing
                // is its own answer - and the answer is "nothing".
                return current.equals(scopeKey) ? null : current;
            }
            current = next;
        }
        // The chain never ends: the program states a cycle, and the
        // value of a cycle is not a fact.
        return null;
    }

    /**
     * Whether this variable copies another one.
     *
     * @param scopeKey the scope key of the variable
     * @return true when the variable takes its value from another
     *         file-scope variable
     */
    public boolean isCopy(String scopeKey) {
        return sourceOf(scopeKey) != null;
    }

    /**
     * The scope keys of the variables that are copies.
     *
     * @return the keys, as an unmodifiable set
     */
    public Set<String> copyKeys() {
        return Collections.unmodifiableSet(edge.keySet());
    }
}
