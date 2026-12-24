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

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.TUCatalogEntry;
import io.github.maijunsec.fathom.tac.ir.TacFunction;

/**
 * The functions of a program, read two ways.
 *
 * <p>The two readers answer two different questions, and they do not
 * give the same answer:</p>
 *
 * <ul>
 *   <li>{@link #all(GlobalTACStore)} - <em>every</em> function of every
 *       translation unit.  The store's own ids carry the source file,
 *       so two units whose functions share a name stay apart.</li>
 *   <li>{@link #byTranslationUnit(GlobalTACStore)} - the functions of
 *       the units, one entry per unit, so a caller can ask about one
 *       unit (a class and its methods live in one unit).</li>
 * </ul>
 *
 * <p>R374: the catalog's entries are keyed by a content hash, so two
 * translation units whose functions share a name and a body can collapse
 * into one entry - and a unit then disappears from the program.  The
 * store's ids do not have that problem, so the whole-program reader
 * goes through them.</p>
 */
public final class ProgramFunctions {

    private ProgramFunctions() { }

    /**
     * Every function of every translation unit of the store.
     *
     * @param store the store the program is in
     * @return the functions, in the store's own order
     */
    public static List<TacFunction> all(GlobalTACStore store) {
        List<TacFunction> out = new ArrayList<>();
        if (store == null) return out;
        for (GlobalFunctionId id : store.allFunctionIds()) {
            store.function(id).ifPresent(out::add);
        }
        return out;
    }

    /**
     * The functions of the translation units, one entry per unit.
     *
     * <p>The catalog is the only reader that knows which functions
     * belong to one unit - the store's index is keyed by the function's
     * name, so a unit's second definition of a name is not reachable
     * through it.</p>
     *
     * @param store the store the program is in
     * @return the functions, unit by unit
     */
    public static List<TacFunction> byTranslationUnit(GlobalTACStore store) {
        List<TacFunction> out = new ArrayList<>();
        if (store == null) return out;
        for (TUCatalogEntry entry : store.catalog().distinctEntries()) {
            out.addAll(entry.program().functions());
        }
        return out;
    }
}
