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

import java.util.HashMap;
import java.util.Map;

import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.TUCatalogEntry;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R273: the scope a named object lives in.
 *
 * <p>A storage is identified by a (scope, name) pair, and the scope
 * says <em>where</em> the object lives.  R271 keyed the scope by the
 * function, which is right for a local and wrong for a global: a
 * global is one object however many functions take its address, so
 * {@code &g} in one function and {@code &g} in another were two
 * different storages, and anything that compared the two would
 * conclude that they are different objects.</p>
 *
 * <p>The scope of a named object is therefore:</p>
 * <ul>
 *   <li>the function, for a local;</li>
 *   <li>{@link #GLOBAL_SCOPE}, for a file-scope variable with external
 *       linkage - one object per name, shared by every translation
 *       unit;</li>
 *   <li>{@link #STATIC_SCOPE_PREFIX} plus the file's name, for a
 *       file-scope variable with internal linkage ({@code static}) -
 *       two translation units' statics are two objects.</li>
 * </ul>
 *
 * <p>Two limits are worth writing down.  The IR's address-of operand
 * carries the name and nothing else, so a local that <em>shadows</em> a
 * global of the same name cannot be told apart from it: the file's
 * global table wins, and the local is placed in the global's storage.
 * And the scope of a local does not carry the file, so two
 * translation units' functions that share a name share their locals'
 * storage - a pre-existing limitation that this class does not
 * change.</p>
 */
public final class StorageScopes {

    /** The scope of a file-scope variable with external linkage. */
    public static final String GLOBAL_SCOPE = "global";

    /** The prefix of the scope of a file-scope variable with internal
     *  linkage; the file's name follows the colon. */
    public static final String STATIC_SCOPE_PREFIX = "static:";

    private StorageScopes() {}

    /**
     * The file-scope variables of every translation unit in the store:
     * the file's name to the variable's name and its linkage.
     *
     * <p>The table is built once per analysis.  Reading it needs the
     * translation units, and an analysis that walks every function of
     * the store has already loaded them, so the walk costs one pass
     * and no extra memory.</p>
     */
    public static Map<String, Map<String, TacProgram.Linkage>> allGlobals(
            GlobalTACStore store) {
        Map<String, Map<String, TacProgram.Linkage>> out = new HashMap<>();
        for (TUCatalogEntry tu : store.allTUs()) {
            Map<String, TacProgram.Linkage> names = new HashMap<>();
            for (TacProgram.GlobalVariable g : tu.program().globals()) {
                names.put(g.name(), g.linkage());
            }
            out.put(tu.sourceFile(), names);
        }
        return out;
    }

    /** The file a function belongs to. */
    public static String fileOf(GlobalFunctionId fid) {
        // R407: the namespace of a definition carries the class it
        // belongs to where the file alone does not name it, so the file
        // is read from the id - the id knows the shape of its own
        // namespace, and every reader of it has to agree.
        String file = fid.fileName();
        return file != null ? file : fid.namespace();
    }

    /**
     * The scope a named object lives in.
     *
     * @param name           the object's name
     * @param globals        the file-scope variables of every unit, as
     *                       {@link #allGlobals} returns them
     * @param file           the file the current function belongs to
     * @param currentFunction the current function's name
     */
    public static String scopeOf(String name,
            Map<String, Map<String, TacProgram.Linkage>> globals,
            String file, String currentFunction) {
        Map<String, TacProgram.Linkage> fileGlobals = globals.get(file);
        if (fileGlobals != null) {
            TacProgram.Linkage linkage = fileGlobals.get(name);
            if (linkage != null) {
                return linkage == TacProgram.Linkage.INTERNAL
                        ? STATIC_SCOPE_PREFIX + file
                        : GLOBAL_SCOPE;
            }
        }
        return currentFunction;
    }
}
