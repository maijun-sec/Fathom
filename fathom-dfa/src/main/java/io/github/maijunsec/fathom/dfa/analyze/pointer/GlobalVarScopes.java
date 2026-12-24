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
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R279: the file-scope variables of a program, and the key each one's
 * taint is stored under.
 *
 * <p>R422 found the file-scope variables by a name heuristic - a name
 * of at least 25 characters that contains an underscore - because
 * nothing in the analysis said which names were file-scope.  The IR
 * does say: the TAC records every file-scope variable of every
 * translation unit in {@link TacProgram#globals()}, and a declaration
 * in a unit that does not <em>define</em> the variable is recorded as
 * well, so the table answers on both sides of a flow that crosses a
 * file boundary.</p>
 *
 * <p>A name alone is not an object, so the key is the <em>scope</em> of
 * the variable together with its name.  A file-scope variable with
 * internal linkage ({@code static}) is one object per translation unit
 * and its key carries the file it belongs to; one with external
 * linkage is one object for the whole program and its key does not.
 * Two units that name the same external variable therefore share the
 * key, which is what lets a taint cross a file boundary.</p>
 *
 * <p>Two limits are worth writing down.  The IR's address-of operand
 * carries the name and nothing else, so a local that <em>shadows</em> a
 * file-scope variable of the same name cannot be told apart from it,
 * and the file's table wins.  And the table holds the names of
 * <em>functions</em> too, because a declaration of a function is
 * recorded the same way a declaration of a variable is; the names of
 * the program's own functions are therefore left out.</p>
 */
public final class GlobalVarScopes {

    /** The prefix of the key of a file-scope variable with external linkage. */
    public static final String GLOBAL_PREFIX = StorageScopes.GLOBAL_SCOPE + "#";

    /** The prefix of the key of a file-scope variable with internal linkage. */
    public static final String STATIC_PREFIX = StorageScopes.STATIC_SCOPE_PREFIX + "#";

    /** The file a name belongs to, to the variable's name, to its key. */
    private final Map<String, Map<String, String>> keyByFile;

    /** The name of a function, to the file it belongs to. */
    private final Map<String, String> fileByFunction;

    private GlobalVarScopes(Map<String, Map<String, String>> keyByFile,
                             Map<String, String> fileByFunction) {
        this.keyByFile = keyByFile;
        this.fileByFunction = fileByFunction;
    }

    /**
     * The file-scope variables of every unit in the store.
     *
     * <p>The table is built once per analysis.  The store has already
     * loaded every unit by the time an analysis walks a function, so
     * the walk costs one pass over the units and one over the
     * functions.</p>
     */
    public static GlobalVarScopes of(GlobalTACStore store) {
        Map<String, Map<String, String>> keyByFile = new HashMap<>();
        Map<String, String> fileByFunction = new HashMap<>();
        if (store == null) {
            return new GlobalVarScopes(keyByFile, fileByFunction);
        }
        // A declaration of a function is recorded in the global table
        // the same way a declaration of a variable is, so the names of
        // the program's own functions are collected first and left out
        // of the variable table.
        Set<String> functionNames = new HashSet<>();
        for (GlobalFunctionId id : store.allFunctionIds()) {
            TacFunction fn = store.function(id).orElse(null);
            if (fn == null) continue;
            String file = StorageScopes.fileOf(id);
            if (fn.name() != null) {
                functionNames.add(fn.name());
                fileByFunction.putIfAbsent(fn.name(), file);
            }
            if (fn.qualifiedName() != null) {
                functionNames.add(fn.qualifiedName());
                fileByFunction.putIfAbsent(fn.qualifiedName(), file);
            }
        }
        Map<String, Map<String, TacProgram.Linkage>> globals =
                StorageScopes.allGlobals(store);
        for (Map.Entry<String, Map<String, TacProgram.Linkage>> unit
                : globals.entrySet()) {
            String file = unit.getKey();
            Map<String, String> keys = new HashMap<>();
            for (String name : unit.getValue().keySet()) {
                if (functionNames.contains(name)) continue;
                String scope = StorageScopes.scopeOf(name, globals, file, null);
                if (scope == null) continue;
                keys.put(name, scope + "#" + name);
            }
            keyByFile.put(file, keys);
        }
        return new GlobalVarScopes(keyByFile, fileByFunction);
    }

    /**
     * The key the taint of a file-scope variable is stored under.
     *
     * @param name  the variable's name
     * @param file  the file the use is in
     * @return the key, or null when the name is not a file-scope
     *         variable of that file
     */
    public String keyOfInFile(String name, String file) {
        if (name == null || file == null) return null;
        Map<String, String> keys = keyByFile.get(file);
        if (keys == null) return null;
        return keys.get(name);
    }

    /**
     * The key the taint of a file-scope variable is stored under, for a
     * use inside a function of the program.
     *
     * @param functionName the name of the function the use is in
     * @param name         the variable's name
     * @return the key, or null when the name is not a file-scope
     *         variable of that function's file
     */
    public String keyOfInFunction(String functionName, String name) {
        String file = fileByFunction.get(functionName);
        if (file == null) return null;
        return keyOfInFile(name, file);
    }

    /**
     * The file a function of the program belongs to.
     *
     * @param functionName the function's name
     * @return the file, or null when the program has no such function
     */
    public String fileOfFunction(String functionName) {
        return fileByFunction.get(functionName);
    }

    /**
     * The name a key belongs to.
     *
     * @param key the key
     * @return the variable's name, or null when the key is not one of
     *         this table's
     */
    public String nameOfKey(String key) {
        if (key == null) return null;
        int hash = key.indexOf('#');
        if (hash < 0) return null;
        return key.substring(hash + 1);
    }
}
