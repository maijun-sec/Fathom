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
package io.github.maijunsec.fathom.dfa.cg;

import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;

/**
 * Interprocedural call graph with reverse edges (callers → callees and
 * callees → callers), plus a fast lookup of a function's parameter and
 * return-value SSA variables.
 *
 * <p>The call graph is built from the TAC store's cross-TU call graph.
 * Queries are cheap — analysis code consults it on every step.</p>
 */
public final class CallGraph {

    private final GlobalTACStore store;
    private final Map<GlobalFunctionId, Map<TacOperand.TacVar, Integer>> paramIndex = new HashMap<>();

    public CallGraph(GlobalTACStore store) {
        this.store = Objects.requireNonNull(store, "store");
    }

    /**
     * The direct callees of {@code caller} — the set of function ids
     * reached by name through {@code Call} / {@code Invoke} /
     * {@code VariadicCall} inside {@code caller}.
     */
    public java.util.Set<GlobalFunctionId> calleesOf(GlobalFunctionId caller) {
        return store.callGraph().getOrDefault(caller, java.util.Set.of());
    }

    /** Reverse edge: which functions called {@code callee}? */
    public java.util.Set<GlobalFunctionId> callersOf(GlobalFunctionId callee) {
        java.util.Set<GlobalFunctionId> callers = new java.util.HashSet<>();
        for (var e : store.callGraph().entrySet()) {
            if (e.getValue().contains(callee)) callers.add(e.getKey());
        }
        return callers;
    }

    /** All function ids in the program. */
    public java.util.Set<GlobalFunctionId> allFunctions() {
        return store.allFunctionIds();
    }

    /**
     * Cache: for each parameter SSA variable, its position in its
     * function's parameter list. Computed lazily.
     */
    public int parameterIndex(GlobalFunctionId id, TacOperand.TacVar param) {
        return paramIndex.computeIfAbsent(id, k -> {
            Map<TacOperand.TacVar, Integer> m = new HashMap<>();
            TacFunction fn = store.function(k).orElse(null);
            if (fn != null) {
                int i = 0;
                for (TacOperand.TacVar p : fn.parameters()) m.put(p, i++);
            }
            return m;
        }).getOrDefault(param, -1);
    }
}
