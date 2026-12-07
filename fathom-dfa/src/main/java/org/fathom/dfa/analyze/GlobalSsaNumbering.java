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
package org.fathom.dfa.analyze;

import java.util.HashMap;
import java.util.Map;

import org.fathom.dfa.store.GlobalFunctionId;
import org.fathom.dfa.store.InMemoryGlobalTACStore;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacOperand;

/**
 * R6.M1: cross-TU SSA value numbering.
 *
 * <p>The TAC builder assigns SSA versions per function
 * (TacBuilderContext.freshVersion). To do cross-TU data flow — for example
 * to propagate {@code data = NULL} from {@code bad()} in 22a through
 * {@code badSink(int *data)} into 22b — we need a way for a function's
 * parameter {@code data} to be recognized as <em>the same logical value</em>
 * as the call-site argument {@code data} of the caller.</p>
 *
 * <p>This class builds an
 * {@code (GlobalFunctionId, varName) → globalVersion} table at engine startup:
 * it walks each registered function's parameter list and assigns an increasing
 * global version in first-seen order. Two parameters share a global version
 * if and only if their {@code (GlobalFunctionId, varName)} keys collide —
 * i.e. the functions are content-identical ({@link InMemoryGlobalTACStore}
 * deduplicates by content hash, so a helper declared in two TUs shares the
 * same {@code GlobalFunctionId}).</p>
 *
 * <p>Local variables are <em>not</em> assigned a global version by this pass —
 * they remain function-private. Cross-TU local propagation (chasing
 * {@code data = NULL;} in one function to {@code *data} in another) requires
 * call-graph reachability analysis and is deferred past R6.M1.</p>
 *
 * <h3>Usage</h3>
 * <pre>
 *   GlobalSsaNumbering gssn = new GlobalSsaNumbering(store);
 *   int gv = gssn.lookup(fidA, "data");
 *   if (gv >= 0) {
 *       // 'data' in fidA has a global version — look up the
 *       // same-SSA callee parameters in fidB, fidC, ...
 *   }
 * </pre>
 */
public final class GlobalSsaNumbering {

    /** Sentinel value returned by {@link #lookup} when no global version was assigned. */
    public static final int UNNUMBERED = -1;

    /** Composite key {@code "fid.symbol|name"}; deliberately short to avoid
     *  hash overhead on the hot path. */
    private static String key(GlobalFunctionId fid, String varName) {
        return fid.symbol() + "|" + varName;
    }

    private final InMemoryGlobalTACStore store;
    /** {@code (GlobalFunctionId.symbol, varName) → globalVersion}. */
    private final Map<String, Integer> versions = new HashMap<>();

    /** Number of {@code (fid, name)} keys assigned — used for diagnostics and unit tests. */
    private int totalAssigned = 0;

    public GlobalSsaNumbering(InMemoryGlobalTACStore store) {
        this.store = store;
        build();
    }

    /** Walks every registered function and assigns a global version to every
     *  parameter (source order, first-seen wins). */
    private void build() {
        for (GlobalFunctionId fid : store.allFunctionIds()) {
            TacFunction fn = store.function(fid).orElse(null);
            if (fn == null) continue;
            // First-seen assignment: if (fid, name) already has a global version
            // (from an earlier-registered, content-hash-equivalent function), reuse it;
            // otherwise assign the next sequential number.
            for (TacOperand.TacVar param : fn.parameters()) {
                String k = key(fid, param.name());
                if (!versions.containsKey(k)) {
                    versions.put(k, totalAssigned);
                    totalAssigned++;
                }
            }
        }
    }

    /** Returns the global version of {@code (fid, varName)}, or {@link #UNNUMBERED}
     *  if none was assigned. */
    public int lookup(GlobalFunctionId fid, String varName) {
        Integer gv = versions.get(key(fid, varName));
        return gv == null ? UNNUMBERED : gv;
    }

    /** Returns a new {@link TacOperand.TacVar} with the global version attached
     *  (or the original if none was assigned). The original {@code var} is not
     *  modified — Java records are immutable. */
    public TacOperand.TacVar withGlobalVersion(TacOperand.TacVar var,
                                              GlobalFunctionId fid) {
        int gv = lookup(fid, var.name());
        if (gv == UNNUMBERED) return var;
        return new TacOperand.TacVar(var.name(), var.version(),
                                     var.type(), gv);
    }

    /** Diagnostics: total number of {@code (fid, name)} keys assigned. */
    public int assignedCount() { return totalAssigned; }

    /** Diagnostics: number of registered functions scanned. */
    public int functionCount() { return store.allFunctionIds().size(); }
}
