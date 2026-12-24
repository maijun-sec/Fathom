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
package io.github.maijunsec.fathom.dfa.context;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;

/**
 * R29: the "call string key" used by context-sensitive analysis.
 *
 * <p>In k-CFA, every function call site extends the context. A ContextKey
 * records the "call stack" (in call order) from the entry down to the
 * current call point. {@link #depth()} is capped at {@code k}: when the
 * chain would exceed k, the older entries are dropped (keeping the most
 * recent k calls).
 *
 * <p>Main usage modes:
 * <ol>
 *   <li><b>k=0 (context-insensitive)</b>: every ContextKey equals
 *       {@link #EMPTY}; a single global context.</li>
 *   <li><b>k=1 (1-CFA)</b>: the ContextKey keeps the immediate caller's
 *       id; the same function called from different callers yields
 *       different contexts.</li>
 *   <li><b>k=N</b>: keeps the chain of the most recent N callers.</li>
 * </ol>
 *
 * <p>Note: the context in k-CFA is only a caller chain (call string), not
 * any data-flow information. Data-flow-sensitive contexts (k-object
 * sensitivity / type sensitivity) are R30 field-sensitivity work.
 *
 * <p>ContextKey is an immutable value. Many (function, context) pairs
 * share the same ContextKey instance; use {@link #intern(FunctionId)} so
 * the builder deduplicates automatically.
 */
public final class ContextKey {

    /** Top-level / no-caller context (context-insensitive baseline). */
    public static final ContextKey EMPTY = new ContextKey(Collections.emptyList());

    /** Context depth upper bound (the k of k-CFA). */
    public static final int MAX_DEPTH = 32;

    /** Caller chain -- list[0] is the earliest caller, list[size-1] is the most recent. */
    private final List<GlobalFunctionId> callString;

    private final int hash;

    private ContextKey(List<GlobalFunctionId> callString) {
        if (callString.size() > MAX_DEPTH) {
            throw new IllegalArgumentException(
                    "ContextKey too deep: " + callString.size() + " > " + MAX_DEPTH);
        }
        this.callString = List.copyOf(callString);
        this.hash = computeHash(this.callString);
    }

    /** Current context depth (the effective k of k-CFA). 0 = EMPTY. */
    public int depth() {
        return callString.size();
    }

    /** Immutable view of the caller chain. */
    public List<GlobalFunctionId> callString() {
        return callString;
    }

    /** Most recent caller (depth 0 -> null). */
    public GlobalFunctionId lastCaller() {
        if (callString.isEmpty()) return null;
        return callString.get(callString.size() - 1);
    }

    /**
     * Append a caller to the current context, truncating to k.
     *
     * <p>If the append would push past {@link #MAX_DEPTH}, the chain is
     * truncated to the most recent MAX_DEPTH entries. The k passed by the
     * caller controls the semantic "context depth upper bound".
     */
    public ContextKey push(GlobalFunctionId caller, int k) {
        if (caller == null) return this;
        if (k <= 0) return EMPTY; // context-insensitive mode is always EMPTY
        List<GlobalFunctionId> next = new ArrayList<>(callString.size() + 1);
        next.addAll(callString);
        next.add(caller);
        // truncate to k
        while (next.size() > k) {
            next.remove(0);
        }
        return new ContextKey(next);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof ContextKey that)) return false;
        return callString.equals(that.callString);
    }

    @Override
    public int hashCode() {
        return hash;
    }

    @Override
    public String toString() {
        if (callString.isEmpty()) return "ctx[]";
        StringBuilder sb = new StringBuilder("ctx[");
        for (int i = 0; i < callString.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append(callString.get(i).symbol());
        }
        return sb.append("]").toString();
    }

    private static int computeHash(List<GlobalFunctionId> cs) {
        int h = 1;
        for (GlobalFunctionId f : cs) h = 31 * h + f.hashCode();
        return h;
    }

    // ---------- intern table (shared instance for the same callString) ----------

    private static final java.util.concurrent.ConcurrentHashMap<List<GlobalFunctionId>, ContextKey> INTERN =
            new java.util.concurrent.ConcurrentHashMap<>();

    // R194: bound the intern table so that deep call chains on
    // big codebases (e.g. openssl with thousands of mutually-
    // recursive functions) cannot blow up JVM heap. When the
    // table size exceeds this threshold, fall back to creating a
    // fresh ContextKey (no interning) so we still produce a
    // correct key — just without the dedup benefit. The default
    // 8192 is empirically plenty for openssl/crypto/ (9411
    // functions, k=2): the same context chain is queried from
    // many sites, so even a capped table catches the vast
    // majority of duplicates.
    private static final int R194_INTERN_CAP = 8192;
    private static final java.util.concurrent.atomic.AtomicInteger
            R194_INTERN_SIZE = new java.util.concurrent.atomic.AtomicInteger(0);

    /** Build directly from a List (used for dedup / sharing). */
    public static ContextKey of(List<GlobalFunctionId> callString) {
        if (callString.isEmpty()) return EMPTY;
        // truncate
        List<GlobalFunctionId> key = callString.size() > MAX_DEPTH
                ? callString.subList(callString.size() - MAX_DEPTH, callString.size())
                : callString;
        // R194: bounded interning. Try the map only while it is
        // under the cap; past the cap, skip the lookup and just
        // allocate. The "skip" path is O(1) for the size check
        // (atomic int) and avoids the expensive List.copyOf
        // allocation when the cap is saturated.
        if (R194_INTERN_SIZE.get() < R194_INTERN_CAP) {
            List<GlobalFunctionId> copy = List.copyOf(key);
            ContextKey existing = INTERN.get(copy);
            if (existing != null) return existing;
            // R194: under cap — try to add. If we lose the race
            // against another thread that already added the same
            // key, the existing entry wins. If we win, increment
            // the size counter. Past the cap, just return a fresh
            // key (callers still get a valid ContextKey).
            ContextKey prev = INTERN.putIfAbsent(copy,
                    new ContextKey(copy));
            if (prev != null) return prev;
            R194_INTERN_SIZE.incrementAndGet();
            return INTERN.get(copy);
        }
        return new ContextKey(List.copyOf(key));
    }

    /** Convenience: a single-caller context. */
    public static ContextKey of(GlobalFunctionId single) {
        return single == null ? EMPTY : of(List.of(single));
    }
}
