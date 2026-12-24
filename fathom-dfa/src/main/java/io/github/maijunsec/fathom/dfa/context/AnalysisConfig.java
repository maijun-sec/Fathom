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

import java.util.Objects;

/**
 * R29: configurable context-sensitivity of the DFA engine.
 *
 * <p>Three adjustable tiers:
 * <ol>
 *   <li><b>{@link Sensitivity#CONTEXT_INSENSITIVE}</b> (default) -- a single
 *       global context. All function instances share one summary; behavior
 *       is compatible with R5-R28.</li>
 *   <li><b>{@link Sensitivity#CALL_STRING_1} / _2 / _3 / ...</b> -- k-CFA:
 *       functions are distinguished by (functionId, last-k-callers). k=1
 *       is 1-CFA; the same function called from different callers counts
 *       as different instances, each with its own summary.</li>
 * </ol>
 *
 * <p>Note: larger k gives more precision but memory and time grow
 * exponentially (each extra context layer adds another set of function
 * summaries). k&lt;=3 is recommended; for the Juliet test suite k=1 usually
 * already removes 80%+ of cross-function false positives.
 */
public final class AnalysisConfig {

    public enum Sensitivity {
        /** k=0: context-insensitive (baseline). */
        CONTEXT_INSENSITIVE(0),
        /** k=1: 1-CFA, distinguished by most recent caller. */
        CALL_STRING_1(1),
        /** k=2: 2-CFA, distinguished by the most recent two callers. */
        CALL_STRING_2(2),
        /** k=3: 3-CFA, distinguished by the most recent three callers. */
        CALL_STRING_3(3);

        public final int k;
        Sensitivity(int k) { this.k = k; }

        public static Sensitivity ofK(int k) {
            if (k <= 0) return CONTEXT_INSENSITIVE;
            return switch (k) {
                case 1 -> CALL_STRING_1;
                case 2 -> CALL_STRING_2;
                case 3 -> CALL_STRING_3;
                default -> throw new IllegalArgumentException(
                        "k must be 0..3 (got " + k + "); use AnalysisConfig.builder().k(" + k + ")");
            };
        }
    }

    private final int k; // 0=insensitive, 1..N=k-CFA
    private final int maxCloningPerFunction; // explosion guard: max clones per function
    private final boolean contextSensitiveTaint;
    private final boolean contextSensitiveAlias;

    private AnalysisConfig(Builder b) {
        if (b.k < 0) throw new IllegalArgumentException("k must be >= 0; got " + b.k);
        if (b.k > ContextKey.MAX_DEPTH) {
            throw new IllegalArgumentException("k must be <= " + ContextKey.MAX_DEPTH
                    + "; got " + b.k);
        }
        this.k = b.k;
        this.maxCloningPerFunction = b.maxCloningPerFunction;
        this.contextSensitiveTaint = b.contextSensitiveTaint;
        this.contextSensitiveAlias = b.contextSensitiveAlias;
    }

    public int k() { return k; }
    public int maxCloningPerFunction() { return maxCloningPerFunction; }
    public boolean contextSensitiveTaint() { return contextSensitiveTaint; }
    public boolean contextSensitiveAlias() { return contextSensitiveAlias; }

    /** Whether context-sensitive mode is enabled (k>0). */
    public boolean isContextSensitive() { return k > 0; }

    /** Default config: context-insensitive (matches R28 behaviour). */
    public static final AnalysisConfig DEFAULT = builder().build();

    public static Builder builder() { return new Builder(); }

    @Override
    public String toString() {
        return "AnalysisConfig{k=" + k
                + ", maxCloning=" + maxCloningPerFunction
                + ", taint=" + contextSensitiveTaint
                + ", alias=" + contextSensitiveAlias + "}";
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof AnalysisConfig that)) return false;
        return k == that.k
                && maxCloningPerFunction == that.maxCloningPerFunction
                && contextSensitiveTaint == that.contextSensitiveTaint
                && contextSensitiveAlias == that.contextSensitiveAlias;
    }

    @Override
    public int hashCode() {
        return Objects.hash(k, maxCloningPerFunction, contextSensitiveTaint, contextSensitiveAlias);
    }

    public static final class Builder {
        private int k = 0; // default insensitive
        private int maxCloningPerFunction = 32; // guard against context explosion
        private boolean contextSensitiveTaint = true;
        private boolean contextSensitiveAlias = false;

        public Builder k(int k) { this.k = k; return this; }
        public Builder sensitivity(Sensitivity s) {
            this.k = s.k;
            return this;
        }
        public Builder maxCloningPerFunction(int n) {
            this.maxCloningPerFunction = n;
            return this;
        }
        public Builder contextSensitiveTaint(boolean b) {
            this.contextSensitiveTaint = b;
            return this;
        }
        public Builder contextSensitiveAlias(boolean b) {
            this.contextSensitiveAlias = b;
            return this;
        }
        public AnalysisConfig build() { return new AnalysisConfig(this); }
    }
}
