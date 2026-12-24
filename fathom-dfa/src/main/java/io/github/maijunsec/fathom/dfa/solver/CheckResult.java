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
package io.github.maijunsec.fathom.dfa.solver;

import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * The solver verdict for a single
 * {@link SuspiciousPath}.
 *
 * <p>In v1 the verdict is one of:</p>
 * <ul>
 *   <li>{@link Kind#SAT} &mdash; the path is feasible: the source can reach
 *       the sink and the sink's condition is satisfiable. A counter-example
 *       model may be present.</li>
 *   <li>{@link Kind#UNSAT} &mdash; the path is infeasible: the constraint
 *       set is unsatisfiable, so the bug cannot actually be triggered.
 *       Skip the finding.</li>
 *   <li>{@link Kind#UNKNOWN} &mdash; the solver cannot decide (timeout,
 *       unsupported expression shape, Z3 not on classpath). Conservative
 *       default: emit a low-severity finding.</li>
 *   <li>{@link Kind#UNAVAILABLE} &mdash; Z3 is not on the classpath. The
 *       interpreter falls back to a no-op; the engine emits a finding
 *       without Z3 confirmation.</li>
 * </ul>
 */
public record CheckResult(Kind kind, Map<String, String> counterExample) {

    public enum Kind { SAT, UNSAT, UNKNOWN, UNAVAILABLE }

    public CheckResult {
        Objects.requireNonNull(kind, "kind");
        counterExample = counterExample == null
                ? Collections.emptyMap()
                : Collections.unmodifiableMap(new LinkedHashMap<>(counterExample));
    }

    public boolean isSat()    { return kind == Kind.SAT; }
    public boolean isUnsat()  { return kind == Kind.UNSAT; }
    public boolean isUnknown(){ return kind == Kind.UNKNOWN; }
    public boolean isUnavailable() { return kind == Kind.UNAVAILABLE; }

    public static CheckResult sat()                    { return new CheckResult(Kind.SAT, null); }
    public static CheckResult sat(Map<String, String> m) { return new CheckResult(Kind.SAT, m); }
    public static CheckResult unsat()                  { return new CheckResult(Kind.UNSAT, null); }
    public static CheckResult unknown()                { return new CheckResult(Kind.UNKNOWN, null); }
    public static CheckResult unavailable()            { return new CheckResult(Kind.UNAVAILABLE, null); }
}
