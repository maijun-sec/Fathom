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
import java.util.Collections;
import java.util.List;
import io.github.maijunsec.fathom.tac.ir.TacFunction;

/**
 * R460 v3 (2026-08-11): per-function summary of facts
 * for cross-function data-flow analysis.
 *
 * <p>Modeled after Cooddy's {@code FunctionAnnotation}
 * (Huawei's open-source static analyzer). The summary
 * is what callers see about a callee: for each
 * parameter, what facts can flow out of the callee.
 * The summary is computed bottom-up (leaves first),
 * then applied top-down at each call site.</p>
 *
 * <p>Structure:
 * <ul>
 *   <li>One {@link ParamAnnotation} per parameter (and
 *       one for the return value at index 0). The
 *       return-value annotations are propagated to
 *       the caller's call target.</li>
 *   <li>Each {@link ParamAnnotation} is a list of
 *       {@link Fact}s — the facts that this parameter
 *       carries when the function is called (or that
 *       the return value carries when the function
 *       returns).</li>
 * </ul>
 *
 * <p>The summary is read-only once computed. To update
 * (e.g. after a callee is reanalyzed), create a new
 * {@code FunctionAnnotation} and replace.</p>
 *
 * <h3>Summary example</h3>
 * For the C function:
 * <pre>
 * int read_int() {
 *     int x;
 *     scanf("%d", &x);
 *     return x;
 * }
 * </pre>
 * The summary would have:
 * <ul>
 *   <li>return (param 0): [UntrustedSource(scanf)]</li>
 *   <li>params: empty (no params)</li>
 * </ul>
 * A caller of {@code read_int} would, at the call site,
 * see the return value tainted with UntrustedSource.
 */
public final class FunctionAnnotation {

    /** Per-parameter fact list. Index 0 is the return
     *  value; index 1..N are the parameters. */
    public final List<List<Fact>> paramAnnotations;

    /** The function this summary describes. May be null
     *  for system functions (e.g. {@code malloc} from
     *  the annotations.json file). */
    public final TacFunction function;

    public FunctionAnnotation(TacFunction function,
                               List<List<Fact>> paramAnnotations) {
        this.function = function;
        this.paramAnnotations = Collections.unmodifiableList(
                new java.util.ArrayList<>(paramAnnotations));
    }

    /** Convenience: empty summary (no observable effects). */
    public static FunctionAnnotation empty(TacFunction function) {
        return new FunctionAnnotation(function, Collections.emptyList());
    }

    /** Get the return-value annotations. */
    public List<Fact> returnAnnotations() {
        if (paramAnnotations.isEmpty()) {
            return Collections.emptyList();
        }
        return paramAnnotations.get(0);
    }

    /** Get the annotations for parameter {@code i}
     *  (0-based, 0 = first parameter). */
    public List<Fact> paramAnnotations(int i) {
        if (i + 1 >= paramAnnotations.size()) {
            return Collections.emptyList();
        }
        return paramAnnotations.get(i + 1);
    }

    @Override
    public String toString() {
        return "FunctionAnnotation{" + function + ", " + paramAnnotations + "}";
    }
}
