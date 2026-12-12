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

import java.util.List;

/**
 * R280: where inside a formal parameter the value that reaches a sink
 * sits.
 *
 * <p>The shape is the one Plumb keeps in {@code TacAccessPath}: a chain
 * of steps that says how far into the object a value lives.  Fathom's TAC
 * IR is its own, so the path lives in the analyzer and names its steps
 * with Fathom's own vocabulary; what is borrowed is the shape - the
 * parameter, then the sequence of steps that reach the value.</p>
 *
 * <p>Two kinds of step occur in the flows this path describes, and they
 * name two different places:</p>
 * <ul>
 *   <li>{@link #DEREF} - the value at the location the parameter points
 *       at, which is what {@code *param} reads;</li>
 *   <li>an index step - one element of the object the parameter points
 *       at, which is what {@code param[2]} reads.</li>
 * </ul>
 *
 * <p>An empty path is the parameter's own value.  The two step kinds are
 * never interchangeable: a caller whose array element 2 is tainted has
 * not tainted the array's first element, and a caller that passes the
 * address of a tainted pointer has not tainted the pointer's own
 * pointee.</p>
 */
public record ParamPath(List<String> steps) {

    /** The step of a path that reads the value at the location. */
    public static final String DEREF = "*";

    /** The prefix of a step that reads one element of an array. */
    private static final String INDEX_PREFIX = "i:";

    /**
     * R281: the key of an element whose position the analysis cannot
     * resolve.
     *
     * <p>A container that already holds elements when the function starts
     * - a container that arrived as a parameter - has no known length, so
     * an element appended into it has no known index either.  Such an
     * element may be any of them, so the key stands for every one: the
     * same rule Plumb keeps for a map entry whose key is not known
     * ({@code TacAccessPath.MapKeySet}).</p>
     */
    public static final String UNRESOLVED_INDEX = "?";

    public ParamPath {
        steps = steps == null ? List.of() : List.copyOf(steps);
    }

    /** The path of the parameter's own value. */
    public static ParamPath whole() {
        return new ParamPath(List.of());
    }

    /** The path of the value at the location the parameter points at. */
    public static ParamPath deref() {
        return new ParamPath(List.of(DEREF));
    }

    /** The path of one element of the object the parameter points at. */
    public static ParamPath index(String index) {
        return new ParamPath(List.of(indexStep(index)));
    }

    /** The path of a list of steps. */
    public static ParamPath of(List<String> steps) {
        return new ParamPath(steps);
    }

    /** The step that names the element at {@code index}. */
    public static String indexStep(String index) {
        return INDEX_PREFIX + index;
    }

    /** Is this the path of the parameter's own value? */
    public boolean isWhole() {
        return steps.isEmpty();
    }

    /** Is this the path of a single dereference? */
    public boolean isDeref() {
        return steps.size() == 1 && DEREF.equals(steps.get(0));
    }

    /**
     * Does a taint at this path reach the value at {@code other}?
     *
     * <p>A tainted pointer carries the taint of the buffer it points at,
     * so a tainted parameter reaches the value one dereference below it.
     * An index is a different location: a tainted {@code arr[2]} says
     * nothing about {@code arr[3]}, and a tainted array as a whole says
     * nothing about any one of its elements - the engine keeps the
     * element taint on the element precisely so that the other elements
     * stay clean.</p>
     *
     * <p>R281: one index is not like the others.  An element whose
     * position the analysis cannot resolve may be any of them, so a taint
     * recorded under it reaches every element of that container - the
     * rule Plumb keeps for a map entry whose key is not known.</p>
     *
     * @param other the path of the value that reaches the sink
     * @return whether a taint at this path reaches it
     */
    public boolean reaches(ParamPath other) {
        if (other == null) return false;
        if (steps.equals(other.steps)) return true;
        if (isWhole() && other.isDeref()) return true;
        return coversUnresolvedIndex(other);
    }

    /**
     * R281: does this path cover {@code other} because one of the two
     * names an element whose position is unknown?
     *
     * <p>The two paths have to agree on every other step, and differ only
     * where one of them says "the position is unknown".</p>
     */
    private boolean coversUnresolvedIndex(ParamPath other) {
        if (steps.size() != other.steps.size()) return false;
        for (int i = 0; i < steps.size(); i++) {
            String mine = steps.get(i);
            String theirs = other.steps.get(i);
            if (mine.equals(theirs)) continue;
            if (isUnresolvedIndexStep(mine) || isUnresolvedIndexStep(theirs)) {
                continue;
            }
            return false;
        }
        return true;
    }

    /** Is this step the one that names an element of unknown position? */
    private static boolean isUnresolvedIndexStep(String step) {
        return step != null && step.equals(INDEX_PREFIX + UNRESOLVED_INDEX);
    }

    @Override
    public String toString() {
        return steps.isEmpty() ? "param" : "param" + steps;
    }
}
