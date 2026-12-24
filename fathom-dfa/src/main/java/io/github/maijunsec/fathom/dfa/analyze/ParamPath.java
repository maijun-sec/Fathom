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
 * <p>Three kinds of step occur in the flows this path describes, and they
 * name three different places:</p>
 * <ul>
 *   <li>{@link #DEREF} - the value at the location the parameter points
 *       at, which is what {@code *param} reads;</li>
 *   <li>an index step - one element of the object the parameter points
 *       at, which is what {@code param[2]} reads;</li>
 *   <li>a member step - one member of an aggregate the parameter holds,
 *       which is what {@code param.field} reads.</li>
 * </ul>
 *
 * <p>An empty path is the parameter's own value.  The step kinds are
 * never interchangeable: a caller whose array element 2 is tainted has
 * not tainted the array's first element, and a caller that passes the
 * address of a tainted pointer has not tainted the pointer's own
 * pointee.</p>
 *
 * <p>R285: the member step is the shape Plumb keeps in
 * {@code TacAccessPath.Reference} - one named field of the object the
 * path points at.  Fathom's TAC names a member by its ordinal rather
 * than by its name, and the ordinal is what the two sides of a call
 * agree on: the members of a union share one slot, so two different
 * member names are the same location, and the ordinal says so.</p>
 */
public record ParamPath(List<String> steps) {

    /** The step of a path that reads the value at the location. */
    public static final String DEREF = "*";

    /** The prefix of a step that reads one element of an array. */
    private static final String INDEX_PREFIX = "i:";

    /**
     * R285: the prefix of a step that reads one member of an aggregate.
     *
     * <p>The step names the member by its ordinal in the aggregate's
     * layout, not by its name: two names can be the same location - the
     * members of a union share one slot - and the ordinal is the one
     * identity both sides of a call agree on.</p>
     */
    private static final String MEMBER_PREFIX = "m:";

    /**
     * R285: the key of a member whose position the analysis does not know.
     *
     * <p>An aggregate whose taint is not member-precise - one the caller
     * only knows as a whole - carries the taint in every member of it.
     * The key stands for every one of them, the same rule Plumb keeps
     * for a map entry whose key is not known.</p>
     */
    public static final String ANY_MEMBER = "*";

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

    /**
     * R285: the path of one member of the aggregate the parameter holds.
     *
     * @param ordinal the member's ordinal in the aggregate's layout
     */
    public static ParamPath member(int ordinal) {
        return new ParamPath(List.of(memberStep(ordinal)));
    }

    /**
     * R285: the path of every member of the aggregate the parameter
     * holds - the aggregate's taint is not member-precise.
     */
    public static ParamPath anyMember() {
        return new ParamPath(List.of(MEMBER_PREFIX + ANY_MEMBER));
    }

    /** The path of a list of steps. */
    public static ParamPath of(List<String> steps) {
        return new ParamPath(steps);
    }

    /** The step that names the element at {@code index}. */
    public static String indexStep(String index) {
        return INDEX_PREFIX + index;
    }

    /** The step that names the member at {@code ordinal}. */
    public static String memberStep(int ordinal) {
        return MEMBER_PREFIX + ordinal;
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
     * R317: does the path start with a dereference?
     *
     * <p>The path {@code [* , m:0]} - what the parameter points at, and
     * the member of it - starts with a dereference even though it is
     * not one.  The caller that handed over the <em>address</em> of one
     * of its variables consumes that first step: the callee's
     * parameter holds the address, and a dereference of it reaches the
     * caller's variable itself.</p>
     */
    public boolean startsWithDeref() {
        return !steps.isEmpty() && DEREF.equals(steps.get(0));
    }

    /**
     * R285: is this the path of one member of an aggregate?
     */
    public boolean isMember() {
        return steps.size() == 1 && steps.get(0).startsWith(MEMBER_PREFIX);
    }

    /**
     * R285: is this the path of every member of an aggregate - the
     * aggregate's taint is not member-precise?
     */
    public boolean isAnyMember() {
        return steps.size() == 1
                && steps.get(0).equals(MEMBER_PREFIX + ANY_MEMBER);
    }

    /**
     * R290: does this path name an element of an array?
     *
     * <p>The element is the one place a path can be that the reverse
     * walker cannot reach: the walker has no def-use chain, so a value
     * that sits in an array element is invisible to it even though the
     * forward analysis knows which element carries the taint.  The
     * other shapes - the parameter's own value, a dereference, a member
     * of an aggregate - are all reachable the other way, so a caller
     * that asks about this one asks about the gap the walker has, not
     * about the taint in general.</p>
     */
    public boolean hasIndexStep() {
        for (String step : steps) {
            if (step.startsWith(INDEX_PREFIX)) return true;
        }
        return false;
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
     * <p>R285: the aggregate and its members are two places, and the
     * taint does not spread from one to the other by itself.  A taint on
     * the aggregate as a whole reaches a member only when the analysis
     * does not know the members apart - that is the path
     * {@link #anyMember()} names, and it covers every member of the
     * aggregate.  A taint on one member says nothing about the others,
     * and the caller that knows which member carries the taint names
     * that member rather than the aggregate.</p>
     *
     * @param other the path of the value that reaches the sink
     * @return whether a taint at this path reaches it
     */
    public boolean reaches(ParamPath other) {
        if (other == null) return false;
        if (steps.equals(other.steps)) return true;
        if (isWhole() && other.isDeref()) return true;
        if (coversAnyMember(other)) return true;
        return coversUnresolvedIndex(other);
    }

    /**
     * R285: does this path cover {@code other} because this one names
     * every member of an aggregate and the other one names a member of
     * it?
     *
     * <p>An aggregate whose taint is not member-precise carries the
     * taint in every member of it, so the path that names all of them
     * covers the path that names one.</p>
     */
    private boolean coversAnyMember(ParamPath other) {
        if (steps.size() != other.steps.size()) return false;
        for (int i = 0; i < steps.size(); i++) {
            String mine = steps.get(i);
            String theirs = other.steps.get(i);
            if (mine.equals(theirs)) continue;
            if (isAnyMemberStep(mine) && isMemberStep(theirs)) continue;
            return false;
        }
        return true;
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
                // R285: an unknown position stands for every element of
                // its container.  It says nothing about a member: an
                // element of an array and a member of an aggregate are
                // different places, and the rule for the array does not
                // carry over to the aggregate.
                if (isMemberStep(mine) || isMemberStep(theirs)) return false;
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

    /** Is this step the one that names a member of an aggregate? */
    private static boolean isMemberStep(String step) {
        return step != null && step.startsWith(MEMBER_PREFIX);
    }

    /** Is this step the one that names every member of an aggregate? */
    private static boolean isAnyMemberStep(String step) {
        return step != null && step.equals(MEMBER_PREFIX + ANY_MEMBER);
    }

    @Override
    public String toString() {
        return steps.isEmpty() ? "param" : "param" + steps;
    }
}
