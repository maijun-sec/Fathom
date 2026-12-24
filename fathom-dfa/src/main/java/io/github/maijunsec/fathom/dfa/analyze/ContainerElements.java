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

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R281: the C++ container operations the TAC keeps, and the element of the
 * container each of them names.
 *
 * <p><b>Why the vocabulary lives here.</b> A C++ container keeps its
 * elements on the heap, so the TAC does not show them: {@code v[2]} of a
 * {@code std::vector} is a pointer arithmetic step, and {@code v.back()}
 * of a {@code std::list} is a call through a member the IR cannot name.
 * What the TAC does keep is the <em>member</em> a call goes through, so
 * the operations can be recognised by the member's name and the elements
 * they name can be tracked in the element table the array flows already
 * use.</p>
 *
 * <p><b>Why the keys are textual.</b> The element table keys an element by
 * the textual form of its index, which is the rule Plumb keeps for a
 * subscript ({@code TacAccessPath.ArrayIndex}) and for a map entry
 * ({@code TacAccessPath.MapKey}): a constant keeps the constant, a
 * symbolic index keeps the variable's name, and two operations that name
 * the same element name it the same way.  That is what lets the caller
 * and the callee - two different functions, two different files - agree
 * on which element a value sits in.</p>
 *
 * <p><b>Why "the last element" has a name.</b> {@code back()} reads the
 * element the container's final append filled, and the callee cannot know
 * its index - it never saw the appends.  Naming it {@link #LAST} on both
 * sides is what keeps the flow exact: the caller says "the last element
 * carries the taint" when its final append was the tainted one, and the
 * callee says "the last element reaches the sink".</p>
 */
public final class ContainerElements {

    /**
     * The key of the element a container's final append filled.
     *
     * <p>It is a key like any other: it names one element, and a taint
     * recorded under it reaches only that element.</p>
     */
    public static final String LAST = "last";

    /**
     * The key of an element whose position the analysis cannot resolve.
     *
     * <p>A container that arrived as a parameter already holds elements,
     * so an element appended into it has no known index; such an element
     * may be any of them.</p>
     */
    public static final String UNRESOLVED = ParamPath.UNRESOLVED_INDEX;

    /**
     * The members that put a value into the container.
     *
     * <p>{@code insert} is in the set because the value it appends is its
     * last argument in both of its forms - {@code insert(position,
     * value)} and {@code insert(position, count, value)} - and the count
     * is the argument before it.</p>
     *
     * <p>The set is deliberately short.  A member that puts a value into
     * a container but is not in this set - {@code push_front}, which
     * shifts every element, {@code emplace}, whose position depends on
     * the container's kind, {@code append}, which is a string's method
     * and not a container's - is left alone: treating it as an append
     * would name an element the append does not fill, and every element
     * the callee reads afterwards would be reported.</p>
     */
    private static final Set<String> APPENDERS = Set.of(
            "push_back", "emplace_back", "insert");

    /**
     * The members that read one element out of the container.
     *
     * <p>A member that is not in either set is a member the analysis
     * knows nothing about, and it is left alone: a member that is not
     * named here may still be an element access, but the analysis cannot
     * say so.</p>
     */
    private static final Set<String> READERS = Set.of(
            "back", "front", "at", "operator[]");

    private ContainerElements() {
    }

    /** Does this member put a value into the container? */
    public static boolean isAppender(String memberName) {
        return memberName != null && APPENDERS.contains(memberName);
    }

    /** Does this member read one element out of the container? */
    public static boolean isReader(String memberName) {
        return memberName != null && READERS.contains(memberName);
    }

    /**
     * The key of the element a reader reads.
     *
     * @param memberName the name of the member that was called
     * @param args       the call's arguments
     * @return the key of the element, or {@code null} when the member does
     *         not read an element the analysis can name
     */
    public static String readerKey(String memberName, List<TacOperand> args) {
        if (memberName == null) return null;
        if ("back".equals(memberName)) return LAST;
        if ("front".equals(memberName)) return "0";
        if (args == null || args.isEmpty()) return null;
        // at(index) and operator[](index): the index the caller gave.
        return keyText(args.get(args.size() - 1));
    }

    /**
     * How many elements an append puts into the container.
     *
     * @param memberName the name of the member that was called
     * @param args       the call's arguments
     * @return the number of elements; one unless the call says otherwise
     */
    public static int appendCount(String memberName, List<TacOperand> args) {
        if ("insert".equals(memberName) && args != null && args.size() >= 3) {
            // insert(position, count, value)
            return countOf(args.get(args.size() - 2));
        }
        return 1;
    }

    /**
     * The value an append puts into the container.
     *
     * <p>It is the call's last argument in every form the analysis knows:
     * {@code push_back(value)}, {@code emplace_back(args...)},
     * {@code insert(position, value)} and {@code insert(position, count,
     * value)}.</p>
     *
     * @param args the call's arguments
     * @return the value, or {@code null} when the call has none
     */
    public static TacOperand appendedValue(List<TacOperand> args) {
        if (args == null || args.isEmpty()) return null;
        return args.get(args.size() - 1);
    }

    /**
     * The textual form of a subscript, the way the element table keys it.
     *
     * @param operand the index operand
     * @return the key
     */
    public static String keyText(TacOperand operand) {
        if (operand == null) return UNRESOLVED;
        return operand.toString();
    }

    /** The count an insert call gives, when it is a number. */
    private static int countOf(TacOperand operand) {
        if (operand instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Integer i) return Math.max(1, i);
            if (v instanceof Long l) return (int) Math.max(1L, l);
        }
        return 1;
    }

    /**
     * R384: one append - the container it fills, the element it fills,
     * the value it puts there, and whether it is the container's final
     * append.
     *
     * @param container the container the value goes into
     * @param index     the element the append fills
     * @param last      whether this is the container's final append
     * @param value     the value the append puts there
     */
    public record Append(String container, int index, boolean last,
                         TacOperand value) { }

    /**
     * R384: the appends of a function, and the element each of them
     * fills.
     *
     * <p>These are the rules the taint side already follows (R281), so the
     * two sides of a call name the same element:</p>
     *
     * <ul>
     *   <li>the container has to hold nothing yet - a container that
     *       arrived as a parameter, that was assigned, or that lives at
     *       file scope already holds elements the analysis cannot
     *       count;</li>
     *   <li>the append has to put the value at the end: {@code push_back}
     *       and {@code emplace_back} always do, and {@code insert} does
     *       when it is given the container's own {@code end()};</li>
     *   <li>the element it fills is the container's length at that
     *       moment: the first append fills element 0, the second element
     *       1 - and the final append fills the element the container's
     *       {@code back()} reads.</li>
     * </ul>
     *
     * <p>The appends are counted per container and the walk stops at
     * {@code before}, so the "final append" is the final one <em>before</em>
     * that instruction.</p>
     *
     * @param fn        the function
     * @param producers the function's producer map
     * @param before    the appends have to happen before this instruction,
     *                  or null for all of them
     * @return the appends of the function, keyed by the call that makes
     *         them
     */
    public static Map<TacInstruction, Append> appendsOf(
            TacFunction fn, Map<String, TacInstruction> producers,
            TacInstruction before) {
        Map<TacInstruction, Append> out = new java.util.IdentityHashMap<>();
        if (fn == null) return out;
        Map<String, Integer> lengthByContainer = new LinkedHashMap<>();
        Map<String, TacInstruction> lastByContainer = new LinkedHashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins == before) return finish(out, lastByContainer);
                if (!(ins instanceof TacInstruction.Call call)) continue;
                MemberCalls.MemberCall member = MemberCalls.of(call, producers);
                if (member == null) continue;
                if (!isAppender(member.memberName())) continue;
                if (!(member.aggregate() instanceof TacOperand.TacVar container)) {
                    continue;
                }
                if (!holdsNothingYet(fn, producers, container)) continue;
                if (!appendsAtEnd(call, container, producers)) continue;
                int count = Math.max(1, appendCount(member.memberName(),
                        call.arguments()));
                String name = container.name();
                int index = lengthByContainer.merge(name, count, Integer::sum)
                        - count;
                out.put(call, new Append(name, index, false,
                        appendedValue(call.arguments())));
                lastByContainer.put(name, call);
            }
        }
        return finish(out, lastByContainer);
    }

    /**
     * R384: the container's final append fills the element its
     * {@code back()} reads.
     */
    private static Map<TacInstruction, Append> finish(
            Map<TacInstruction, Append> out,
            Map<String, TacInstruction> lastByContainer) {
        for (Map.Entry<String, TacInstruction> e : lastByContainer.entrySet()) {
            Append a = out.get(e.getValue());
            if (a == null) continue;
            out.put(e.getValue(), new Append(a.container(), a.index(), true,
                    a.value()));
        }
        return out;
    }

    /**
     * R384: does this container hold nothing yet?
     *
     * <p>A container that was declared here and never given a value holds
     * nothing, so the element an append fills is the one at the end of it.
     * A container that arrived as a parameter, that was copied from
     * somewhere, or that lives at file scope already holds elements the
     * analysis cannot count, so the element an append fills has no known
     * index - and an element with no known index may be any of them.</p>
     */
    private static boolean holdsNothingYet(TacFunction fn,
            Map<String, TacInstruction> producers, TacOperand.TacVar container) {
        for (TacOperand.TacVar p : fn.parameters()) {
            if (p != null && p.name().equals(container.name())) return false;
        }
        if (producers != null && producers.containsKey(container.toString())) {
            return false;
        }
        return fn.globalRefOf(container) == null;
    }

    /**
     * R384: does this append put the value at the end of the container?
     *
     * <p>{@code push_back} and {@code emplace_back} always do.
     * {@code insert} puts the value where it is told to, and the position
     * it is given is a member of the container: {@code end()} means the
     * end, and anything else is a place the analysis cannot name - and
     * every element after it moves.</p>
     */
    private static boolean appendsAtEnd(TacInstruction.Call call,
            TacOperand.TacVar container, Map<String, TacInstruction> producers) {
        MemberCalls.MemberCall member = MemberCalls.of(call, producers);
        if (member == null) return false;
        if (!"insert".equals(member.memberName())) return true;
        if (call.arguments().isEmpty()) return false;
        if (!(call.arguments().get(0) instanceof TacOperand.TacVar v)) {
            return false;
        }
        TacInstruction producer = producers == null ? null
                : producers.get(v.toString());
        if (!(producer instanceof TacInstruction.Call endCall)) return false;
        MemberCalls.MemberCall endMember = MemberCalls.of(endCall, producers);
        if (endMember == null) return false;
        if (!"end".equals(endMember.memberName())) return false;
        if (!(endMember.aggregate() instanceof TacOperand.TacVar agg)) {
            return false;
        }
        return agg.name().equals(container.name());
    }
}
