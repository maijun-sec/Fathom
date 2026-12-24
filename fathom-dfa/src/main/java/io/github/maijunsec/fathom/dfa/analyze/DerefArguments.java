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

import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * The ONE reader for "does this call dereference that argument?".
 *
 * <p>A call that takes a pointer and reads or writes through it has no
 * dereference instruction in the IR - the pointer is handed over by value.
 * So a null pointer that goes into such a call is invisible to a checker
 * that only looks at loads, stores and field reads: the Juliet CWE-690
 * family ("NULL deref from return") is made of exactly this shape, and
 * the engine reported nothing on it.</p>
 *
 * <p>Two things know which argument a call dereferences:</p>
 *
 * <ul>
 *   <li>the BODY of the callee, when the engine can see it - the checker
 *       summarizes it ({@code NullPtrDereferenceChecker}'s
 *       {@code calleeNullUnsafeParams});</li>
 *   <li>the CATALOGUE of the library calls, when it cannot - a call whose
 *       body is not in the program has no summary, and the catalogue is
 *       the only source left.</li>
 * </ul>
 *
 * <p>The catalogue lives in the sink-family table, one family per
 * argument position:</p>
 *
 * <pre>
 *   pointer.deref.arg0 = strcpy,strcat,memcpy,...
 *   pointer.deref.arg1 = memcpy,memmove,...
 * </pre>
 *
 * <p>so a project can extend it without touching the engine, and the same
 * name can appear in two families - {@code memcpy} dereferences both its
 * destination and its source, and the question is asked per POSITION.</p>
 *
 * <p>This class is the only reader of that convention.  A second reader
 * would drift from it, and the drift would show up as a flow that is
 * silent on one side of a call and reported on the other.</p>
 */
public final class DerefArguments {

    /**
     * The prefix of the family names that carry the argument position.
     * The family {@code pointer.deref.argN} holds the calls that
     * dereference their argument at index {@code N}.
     */
    public static final String FAMILY_PREFIX = "pointer.deref.arg";

    private DerefArguments() { }

    /**
     * Whether the call to {@code calleeName} dereferences its argument at
     * {@code argumentIndex}.
     *
     * @param calleeName    the callee's name, as the IR spells it
     * @param argumentIndex the position of the argument, zero-based
     * @return whether that argument is dereferenced by the call
     */
    public static boolean dereferences(String calleeName, int argumentIndex) {
        if (calleeName == null || argumentIndex < 0) return false;
        return SinkFamilyRegistry.defaults()
                .family(FAMILY_PREFIX + argumentIndex)
                .contains(calleeName);
    }

    /**
     * The positions of {@code calleeName}'s arguments that the call
     * dereferences.
     *
     * @param calleeName    the callee's name, as the IR spells it
     * @param argumentCount how many arguments the call has
     * @return the dereferenced positions, in ascending order
     */
    public static Set<Integer> dereferencedPositions(String calleeName,
                                                      int argumentCount) {
        Set<Integer> out = new LinkedHashSet<>();
        if (calleeName == null || argumentCount <= 0) return out;
        for (Map.Entry<String, Set<String>> e
                : SinkFamilyRegistry.defaults().snapshot().entrySet()) {
            if (!e.getKey().startsWith(FAMILY_PREFIX)) continue;
            if (!e.getValue().contains(calleeName)) continue;
            int index;
            try {
                index = Integer.parseInt(e.getKey().substring(FAMILY_PREFIX.length()));
            } catch (NumberFormatException e2) {
                // A family that only LOOKS like a position family - not
                // ours, and not a position.
                continue;
            }
            if (index >= 0 && index < argumentCount) out.add(index);
        }
        return out;
    }
}
