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

import java.util.List;

import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;

/**
 * R261: the plug-in point for deciding <em>which functions a call
 * instruction can reach</em>.
 *
 * <p>The call-graph builder already resolves a call to one selected
 * callee (a direct name, a library name, a phantom indirect id).
 * That is enough for a call whose target is known at compile time,
 * and it is the whole truth for C. It is not enough for a call whose
 * target depends on the runtime: a virtual method, a function pointer
 * stored in a field, a callback passed to a library. Those calls have
 * a <em>candidate set</em>, and before R261 the call graph had no
 * place to put one.</p>
 *
 * <p>This interface is that place. A resolver may also change which
 * callee the call site points at, because the builder's own name
 * lookup cannot see past a leaf name: the IR names a member call
 * {@code method}, the definition is {@code Base::method}, and the
 * builder's lookup finds neither. A resolver that knows the static
 * type of the receiver can name the right definition.</p>
 *
 * <p>Without a resolver installed the behaviour is exactly what it
 * was before R261, so a scan that does not ask for a dispatch keeps
 * the graph it was measured against.</p>
 */
public interface CallTargetResolver {

    /**
     * The functions the call can reach, and the one the call site
     * should point at.
     */
    Resolution resolve(Request request);

    /**
     * Everything a resolver is allowed to look at.
     *
     * @param caller              the calling function.
     * @param callInstruction      the call instruction itself; it
     *                             carries the receiver operand, which
     *                             is where the static type of a
     *                             member call lives.
     * @param calleeName          the name the IR gives the callee.
     * @param selectedCallee      the callee the builder picked.
     * @param sameNameDefinitions every function in the program whose
     *                             leaf name equals {@code calleeName}.
     * @param hierarchy           the merged class hierarchy.
     */
    record Request(GlobalFunctionId caller,
                   TacInstruction callInstruction,
                   String calleeName,
                   GlobalFunctionId selectedCallee,
                   List<GlobalFunctionId> sameNameDefinitions,
                   ClassHierarchyIndex hierarchy) {

        public Request {
            java.util.Objects.requireNonNull(caller, "caller");
            java.util.Objects.requireNonNull(selectedCallee, "selectedCallee");
            java.util.Objects.requireNonNull(sameNameDefinitions, "sameNameDefinitions");
            java.util.Objects.requireNonNull(hierarchy, "hierarchy");
        }
    }

    /**
     * The answer: the callee the call site points at, and every
     * function the call can reach.
     *
     * <p>{@code candidates} must contain {@code selected}.</p>
     */
    record Resolution(GlobalFunctionId selected, List<GlobalFunctionId> candidates) {

        public Resolution {
            java.util.Objects.requireNonNull(selected, "selected");
            candidates = List.copyOf(java.util.Objects.requireNonNull(candidates, "candidates"));
            if (!candidates.contains(selected)) {
                throw new IllegalArgumentException(
                        "the selected callee must be one of the candidates: " + selected);
            }
        }

        /** A resolution that changes nothing. */
        public static Resolution single(GlobalFunctionId callee) {
            return new Resolution(callee, List.of(callee));
        }
    }
}
