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

import java.util.Map;

import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R297: a call through a member of an object - the object, and the
 * member's name.
 *
 * <p><b>Why the vocabulary lives here.</b> The TAC has two lowerings for
 * a member call, and an analysis that reads containers has to understand
 * both of them:</p>
 * <ul>
 *   <li>the R88A-1 lowering keeps the <em>method name</em> as the callee
 *       (a string constant) and records the object as the call's
 *       receiver - this is the one the Juliet driver turns on;</li>
 *   <li>the older lowering keeps the member <em>read</em> and calls
 *       through it, so the name is one step further back: the producer
 *       of the callee variable is an {@code ExtractValue} that names the
 *       member and the aggregate it was read from.</li>
 * </ul>
 *
 * <p>An analysis that only knew one of them found nothing on the other,
 * so the two readings live in one place and both callers use it.</p>
 */
public final class MemberCalls {

    /**
     * A call through a member: the object the call is made on, and the
     * name of the member.
     *
     * @param aggregate the object the member belongs to
     * @param memberName the member's name
     */
    public record MemberCall(TacOperand aggregate, String memberName) {}

    private MemberCalls() {
    }

    /**
     * The member call this instruction makes, when it is one.
     *
     * @param call the call
     * @param producers what produced each variable of the function, by
     *                 its versioned name; may be {@code null}
     * @return the member call, or {@code null} when the call is not
     *         through a member
     */
    public static MemberCall of(TacInstruction.Call call,
                                Map<String, TacInstruction> producers) {
        if (call == null) return null;
        // The R88A-1 lowering: the name IS the callee and the object is
        // the receiver.
        if (call.receiver() != null
                && call.function() instanceof TacOperand.TacConst callee
                && callee.value() instanceof String name) {
            return new MemberCall(call.receiver(), name);
        }
        if (producers == null) return null;
        // The older lowering: the name is in the member read the call
        // goes through.
        if (!(call.function() instanceof TacOperand.TacVar calleeVar)) {
            return null;
        }
        TacInstruction producer = producers.get(calleeVar.toString());
        if (!(producer instanceof TacInstruction.ExtractValue read)) {
            return null;
        }
        if (read.memberName() == null) return null;
        return new MemberCall(read.aggregate(), read.memberName());
    }
}
