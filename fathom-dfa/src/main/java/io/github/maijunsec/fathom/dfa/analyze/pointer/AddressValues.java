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
package io.github.maijunsec.fathom.dfa.analyze.pointer;

import java.util.LinkedHashMap;
import java.util.Map;

import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R390: the values that ARE the address of an object.
 *
 * <p>One question, one reader: <em>does this value name an object?</em>
 * A value that names an object cannot be the null pointer - the null
 * pointer names nothing - so the answer is also the base fact of the
 * non-null direction of the null channel
 * ({@link NullPlaces}).</p>
 *
 * <h2>Why the reader lives here</h2>
 * <p>The test used to live inside {@link NullPlaces}, and only the wide
 * CWE-476 checker asked it.  The narrow checker had a private test of
 * its own - "the pointer was initialised in this block to something
 * that is not the null literal" - and that test knew the null literal
 * and {@code &x} but not the allocation.  Two readers of one shape is
 * how the two drift apart, so the reader was lifted out and both
 * checkers ask it.</p>
 *
 * <h2>The shapes</h2>
 * <p>Each shape is one TAC idiom:</p>
 * <pre>
 *   p = &amp;x;              the address of a named object
 *   p = new T;              the address of a heap object (R390)
 *   p = arr;                the address of a stack object
 *   p = "text";             the address of a static string (R400)
 *   p = q;                  whatever q names
 *   p = (char *)q;          whatever q names
 *   p = arr + 1;            the address of an element
 * </pre>
 *
 * <h2>The string literal</h2>
 * <p>R400: a string literal is an object with static storage duration,
 * so its address is never null.  The TAC spells the literal as a string
 * constant, and the constant is read on the SOURCE of an assignment -
 * which is what keeps the shape apart from the function name, which the
 * TAC spells the same way but only ever uses as the callee of a
 * call.</p>
 *
 * <h2>Which allocation</h2>
 * <p>R390: a C++ {@code new} expression either creates the object or
 * throws - it never hands back a null pointer.  So the result of a
 * {@code new} names an object, exactly as the result of a stack
 * allocation does, and the two forms of allocation are the same fact
 * about the value.</p>
 *
 * <p>The one form that is <em>not</em> claimed is a placement new
 * ({@code new (buf) T}): there the result is the caller's buffer, and
 * the IR cannot tell a placement new from a {@code new (std::nothrow)
 * T} - which CAN hand back a null pointer.  The instruction records
 * the placement argument when the front end could read it, so the
 * engine stays silent rather than guess.</p>
 *
 * <h2>The answer is about a VALUE</h2>
 * <p>The producer chain is followed by version, so two values of one
 * function that share a name do not share an answer: a pointer that
 * was allocated and a pointer that was set to null afterwards are two
 * values, and only the second one is null.  A name-keyed set cannot
 * say that, and a checker that asks "is this pointer null?" needs the
 * exact answer.</p>
 */
public final class AddressValues {

    /** Guards the producer chain against a cycle. */
    private static final int MAX_DEPTH = 32;

    /** The producer map: who defined which variable. */
    private final Map<String, TacInstruction> producers;

    /**
     * R320: the answer per variable.
     *
     * <p>The producer chain of a variable does not change while the
     * fixed point runs, but the chain was walked again in every round
     * and for every write - so a chain of n assignments was walked n
     * times per round.  The memo makes the walk happen once per
     * variable.</p>
     *
     * <p>The memo is keyed by the <em>entry depth</em>: it is read and
     * written only at depth 0, and it is written only when the chain was
     * <em>not</em> cut short by the depth guard.</p>
     *
     * <p>Both restrictions are there for the same reason - the answer
     * must be the one the unmemoised walk gives.  A chain that the depth
     * guard cut short has no verdict: the answer depends on the depth
     * the walk started at, so it is not an answer at all.  And a memo
     * read at a depth below 0 would answer a <em>different</em> question
     * than the walk it replaces: at depth d the walk has a smaller
     * budget, so it may run out of depth where the memoised answer
     * still has one.  The memoisation changes the work, not the
     * verdicts.</p>
     */
    private final Map<String, Boolean> addressMemo = new java.util.HashMap<>();

    /**
     * R320: whether the chain of the answer being computed was cut
     * short by the depth guard.
     *
     * <p>A cut chain has no verdict: the walk stopped before it
     * reached the end, so the answer depends on the depth it started
     * at.  Such an answer is not memoised.</p>
     */
    private boolean chainTruncated;

    private AddressValues(Map<String, TacInstruction> producers) {
        this.producers = producers;
    }

    /**
     * The reader for one function.
     *
     * @param fn the function
     * @return the reader
     */
    public static AddressValues of(TacFunction fn) {
        return new AddressValues(producerMap(fn));
    }

    /**
     * The reader over a producer map the caller already has.
     *
     * @param producers the producer map, keyed by the versioned name
     * @return the reader
     */
    public static AddressValues of(Map<String, TacInstruction> producers) {
        return new AddressValues(producers);
    }

    /**
     * The producer map the address test walks.
     *
     * <p>It is the shared reader's map plus the two kinds of
     * allocation: the stack one ({@link TacInstruction.Alloca}) and the
     * heap one ({@link TacInstruction.Alloc}, the C++ {@code new}
     * expression).  Both name an object, and R390 made that the same
     * fact for both.</p>
     *
     * @param fn the function
     * @return the producer map, keyed by the versioned name
     */
    public static Map<String, TacInstruction> producerMap(TacFunction fn) {
        Map<String, TacInstruction> out =
                new LinkedHashMap<>(AddressOfResolver.producerMap(fn));
        if (fn == null) return out;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Alloca al) {
                    out.put(al.target().toString(), al);
                }
                // R390: the target of a `new` holds the address of the
                // object the expression created.
                if (ins instanceof TacInstruction.Alloc ac) {
                    out.put(ac.target().toString(), ac);
                }
            }
        }
        return out;
    }

    /**
     * Does this value name an object?
     *
     * <p>The answer is about a <em>value</em>: the producer chain is
     * followed by version, so two values of one function that share a
     * name do not share an answer.</p>
     *
     * @param op the value
     * @return true when the value names an object
     */
    public boolean isAddress(TacOperand op) {
        return isAddress(op, 0);
    }

    /**
     * R390: is the value this operand holds the address of an object?
     *
     * <p>The address of an object is never a null pointer, so this is
     * the base fact of the non-null direction.  The three shapes are
     * the ones the IR has: the target of an allocation, the address of a
     * named object, and the element pointer - whose result is an
     * address when its base is one.</p>
     *
     * @param op    the value
     * @param depth how far the chain may be walked
     * @return true when the value names an object
     */
    private boolean isAddress(TacOperand op, int depth) {
        if (op == null) return false;
        if (depth > MAX_DEPTH) {
            chainTruncated = true;
            return false;
        }
        TacOperand.AddressOf addr = TacAddresses.addressOf(op);
        if (addr != null) return addr.designatesNamedObject();
        if (op instanceof TacOperand.TacConst c
                && c.value() instanceof String legacy
                && legacy.startsWith("&")) {
            return legacy.length() > 1;
        }
        if (!(op instanceof TacOperand.TacVar tv)) return false;
        if (depth > 0) return computeIsAddress(tv, depth);
        String key = tv.toString();
        Boolean cached = addressMemo.get(key);
        if (cached != null) return cached;
        chainTruncated = false;
        boolean answer = computeIsAddress(tv, depth);
        if (!chainTruncated) {
            addressMemo.put(key, answer);
        }
        return answer;
    }

    /**
     * R320: the address test for one variable, without the memo.
     */
    private boolean computeIsAddress(TacOperand.TacVar tv, int depth) {
        TacInstruction producer = producers.get(tv.toString());
        if (producer instanceof TacInstruction.Alloca) return true;
        // R390: the result of a C++ `new` expression is the address of
        // the object it created - it either creates the object or it
        // throws, so it never hands back a null pointer.  A placement
        // new is not claimed: there the result is the caller's buffer,
        // and the IR cannot tell it from a `new (std::nothrow) T`,
        // which CAN be null.
        if (producer instanceof TacInstruction.Alloc al && !al.isPlacement()) {
            return true;
        }
        if (producer instanceof TacInstruction.GetElementPtr gep) {
            return isAddress(gep.base(), depth + 1);
        }
        if (producer instanceof TacInstruction.Assign asg) {
            // R400: a string constant is the address of a static object.
            // `char *p = "text";` hands over the address of the literal,
            // and that address is never null - so a pointer that holds
            // one is not a null pointer.
            //
            // The shape is read on the SOURCE of an assignment, and that
            // is what keeps it sound: the TAC spells a function name as
            // a string constant too, but a function name is only ever
            // the callee of a call, never the source of an assignment.
            // And when it IS assigned - to a function pointer - it is
            // the address of the function, which is an address.
            if (asg.source() instanceof TacOperand.TacConst sc
                    && sc.value() instanceof String) {
                return true;
            }
            return isAddress(asg.source(), depth + 1);
        }
        if (producer instanceof TacInstruction.Cast cst) {
            return isAddress(cst.source(), depth + 1);
        }
        return false;
    }
}
