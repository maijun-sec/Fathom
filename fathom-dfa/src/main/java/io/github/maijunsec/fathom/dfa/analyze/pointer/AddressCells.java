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

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * R617 (2026-11-17): the <b>address-of cell model</b>.
 *
 * <p>In TAC, {@code &amp;x} is a first-class value
 * ({@code TacConst(AddressOf("x",""))}, see
 * {@link io.github.maijunsec.fathom.tac.ir.TacAddresses}). Before R617 nothing in the
 * analysis layer used that fact: a pointer that was initialised with
 * {@code &amp;x} was an opaque pointer, so a load through it
 * ({@code *p}) and a store through it ({@code *p = v}) could not be
 * connected to {@code x} at all.</p>
 *
 * <p>This class supplies the missing half of the model — the
 * <em>cell</em>:</p>
 * <ul>
 *   <li>{@link #designatedObject(TacOperand)} answers "whose storage
 *       does this address name?" — it follows the producer chain
 *       (Assign / Cast / BinaryOp / GetElementPtr) down to the
 *       {@code AddressOf} leaf and returns the object's name.</li>
 *   <li>{@link #cellValues(String)} answers "what was written into
 *       that object's cell?" — it collects the values of every
 *       {@code Store} whose address designates the object.</li>
 * </ul>
 *
 * <p>Together they give the two rules of the model:</p>
 * <pre>
 *   p = &amp;x;   ⇒  p designates x
 *   d = *p;     ⇒  d reads x's cell
 *   *p = v;     ⇒  x's cell becomes v
 * </pre>
 *
 * <p><b>Why the cell only collects stores.</b> A direct assignment
 * {@code x = v} is already visible to the def-use chains that the rest
 * of the engine uses (the {@code Assign} target is the definition of
 * {@code x}), so adding it here would only duplicate — and, worse,
 * would confuse the <em>shadowed</em> variables: in C a block may
 * declare a new {@code x} that shadows an outer one, and TAC gives
 * both the same base name. A store through {@code &amp;x} has no such
 * ambiguity, because the address was taken of one specific
 * declaration.</p>
 *
 * <p><b>Scope.</b> The model is per-function and not flow-sensitive:
 * it answers "which object does this address name" and "what was
 * written into that object <em>somewhere in this function</em>". It is
 * used as a <em>fallback</em> for size/bound resolution, never as a
 * primary definition, so an over-approximation costs recall, not
 * precision.</p>
 */
public final class AddressCells {

    private final TacFunction fn;

    /** Producer map (includes {@code Assign} — see R617 in
     *  {@link AddressOfResolver#producerMap}). */
    private final Map<String, TacInstruction> producers;

    private AddressCells(TacFunction fn) {
        this.fn = fn;
        this.producers = AddressOfResolver.producerMap(fn);
    }

    /** Build the cell model for {@code fn}. */
    public static AddressCells of(TacFunction fn) {
        return new AddressCells(fn);
    }

    /**
     * The name of the object whose storage {@code address} designates,
     * or {@code null} when the address does not name a named object.
     *
     * <p>Examples (all resolved to {@code "x"}):</p>
     * <ul>
     *   <li>{@code &amp;x} — the leaf itself;</li>
     *   <li>{@code p} where {@code p = &amp;x} — through the Assign;</li>
     *   <li>{@code (char *)&amp;x} — through the Cast;</li>
     *   <li>{@code &amp;x.field} / {@code &amp;arr[3]} — the root
     *       object {@code x} / {@code arr}.</li>
     * </ul>
     */
    public String designatedObject(TacOperand address) {
        return AddressOfResolver.rootVariableFollowingAssigns(address, producers);
    }

    /**
     * Every value written into {@code object}'s cell through a pointer,
     * in program order.
     *
     * <p>Empty when nothing was stored into the cell (or when the
     * stores cannot be connected to the object).</p>
     */
    public List<TacOperand.TacVar> cellValues(String object) {
        List<TacOperand.TacVar> out = new ArrayList<>();
        if (fn == null || object == null) return out;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Store st)) continue;
                if (!object.equals(designatedObject(st.address()))) continue;
                if (st.value() instanceof TacOperand.TacVar tv) out.add(tv);
            }
        }
        return out;
    }

    /**
     * The first value written into {@code object}'s cell, or
     * {@code null}. Convenience for callers that only need "some
     * value"; callers that must be conservative over several writes
     * should use {@link #cellValues(String)} and pick the smallest
     * bound themselves.
     */
    public TacOperand.TacVar cellValue(String object) {
        List<TacOperand.TacVar> values = cellValues(object);
        return values.isEmpty() ? null : values.get(0);
    }

    /** The producer map this model was built from (for diagnostics). */
    public Map<String, TacInstruction> producers() {
        return new LinkedHashMap<>(producers);
    }
}
