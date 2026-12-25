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
 * <p><b>R446 (2026-12-31): the direct assignments came back — but only
 * where the shadowing is decidable.</b>  The paragraph above says the
 * direct assignments would confuse the shadowed variables, and that is
 * true as long as a reader only knows the NAME.  R388 put the missing
 * fact into the IR: a declaration that shadows a visible variable is
 * recorded as such, so a reader can tell the two variables apart.
 * {@link #localCellValue(String)} uses that fact: it answers "what does
 * the local variable hold" for the reader that needs it — the C++
 * reference binding, whose load reads the cell of the variable it is
 * bound to, and that cell holds the variable's own value.</p>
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

    /**
     * R446: the value a LOCAL VARIABLE holds.
     *
     * <p>A C++ reference binding ({@code int * &amp;r = data;}) is
     * lowered (R282) as {@code r_0 = &amp;data} plus a load through
     * {@code r_0} for every read of {@code r}.  That load reads the
     * CELL of the variable the reference is bound to - and the cell of a
     * plain local variable holds the variable's OWN value.  This model
     * collects only stores THROUGH a pointer, so the cell of a local
     * variable came out empty and the value that flows through the
     * reference was lost.</p>
     *
     * <p><b>Which definitions belong to the variable.</b>  Not all of
     * them: a declaration that shadows an outer variable introduces a
     * DIFFERENT variable that carries the same source name (R388's
     * fact - see {@link TacFunction#isShadowing}), and those
     * definitions are excluded.  Without that, the inner declaration's
     * value would be read as the outer variable's.  The Juliet
     * {@code _33} flow is exactly that shape:</p>
     *
     * <pre>{@code
     * int *data;                 // data_1, data_2 - the outer variable
     * int * &amp;dataRef = data;
     * data = (int *)malloc(10);
     * {
     *     int *data = dataRef;  // data_3 - a NEW variable
     * }
     * }</pre>
     *
     * <p><b>Which one wins.</b>  The variable holds ONE value, and the
     * TAC mints the SSA versions of a name in program order, so the LAST
     * definition (the highest version) is the value the variable
     * holds.  Taking the last one - rather than the smallest of them -
     * keeps the reading exact: a variable that is given a bigger buffer
     * later holds the bigger buffer.</p>
     *
     * @param object the source-level name of the variable
     * @return the variable the name denotes, or {@code null} when the
     *         function does not define it
     */
    public TacOperand.TacVar localCellValue(String object) {
        if (fn == null || object == null) return null;
        TacOperand.TacVar best = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar target = definitionOf(ins);
                if (target == null) continue;
                if (!target.name().equals(object)) continue;
                // R388: a shadowing declaration is a DIFFERENT variable
                // that carries the same source name.
                if (fn.isShadowing(target)) continue;
                if (best == null || target.version() > best.version()) best = target;
            }
        }
        return best;
    }

    /**
     * The variable an instruction defines, or {@code null} when it
     * defines none.
     */
    private static TacOperand.TacVar definitionOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) return varOf(a.target());
        if (ins instanceof TacInstruction.Cast c) return varOf(c.target());
        if (ins instanceof TacInstruction.Phi p) return varOf(p.target());
        if (ins instanceof TacInstruction.LoopPhi p) return varOf(p.target());
        if (ins instanceof TacInstruction.Call c) return varOf(c.target());
        if (ins instanceof TacInstruction.Invoke c) return varOf(c.target());
        if (ins instanceof TacInstruction.VariadicCall c) return varOf(c.target());
        if (ins instanceof TacInstruction.Load l) return varOf(l.target());
        if (ins instanceof TacInstruction.GetElementPtr g) return g.target();
        if (ins instanceof TacInstruction.BinaryOp b) return varOf(b.target());
        if (ins instanceof TacInstruction.UnaryOp u) return varOf(u.target());
        if (ins instanceof TacInstruction.Alloc a) return varOf(a.target());
        if (ins instanceof TacInstruction.Alloca a) return a.target();
        if (ins instanceof TacInstruction.ArrayLoad a) return varOf(a.target());
        if (ins instanceof TacInstruction.MemberLoad m) return varOf(m.target());
        if (ins instanceof TacInstruction.ExtractValue e) return e.target();
        if (ins instanceof TacInstruction.InsertValue i) return i.target();
        return null;
    }

    /** The variable an operand denotes, or {@code null}. */
    private static TacOperand.TacVar varOf(TacOperand op) {
        return op instanceof TacOperand.TacVar v ? v : null;
    }

    /** The producer map this model was built from (for diagnostics). */
    public Map<String, TacInstruction> producers() {
        return new LinkedHashMap<>(producers);
    }
}
