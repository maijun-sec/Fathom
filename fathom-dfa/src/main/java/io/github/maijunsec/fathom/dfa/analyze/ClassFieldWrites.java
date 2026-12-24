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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R362: the one reader of <em>what a constructor writes into a class
 * field</em>.
 *
 * <h3>Why one reader</h3>
 *
 * <p>The memory-leak side asked this question twice - once for the
 * plain form of the write and once for the explicit form - and the
 * two answers drifted apart, because the two forms are two different
 * instructions in the IR and only one of them was read.</p>
 *
 * <h3>The shapes</h3>
 *
 * <ul>
 *   <li><b>The plain form</b> - {@code data = value;} in a
 *       constructor.  The IR is an assignment whose target carries
 *       the class-field key, and the value is the source.</li>
 *   <li><b>The explicit form</b> - {@code this->data = value;} in a
 *       constructor.  The IR is an insertvalue whose target carries
 *       the class-field key, and the value is the operand.</li>
 * </ul>
 *
 * <p>Both are "the field now holds this value", and both are read
 * here.</p>
 */
public final class ClassFieldWrites {

    private ClassFieldWrites() { }

    /**
     * The writes of a constructor: the class-field key, and the
     * variables the written values came from.
     *
     * <p>A field can be written more than once, and every write is
     * one entry: the kinds the values stand for form a SET, and a
     * field whose kind is not settled is not judged at all.</p>
     *
     * <p>The names are the BASE names - the memory-leak side asks
     * "which variable of the constructor holds this value", and the
     * base name is what names a variable there.  A caller that needs
     * the VALUE (and not the variable) reads {@link #sources}.</p>
     *
     * @param fn the constructor
     * @return the class-field key to the source variables, in the
     *         order the writes appear
     */
    public static Map<String, List<String>> of(TacFunction fn) {
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (Map.Entry<String, List<TacOperand>> e : sources(fn).entrySet()) {
            List<String> names = new ArrayList<>();
            for (TacOperand source : e.getValue()) {
                if (source instanceof TacOperand.TacVar tv) names.add(tv.name());
            }
            if (!names.isEmpty()) out.put(e.getKey(), names);
        }
        return out;
    }

    /**
     * R399: the writes of a constructor, with the VALUE each write
     * stores.
     *
     * <p>One walk, two projections: {@link #of} answers in the base
     * names of the source variables, this one answers in the operands
     * themselves - and the operands are what a question about the
     * VALUE needs ("is the value written into this member a null
     * source?").  A constant source counts here and not there: the
     * memory-leak side asks which variable holds the value, and a
     * constant holds nothing.</p>
     *
     * <p>The order is the order the writes appear in, so the LAST
     * entry of a key is the value the member holds when the
     * constructor returns.</p>
     *
     * @param fn the constructor
     * @return the class-field key to the written values, in the order
     *         the writes appear
     */
    public static Map<String, List<TacOperand>> sources(TacFunction fn) {
        Map<String, List<TacOperand>> out = new LinkedHashMap<>();
        if (fn == null) return out;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign a) {
                    if (!(a.target() instanceof TacOperand.TacVar tgt)) continue;
                    String key = fn.classFieldKey(tgt);
                    if (key == null || key.isEmpty()) continue;
                    out.computeIfAbsent(key, k -> new ArrayList<>()).add(a.source());
                } else if (ins instanceof TacInstruction.InsertValue iv) {
                    // R362: InsertValue.target() is already a TacVar.
                    TacOperand.TacVar tgt = iv.target();
                    String key = fn.classFieldKey(tgt);
                    if (key == null || key.isEmpty()) continue;
                    out.computeIfAbsent(key, k -> new ArrayList<>()).add(iv.value());
                }
            }
        }
        return out;
    }
}
