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
package io.github.maijunsec.fathom.tac.ir;

import java.util.Collections;
import java.util.List;

/**
 * R134: a side-table record describing a single {@code enum} declaration
 * encountered by the TAC builder.
 *
 * <p>Modelled after the {@code declaredTypes: Map<String, TacType>} side
 * table (R107): enum decls are kept in a builder-level
 * {@code Map<String, EnumDeclInfo>} so the {@link io.github.maijunsec.fathom.tac.ir.TacVar}
 * and {@link io.github.maijunsec.fathom.tac.ir.TacConst} records stay unmodified. The
 * {@code MixedEnumsChecker} reads the side table to detect a
 * {@link TacVar} that is treated as two different enum types in the
 * same function (CWE-704).</p>
 *
 * <p>Pre-R134, the TAC builder stored every enum declarator as
 * {@code TacType.UNKNOWN} (see {@code DeclSpecTranslator.translate}'s
 * {@code IASTEnumerationSpecifier} arm). The enum name, enumerator
 * names, and explicit values were lost on the floor; only a placeholder
 * {@code TacVar} per enumerator with an auto-incremented constant was
 * emitted. R134 records the structured info here so downstream
 * analyses can see the type.</p>
 *
 * <p>Example for {@code enum Color { RED, GREEN = 5, BLUE };}:</p>
 * <pre>
 *   new EnumDeclInfo(
 *       "Color",                                       // enum name
 *       List.of("RED", "GREEN", "BLUE"),               // enumerator names
 *       List.of(0L, 5L, 6L),                            // enumerator values
 *       true);                                         // scoped (C++ `enum class`)
 * </pre>
 */
public record EnumDeclInfo(
        String name,
        List<String> enumerators,
        List<Long> values,
        boolean scoped) implements java.io.Serializable {

    public EnumDeclInfo {
        if (name == null || name.isEmpty()) {
            throw new IllegalArgumentException("enum name must be non-empty");
        }
        if (enumerators == null || enumerators.isEmpty()) {
            throw new IllegalArgumentException("enumerators must be non-empty");
        }
        if (values == null || values.size() != enumerators.size()) {
            throw new IllegalArgumentException("values size must match enumerators size");
        }
        // Defensive immutability — record components are already
        // final, but the lists themselves are mutable views into the
        // caller's data; freeze them so downstream code cannot
        // accidentally mutate the side table.
        enumerators = List.copyOf(enumerators);
        values = List.copyOf(values);
    }

    /** Look up the constant value of an enumerator by name, or null. */
    public Long valueOf(String enumerator) {
        if (enumerator == null) return null;
        int idx = enumerators.indexOf(enumerator);
        return idx < 0 ? null : values.get(idx);
    }

    /** True if {@code enumerator} is a member of this enum. */
    public boolean hasEnumerator(String enumerator) {
        return enumerator != null && enumerators.contains(enumerator);
    }

    @Override
    public String toString() {
        return "EnumDeclInfo{" + name
                + (scoped ? " (scoped)" : "")
                + " enumerators=" + enumerators
                + " values=" + values + "}";
    }
}
