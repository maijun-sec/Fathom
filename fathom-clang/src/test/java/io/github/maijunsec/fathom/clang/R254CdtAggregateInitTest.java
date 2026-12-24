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
package io.github.maijunsec.fathom.clang;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * R254: three places where the CDT backend put the <em>wrong value</em> into
 * the TAC.
 *
 * <p>R245 fixed the aggregate initialisation of the <em>Clang</em> backend;
 * the CDT backend was never fixed, and the way it failed was worse than a
 * loss: a struct initialiser list assigned the <em>whole object</em> once
 * per clause, so the last clause won and every member of the object held
 * the value of the last one.  {@code struct S s = {1, 2};} left both
 * {@code s.a} and {@code s.b} at {@code 2}, and the code that read
 * {@code s.a + s.b} added {@code 2 + 2} instead of {@code 1 + 2}.</p>
 *
 * <p>A compound literal - {@code (int[]){1, 2, 3}} - was dropped whole, so
 * the array it named was empty and the value was a zero the program never
 * had.</p>
 *
 * <p>{@code sizeof...(args)} reported an unknown unary operator, which made
 * the whole variadic template look like a loss.  Its value is not computable
 * from the template pattern - it belongs to the instantiation - so it is a
 * <em>limit</em>, not a loss.</p>
 */
class R254CdtAggregateInitTest {

    /** Lower a snippet with the CDT backend and return the program. */
    private static TacProgram lowerCdt(String source) {
        IASTTranslationUnit tu = io.github.maijunsec.fathom.tac.preprocess.MacroAugmentedParser
                .builder()
                .withBuiltinDefaults()
                .withObjectLikeFromSource(source)
                .withFunctionLikeFromSource(source)
                .build()
                .parse(source);
        return new TacBuilder().build(tu);
    }

    private static List<TacInstruction> of(TacProgram program, String fn) {
        TacFunction f = program.function(fn);
        assertNotNull(f, "the function " + fn + " did not reach the TAC");
        return f.blocks().stream()
                .flatMap(b -> b.instructions().stream())
                .toList();
    }

    /** The comments the translator left, joined. */
    private static String comments(List<TacInstruction> instructions) {
        StringBuilder sb = new StringBuilder();
        for (TacInstruction ins : instructions) {
            if (ins instanceof TacInstruction.Comment c) {
                sb.append(c.text()).append('\n');
            }
        }
        return sb.toString();
    }

    /** The integer value of a constant operand, or {@code null}. */
    private static Long constantOf(TacOperand operand) {
        if (operand instanceof TacOperand.TacConst c
                && c.value() instanceof Long value) {
            return value;
        }
        return null;
    }

    /** The constants stored into an array, in the order they were stored. */
    private static List<Long> storedConstants(List<TacInstruction> instructions) {
        List<Long> out = new ArrayList<>();
        for (TacInstruction ins : instructions) {
            if (ins instanceof TacInstruction.ArrayStore s) {
                Long value = constantOf(s.value());
                if (value != null) {
                    out.add(value);
                }
            }
        }
        return out;
    }

    @Test
    void aStructInitListWritesOneMemberPerClause() {
        TacProgram program = lowerCdt(
                "struct S { int a; int b; };\n"
                + "int use(void) { struct S s = {1, 2}; return s.a + s.b; }\n");
        List<TacInstruction> instructions = of(program, "use");
        String said = comments(instructions);
        assertFalse(said.contains("degraded:"),
                "the struct initialiser was reported as a loss:\n" + said);

        List<TacInstruction.InsertValue> writes = instructions.stream()
                .filter(i -> i instanceof TacInstruction.InsertValue)
                .map(i -> (TacInstruction.InsertValue) i)
                .toList();
        assertEquals(2, writes.size(),
                "the struct initialiser did not write one member per clause:\n"
                        + said);
        assertEquals(List.of(0), writes.get(0).indices(),
                "the first clause did not go into the first member:\n" + said);
        assertEquals(List.of(1), writes.get(1).indices(),
                "the second clause did not go into the second member:\n" + said);
        assertEquals(Long.valueOf(1L), constantOf(writes.get(0).value()),
                "the first member did not get the value of the first clause:\n" + said);
        assertEquals(Long.valueOf(2L), constantOf(writes.get(1).value()),
                "the second member did not get the value of the second clause:\n" + said);
    }

    @Test
    void theMemberReadsSeeWhatTheInitListWrote() {
        TacProgram program = lowerCdt(
                "struct S { int a; int b; };\n"
                + "int use(void) { struct S s = {1, 2}; return s.a + s.b; }\n");
        List<TacInstruction> instructions = of(program, "use");
        String said = comments(instructions);

        List<TacInstruction.InsertValue> writes = instructions.stream()
                .filter(i -> i instanceof TacInstruction.InsertValue)
                .map(i -> (TacInstruction.InsertValue) i)
                .toList();
        List<TacInstruction.ExtractValue> reads = instructions.stream()
                .filter(i -> i instanceof TacInstruction.ExtractValue)
                .map(i -> (TacInstruction.ExtractValue) i)
                .toList();
        assertEquals(2, writes.size(), "no member write reached the TAC:\n" + said);
        assertEquals(2, reads.size(), "no member read reached the TAC:\n" + said);

        // The writes form a chain: the second write builds on the first, so
        // the object that the reads see carries both members.
        assertEquals(writes.get(0).target(), writes.get(1).aggregate(),
                "the second member write did not build on the first:\n" + said);
        assertEquals(writes.get(1).target(), reads.get(0).aggregate(),
                "the member reads did not see what the initialiser wrote:\n" + said);
        assertEquals(writes.get(1).target(), reads.get(1).aggregate(),
                "the member reads did not see what the initialiser wrote:\n" + said);
    }

    @Test
    void aCompoundLiteralKeepsItsElements() {
        TacProgram program = lowerCdt(
                "int use(void) { int *p = (int[]){1, 2, 3}; return p[0] + p[2]; }\n");
        List<TacInstruction> instructions = of(program, "use");
        String said = comments(instructions);
        assertFalse(said.contains("degraded:"),
                "the compound literal was reported as a loss:\n" + said);
        assertEquals(List.of(1L, 2L, 3L), storedConstants(instructions),
                "the elements of the compound literal did not reach the TAC:\n" + said);
    }

    @Test
    void theSizeOfAParameterPackIsALimitAndNotALoss() {
        TacProgram program = lowerCdt(
                "template <typename... Args> int v(Args... args) {\n"
                + "    return sizeof...(args);\n"
                + "}\n"
                + "int use(void) { return v(1, 2, 3); }\n");
        List<TacInstruction> instructions = of(program, "v");
        String said = comments(instructions);
        assertFalse(said.contains("degraded:"),
                "the variadic template was reported as a loss:\n" + said);
        assertTrue(said.contains("limited:"),
                "the size of a parameter pack was not reported as a limit:\n" + said);
        assertFalse(said.contains("unknown unary op"),
                "the size of a parameter pack was still an unknown operator:\n" + said);
    }
}
