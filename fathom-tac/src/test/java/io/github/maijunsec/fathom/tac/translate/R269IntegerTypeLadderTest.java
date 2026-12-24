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
package io.github.maijunsec.fathom.tac.translate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * R269 — the integer type ladder, the SSA identity of a use, and the
 * do-while landing edge.
 *
 * <p>Three independent TAC defects, all measured on the Juliet CWE-191
 * corpus:</p>
 *
 * <ol>
 *   <li><b>The integer type ladder.</b> CDT reports an integer type that is
 *       spelled WITHOUT the {@code int} keyword as {@code t_unspecified}
 *       plus the width / signedness modifier flags — {@code short} is
 *       {@code t_unspecified + isShort}, {@code unsigned long} is
 *       {@code t_unspecified + isLong + isUnsigned}, and so on. The
 *       decl-spec translator only consulted the modifiers on its
 *       {@code t_int} arm, so every bare {@code short} / {@code long} /
 *       {@code unsigned} / {@code long long} declaration degraded to
 *       {@code TacType.UNKNOWN} (width 0) — which in turn made every use
 *       of such a variable width-less.</li>
 *
 *   <li><b>The SSA identity of a use.</b> {@code currentVersion} rebuilt the
 *       visible definition with the CALLER's inferred type, producing a
 *       second variable that carried the same SSA name and version but a
 *       different type. {@code TacOperand.TacVar} is a record, so the two
 *       are not equal and every lookup keyed by the variable missed the
 *       definition.</li>
 *
 *   <li><b>The do-while landing edge.</b> The do-while lowering emitted no
 *       explicit {@code Goto} to the body label, so the CFG had no edge
 *       into the loop body and the whole body was unreachable from the
 *       entry block.</li>
 * </ol>
 */
class R269IntegerTypeLadderTest {

    private static TacProgram build(String source) {
        IASTTranslationUnit tu = io.github.maijunsec.fathom.tac.TacDemo.parse(source);
        return new TacBuilder().build(tu);
    }

    private static TacFunction fn(TacProgram prog, String name) {
        return prog.functions().stream()
                .filter(f -> name.equals(f.name()))
                .findFirst().orElseThrow(
                        () -> new AssertionError("no function '" + name + "' in " + prog.functions()));
    }

    /** The declared type of a file-scope variable. */
    private static TacType globalType(TacProgram prog, String name) {
        TacProgram.GlobalVariable g = prog.globalByName(name);
        assertNotNull(g, "no global named '" + name + "' in "
                + prog.globals().stream().map(TacProgram.GlobalVariable::name).toList());
        return g.type();
    }

    private static void assertPrimitive(String what, TacType t,
                                        TacType.PrimitiveKind kind, int sizeBytes) {
        assertNotNull(t, what + ": no type");
        assertTrue(t instanceof TacType.Primitive,
                what + ": expected a primitive type, got " + t);
        TacType.Primitive p = (TacType.Primitive) t;
        assertEquals(kind, p.kind(), what + ": wrong kind in " + t);
        assertEquals(sizeBytes, p.sizeBytes(), what + ": wrong width in " + t);
    }

    @Test
    void everyIntegerSpellingKeepsItsWidth() {
        // The decl-spec translator's ladder, observed on file-scope
        // declarations (the path that goes straight through the decl-spec).
        TacProgram prog = build(
                "short g_short;\n"
              + "signed short g_signed_short;\n"
              + "unsigned short g_unsigned_short;\n"
              + "signed g_signed;\n"
              + "unsigned g_unsigned;\n"
              + "long g_long;\n"
              + "signed long g_signed_long;\n"
              + "unsigned long g_unsigned_long;\n"
              + "long long g_long_long;\n"
              + "signed long long g_signed_long_long;\n"
              + "unsigned long long g_unsigned_long_long;\n"
              + "short int g_short_int;\n"
              + "unsigned int g_unsigned_int;\n"
              + "long int g_long_int;\n"
              + "long long int g_long_long_int;\n"
              + "char g_char;\n"
              + "signed char g_signed_char;\n"
              + "unsigned char g_unsigned_char;\n");
        assertPrimitive("short", globalType(prog, "g_short"),
                TacType.PrimitiveKind.SHORT, 2);
        assertPrimitive("signed short", globalType(prog, "g_signed_short"),
                TacType.PrimitiveKind.SHORT, 2);
        assertPrimitive("unsigned short", globalType(prog, "g_unsigned_short"),
                TacType.PrimitiveKind.USHORT, 2);
        assertPrimitive("signed", globalType(prog, "g_signed"),
                TacType.PrimitiveKind.INT, 4);
        assertPrimitive("unsigned", globalType(prog, "g_unsigned"),
                TacType.PrimitiveKind.UINT, 4);
        assertPrimitive("long", globalType(prog, "g_long"),
                TacType.PrimitiveKind.LONG, 8);
        assertPrimitive("signed long", globalType(prog, "g_signed_long"),
                TacType.PrimitiveKind.LONG, 8);
        assertPrimitive("unsigned long", globalType(prog, "g_unsigned_long"),
                TacType.PrimitiveKind.ULONG, 8);
        assertPrimitive("long long", globalType(prog, "g_long_long"),
                TacType.PrimitiveKind.LONGLONG, 8);
        assertPrimitive("signed long long", globalType(prog, "g_signed_long_long"),
                TacType.PrimitiveKind.LONGLONG, 8);
        assertPrimitive("unsigned long long", globalType(prog, "g_unsigned_long_long"),
                TacType.PrimitiveKind.ULONGLONG, 8);
        assertPrimitive("short int", globalType(prog, "g_short_int"),
                TacType.PrimitiveKind.SHORT, 2);
        assertPrimitive("unsigned int", globalType(prog, "g_unsigned_int"),
                TacType.PrimitiveKind.UINT, 4);
        assertPrimitive("long int", globalType(prog, "g_long_int"),
                TacType.PrimitiveKind.LONG, 8);
        assertPrimitive("long long int", globalType(prog, "g_long_long_int"),
                TacType.PrimitiveKind.LONGLONG, 8);
        assertPrimitive("char", globalType(prog, "g_char"),
                TacType.PrimitiveKind.CHAR, 1);
        assertPrimitive("signed char", globalType(prog, "g_signed_char"),
                TacType.PrimitiveKind.CHAR, 1);
        assertPrimitive("unsigned char", globalType(prog, "g_unsigned_char"),
                TacType.PrimitiveKind.UCHAR, 1);
    }

    @Test
    void longDoubleKeepsTheFloatingPointType() {
        // `long double` is reported by CDT as t_double + isLong, so the
        // new t_unspecified arm must not capture it — it is not an
        // integer type at all.
        TacProgram prog = build("long double g_ld;\ndouble g_d;\nfloat g_f;\n");
        assertPrimitive("long double", globalType(prog, "g_ld"),
                TacType.PrimitiveKind.DOUBLE, 8);
        assertPrimitive("double", globalType(prog, "g_d"),
                TacType.PrimitiveKind.DOUBLE, 8);
        assertPrimitive("float", globalType(prog, "g_f"),
                TacType.PrimitiveKind.FLOAT, 4);
    }

    @Test
    void aUseRefersToTheDefinitionItself() {
        // The visible definition of the merged variable is the SSA
        // authority for its type. The use must be the very same
        // variable object, not a second one that merely shares the SSA
        // name and version.
        TacProgram prog = build(
                "int f(int c, int a, int b) { int r; if (c) { r = a; } else { r = b; } return r; }\n");
        TacFunction f = fn(prog, "f");
        TacInstruction.Phi phi = null;
        for (TacBasicBlock blk : f.blocks()) {
            for (TacInstruction ins : blk.instructions()) {
                if (ins instanceof TacInstruction.Phi p) phi = p;
            }
        }
        assertNotNull(phi, "the merge must carry a Phi");
        TacOperand.TacVar target = (TacOperand.TacVar) phi.target();
        // The use of `r` after the merge must be the Phi's target.
        TacOperand used = null;
        for (TacBasicBlock blk : f.blocks()) {
            for (TacInstruction ins : blk.instructions()) {
                if (ins instanceof TacInstruction.Return r && r.value() != null) used = r.value();
            }
        }
        assertNotNull(used, "the function must return a value");
        assertSame(target, used,
                "the use after the merge must be the merged variable itself");
    }

    @Test
    void aNarrowVariableKeepsItsDeclaredTypeAtTheUseSite() {
        // The Juliet CWE-191 `short_min_*` shape: a `short` variable read
        // in an arithmetic expression. The operand must carry the
        // declared `short` type — a width-less operand makes the
        // narrowing checker ask for the int bounds instead of SHRT_MIN.
        TacProgram prog = build(
                "void f(int c) { short d; d = 0; if (c) { d = 1; } d = d - 1; }\n");
        TacFunction f = fn(prog, "f");
        TacOperand.TacVar operand = null;
        for (TacBasicBlock blk : f.blocks()) {
            for (TacInstruction ins : blk.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.MINUS) {
                    operand = (TacOperand.TacVar) bo.left();
                }
            }
        }
        assertNotNull(operand, "the subtraction must be lowered to a BinaryOp");
        assertPrimitive("the narrow operand", operand.type(),
                TacType.PrimitiveKind.SHORT, 2);
    }

    @Test
    void theDoWhileBodyIsReachableFromTheEntry() {
        // The do-while lowering used to emit no explicit Goto into the
        // body, so the body had no incoming edge and was unreachable —
        // which made every value merged inside the loop look constant.
        TacProgram prog = build(
                "int f(int n) { int i = 0; do { i = i + 1; } while (i < n); return i; }\n");
        TacFunction f = fn(prog, "f");
        TacBasicBlock body = null;
        List<String> labels = new ArrayList<>();
        for (TacBasicBlock b : f.blocks()) {
            labels.add(b.label());
            if (body == null && b.label().startsWith("do_body")) body = b;
        }
        assertNotNull(body, "the do-while body must have its own block: " + labels);
        assertFalse(body.predecessors().isEmpty(),
                "the do-while body must have an incoming CFG edge: " + labels);

        // And it must be reachable from the entry block.
        Set<String> reachable = new HashSet<>();
        Deque<String> todo = new ArrayDeque<>();
        todo.add(TacFunction.ENTRY_LABEL);
        while (!todo.isEmpty()) {
            String l = todo.pop();
            if (!reachable.add(l)) continue;
            TacBasicBlock b = f.block(l);
            if (b == null) continue;
            b.successors().forEach(todo::add);
        }
        assertTrue(reachable.contains(body.label()),
                "the do-while body must be reachable from the entry: " + labels);
    }
}
