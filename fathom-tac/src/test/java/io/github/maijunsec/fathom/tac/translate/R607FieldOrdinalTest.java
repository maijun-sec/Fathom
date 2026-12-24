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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R607 — field-sensitive struct lowering.
 *
 * <p>Before R607 every field access in the TAC IR used the hard-coded
 * index {@code 0}, so all fields of a struct aliased each other and
 * field-level taint / OOB / uninitialised-read analysis was impossible.
 * The root cause was two-fold:</p>
 *
 * <ol>
 *   <li>CDT's {@code IType.getFields()} comes back EMPTY under this
 *       project's index-less parse, so every struct was typed as
 *       {@code struct S{}} — no field names and a fixed 8-byte size.</li>
 *   <li>Each translator owned a <em>private</em> {@code TypeMapper},
 *       so the type (and any layout registry) was not shared across
 *       the build — the same C++ type could be represented differently
 *       depending on which translator produced it.</li>
 * </ol>
 *
 * <p>R607 harvests the member layout from the AST, shares one
 * {@code TypeMapper} across the whole build, and lowers {@code ->} as a
 * real dereference.</p>
 */
class R607FieldOrdinalTest {

    /** All ExtractValue / InsertValue index lists in the program, in order. */
    private static List<List<Integer>> aggregateIndices(TacProgram prog) {
        List<List<Integer>> out = new ArrayList<>();
        for (TacFunction fn : prog.functions()) {
            for (TacBasicBlock b : fn.blocks()) {
                for (TacInstruction ins : b.instructions()) {
                    if (ins instanceof TacInstruction.ExtractValue ev) {
                        out.add(ev.indices());
                    } else if (ins instanceof TacInstruction.InsertValue iv) {
                        out.add(iv.indices());
                    }
                }
            }
        }
        return out;
    }

    private static TacProgram build(String source) {
        IASTTranslationUnit tu = io.github.maijunsec.fathom.tac.TacDemo.parse(source);
        return new TacBuilder().build(tu);
    }

    @Test
    void structTypeCarriesItsFieldNames() {
        TacProgram prog = build(
                "struct S { int a; char *b; int c; };\n"
              + "int use(S s) { return s.a; }\n");
        TacFunction fn = prog.functions().stream()
                .filter(f -> "use".equals(f.name()))
                .findFirst().orElseThrow();
        TacOperand.TacVar p = (TacOperand.TacVar) fn.parameters().get(0);
        assertTrue(p.type() instanceof io.github.maijunsec.fathom.tac.ir.TacType.Struct,
                "parameter type should be a struct, was " + p.type());
        io.github.maijunsec.fathom.tac.ir.TacType.Struct st = (io.github.maijunsec.fathom.tac.ir.TacType.Struct) p.type();
        assertEquals(List.of("a", "b", "c"), st.fieldNames(),
                "struct must carry its member names in declaration order");
    }

    @Test
    void distinctFieldsGetDistinctOrdinals() {
        TacProgram prog = build(
                "struct S { int a; char *b; int c; };\n"
              + "int use(S s) { return s.a + s.c; }\n");
        List<List<Integer>> idx = aggregateIndices(prog);
        assertEquals(2, idx.size(), "expected two aggregate accesses, got " + idx);
        assertEquals(List.of(0), idx.get(0), "field 'a' must be ordinal 0");
        assertEquals(List.of(2), idx.get(1), "field 'c' must be ordinal 2 (NOT 0)");
    }

    @Test
    void fieldWriteIsVisibleToLaterReads() {
        // R607: the write produced a `field_assign_<f>` variable that
        // nothing ever read again, so the write was invisible to every
        // later read of the struct. The base variable is now re-versioned.
        TacProgram prog = build(
                "struct S { char *a; char *b; };\n"
              + "void f(struct S s, char *x) { s.a = x; use(s.b); }\n");
        List<List<Integer>> idx = aggregateIndices(prog);
        assertEquals(2, idx.size(), "expected one write + one read, got " + idx);
        assertEquals(List.of(0), idx.get(0), "write to field 'a' is ordinal 0");
        assertEquals(List.of(1), idx.get(1), "read of field 'b' is ordinal 1");

        // The read must extract from the aggregate version produced by
        // the write, not from the pre-write version.
        TacFunction fn = prog.functions().stream()
                .filter(f -> "f".equals(f.name()))
                .findFirst().orElseThrow();
        TacOperand.TacVar writeTarget = null;
        TacOperand.TacVar readAggregate = null;
        for (TacBasicBlock b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.InsertValue iv) writeTarget = iv.target();
                if (ins instanceof TacInstruction.ExtractValue ev) readAggregate =
                        (TacOperand.TacVar) ev.aggregate();
            }
        }
        assertNotNull(writeTarget);
        assertNotNull(readAggregate);
        assertEquals(writeTarget.toString(), readAggregate.toString(),
                "the read must extract from the aggregate version the write produced");
    }

    @Test
    void arrowAccessDereferencesThePointer() {
        // R607: `p->b = v` used to lower to `insertvalue p, v, [0]` —
        // the pointer itself was treated as the struct.
        TacProgram prog = build(
                "struct S { int a; int b; };\n"
              + "void f(struct S *p, int v) { p->b = v; }\n");
        boolean sawLoad = false;
        boolean sawStoreThroughPointer = false;
        for (TacFunction fn : prog.functions()) {
            for (TacBasicBlock b : fn.blocks()) {
                for (TacInstruction ins : b.instructions()) {
                    if (ins instanceof TacInstruction.Load ld) {
                        if (ld.address() instanceof TacOperand.TacVar v
                                && v.name().startsWith("p")) {
                            sawLoad = true;
                        }
                    }
                    if (ins instanceof TacInstruction.Store st) {
                        if (st.address() instanceof TacOperand.TacVar v
                                && v.name().startsWith("p")) {
                            sawStoreThroughPointer = true;
                        }
                    }
                }
            }
        }
        assertTrue(sawLoad, "`p->b` must load through the pointer first");
        assertTrue(sawStoreThroughPointer, "`p->b = v` must write back through the pointer");
    }

    @Test
    void typedefdAnonymousStructKeepsItsLayout() {
        TacProgram prog = build(
                "typedef struct { char *a; char *b; } S;\n"
              + "void f(S s, char *x) { s.a = x; use(s.b); }\n");
        List<List<Integer>> idx = aggregateIndices(prog);
        assertEquals(2, idx.size(), "expected one write + one read, got " + idx);
        assertEquals(List.of(0), idx.get(0));
        assertEquals(List.of(1), idx.get(1));
    }

    @Test
    void structSizeFollowsTheRealLayout() {
        // R607: every struct used to report sizeBytes == 8, so
        // sizeof(struct S) was wrong for anything but a one-pointer
        // struct (and memcpy / OOB bound checks inherited the error).
        TacProgram prog = build(
                "struct S { int a; int b; int c; int d; };\n"
              + "int use(S s) { return s.a; }\n");
        TacFunction fn = prog.functions().stream()
                .filter(f -> "use".equals(f.name()))
                .findFirst().orElseThrow();
        TacOperand.TacVar p = (TacOperand.TacVar) fn.parameters().get(0);
        assertEquals(16, p.type().sizeBytes(),
                "4 x int must be 16 bytes, was " + p.type().sizeBytes());
    }

    @Test
    void selfReferentialStructTerminates() {
        // A self-referential struct must not blow the stack while the
        // layout is mapped (the recursive field resolves to a shell).
        TacProgram prog = build(
                "struct node { int v; struct node *next; };\n"
              + "int use(struct node *n) { return n->v; }\n");
        assertFalse(prog.functions().isEmpty(), "expected the function to be translated");
    }
}
