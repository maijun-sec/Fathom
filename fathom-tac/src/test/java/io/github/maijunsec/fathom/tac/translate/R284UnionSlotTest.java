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
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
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
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * R284 — a union's members share one storage slot.
 *
 * <p>The members of a union are not fields side by side: they are names
 * for the same storage.  A write through one of them is a write through
 * all of them, and a read through another one has to see it.</p>
 *
 * <p>Before R284 the CDT front end lowered a union as a struct — the type
 * said {@code struct}, and every member got an ordinal of its own — so a
 * write through the first member and a read through the second one landed
 * in two different slots and the value never crossed.  The clang front end
 * already gave the members of a union the same address (R238); this round
 * makes the two front ends agree.</p>
 *
 * <p>The members of a <em>struct</em> keep ordinals of their own, and
 * that is pinned here too: the two kinds of aggregate must not end up
 * behaving alike.</p>
 */
class R284UnionSlotTest {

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

    /** The named reads, as "member:indices" - the reads carry the name. */
    private static List<String> aggregateAccesses(TacProgram prog) {
        List<String> out = new ArrayList<>();
        for (TacFunction fn : prog.functions()) {
            for (TacBasicBlock b : fn.blocks()) {
                for (TacInstruction ins : b.instructions()) {
                    if (ins instanceof TacInstruction.ExtractValue ev) {
                        out.add(ev.memberName() + ":" + ev.indices());
                    }
                }
            }
        }
        return out;
    }

    private static TacType parameterType(TacProgram prog, String function) {
        TacFunction fn = prog.functions().stream()
                .filter(f -> function.equals(f.name()))
                .findFirst().orElseThrow();
        return ((TacOperand.TacVar) fn.parameters().get(0)).type();
    }

    @Test
    void aUnionIsTypedAsAUnion() {
        TacProgram prog = build(
                "union U { char *first; char *second; };\n"
              + "int use(U u) { return 0; }\n");
        TacType t = parameterType(prog, "use");
        TacType.Union u = assertInstanceOf(TacType.Union.class, t,
                "a union must be typed as a union, was " + t);
        assertEquals(List.of("first", "second"), u.memberNames(),
                "the union must carry its member names");
    }

    @Test
    void theMembersOfAUnionShareOneSlot() {
        TacProgram prog = build(
                "union U { char *first; char *second; };\n"
              + "void f(U u, char *x) { u.first = x; use(u.second); }\n");
        List<List<Integer>> idx = aggregateIndices(prog);
        assertEquals(2, idx.size(), "expected one write + one read, got " + idx);
        assertEquals(List.of(0), idx.get(0), "write to 'first' is ordinal 0");
        assertEquals(List.of(0), idx.get(1),
                "read of 'second' is ordinal 0 too — the members share the slot");
    }

    @Test
    void theMembersOfAStructKeepTheirOwnSlots() {
        TacProgram prog = build(
                "struct S { char *first; char *second; };\n"
              + "void f(S s, char *x) { s.first = x; use(s.second); }\n");
        List<List<Integer>> idx = aggregateIndices(prog);
        assertEquals(2, idx.size(), "expected one write + one read, got " + idx);
        assertEquals(List.of(0), idx.get(0), "write to 'first' is ordinal 0");
        assertEquals(List.of(1), idx.get(1),
                "read of 'second' is ordinal 1 — a struct's members do not share");
    }

    @Test
    void aUnionIsAsLargeAsItsLargestMember() {
        TacProgram prog = build(
                "union U { char *first; long second; };\n"
              + "int use(U u) { return 0; }\n");
        TacType t = parameterType(prog, "use");
        assertEquals(8, t.sizeBytes(),
                "a union is as large as its largest member, not the sum — was "
                        + t.sizeBytes());
    }

    @Test
    void aTypedefdUnionKeepsItsName() {
        TacProgram prog = build(
                "typedef union { char *first; char *second; } U;\n"
              + "int use(U u) { return 0; }\n");
        TacType t = parameterType(prog, "use");
        TacType.Union u = assertInstanceOf(TacType.Union.class, t,
                "a typedef'd union must be typed as a union, was " + t);
        assertEquals("U", u.name(), "the union must keep the typedef's name");
    }

    @Test
    void aUnionInsideAStructKeepsItsOwnMembers() {
        TacProgram prog = build(
                "union U { char *first; char *second; };\n"
              + "struct Outer { union U inner; };\n"
              + "void f(struct Outer o, char *x) { o.inner.first = x; use(o.inner.second); }\n");
        // The nested access touches the aggregate five times: the struct
        // member `inner` is read, the union's `first` is written into it,
        // the struct is written back, and the read side reads `inner` and
        // then `second`.
        List<List<Integer>> idx = aggregateIndices(prog);
        assertEquals(5, idx.size(), "expected five aggregate accesses, got " + idx);
        for (List<Integer> one : idx) {
            assertEquals(List.of(0), one,
                    "every access of this shape is at ordinal 0, got " + idx);
        }
        // The read of the union's second member has to read the slot the
        // first member was written into.
        List<String> named = aggregateAccesses(prog);
        assertTrue(named.contains("second:[0]"),
                "the read of 'second' must be at ordinal 0, got " + named);
    }

    @Test
    void theUnionIsNotAStructAnyMore() {
        // The whole point of the round: the type says what the aggregate
        // is, so a consumer can tell the two kinds apart.
        TacProgram prog = build(
                "union U { char *first; char *second; };\n"
              + "int use(U u) { return 0; }\n");
        TacType t = parameterType(prog, "use");
        assertTrue(!(t instanceof TacType.Struct),
                "a union must not be typed as a struct, was " + t);
    }
}
