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
package io.github.maijunsec.fathom.dfa.checkers.memory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;

/**
 * R615 (2026-11-17): a pointer's pointee size is an ELEMENT size,
 * not a BUFFER size.
 *
 * <p><b>The defect.</b> {@link BufferSizeResolver#arrayLength} used to
 * dereference a pointer type all the way down and, for a
 * pointer-to-struct / pointer-to-union, return the <em>struct's</em>
 * byte size. That number was then recorded (via
 * {@code putIfArray}) as the <em>buffer size</em> of the pointer
 * variable. Because {@code sizeOfInternal} consults the recorded
 * sizes <em>before</em> the malloc &rarr; cast &rarr; assign chain,
 * the bogus element size shadowed the authoritative allocation size:
 *
 * <pre>
 *   struct S *p = (struct S *)malloc(100 * sizeof(struct S));  // 800 bytes
 *   for (i = 0; i &lt; 100; i++) p[i].f = 1;                    // 100 elements
 * </pre>
 *
 * <p>{@code p} got the bound 8 (one struct) instead of 800 (the
 * allocation), the OOB checker then divided 8 bytes by the 8-byte
 * element size and concluded the buffer held <b>one</b> element, so
 * every {@code p[i]} with {@code i >= 1} was reported as a CWE-121
 * overflow. On the Juliet CWE-416 {@code malloc_free_struct_*}
 * corpus that produced <b>356 false positives</b>, 272 of them on
 * Juliet <em>GOOD</em> functions (code that is provably in bounds).
 * The CDT frontend hid the defect because it degrades {@code struct}
 * to {@code int}, and {@code arrayLength(int*)} is null.
 *
 * <p><b>Two follow-on defects the fix exposed.</b> Removing the
 * bogus element size was not enough on its own: the bound then had
 * to be recovered from the allocation, and that recovery needed two
 * more things that were missing.
 *
 * <ol>
 *   <li><b>The merged (PHI) pointer.</b> A pointer assigned inside a
 *       branch and used after the merge is
 *       {@code data_2 = phi(data_0@entry, data_1@if_then_1)}. Every
 *       size table is populated from a single <em>definition</em>, so
 *       none of them can answer for the phi; the lookup fell through
 *       to the declared-type fallback, which yields null for a
 *       pointer-to-struct, so the bound became UNKNOWN and every
 *       access through the merged pointer was silently treated as
 *       in-bounds (76 lost true positives on the Juliet CWE-121
 *       {@code CWE805_struct_*} family).</li>
 *   <li><b>Two same-shaped allocations in one function.</b> The size
 *       tables are keyed by the BARE variable name, so
 *       {@code ALLOCA(50*sizeof(S))} and {@code ALLOCA(100*sizeof(S))}
 *       collide on the call-result name and only the first one is
 *       remembered — the "good" buffer was measured as if it were the
 *       "bad" one. The exact-SSA table fixes the chain walk.</li>
 * </ol>
 *
 * <p><b>What this test pins.</b>
 *
 * <ol>
 *   <li>{@code arrayLength} must not answer an element size for a
 *       pointer-to-struct / pointer-to-union.</li>
 *   <li>The recorded bound of a malloc'd struct buffer must be the
 *       allocation size, not the struct size.</li>
 *   <li>End to end: an in-bounds element access on such a buffer
 *       must not produce a CWE-121 finding, and an out-of-bounds one
 *       still must (so the gate is not vacuous).</li>
 *   <li>The bound of a MERGED pointer must be recovered from the
 *       allocation on the incoming edge.</li>
 *   <li>Two same-shaped allocations in one function must not shadow
 *       each other.</li>
 * </ol>
 *
 * <p>The TAC is built by hand on purpose: the CDT frontend degrades
 * {@code struct} to {@code int}, so a CDT-parsed corpus could not
 * reproduce the defect at all.
 */
class R615Cwe121StructBoundTest {

    // ──────────────── types ────────────────

    private static final TacType INT =
            new TacType.Primitive(TacType.PrimitiveKind.INT, 4);
    private static final TacType STRUCT = new TacType.Struct(
            "_twoIntsStruct", List.of(INT, INT), List.of("intOne", "intTwo"), 8);
    private static final TacType PTR_STRUCT = new TacType.Pointer(STRUCT);
    private static final TacType PTR_INT = new TacType.Pointer(INT);

    private static TacOperand.TacVar var(String name, TacType type) {
        return new TacOperand.TacVar(name, 0, type);
    }

    /** A specific SSA version of a variable. */
    private static TacOperand.TacVar var(String name, int version, TacType type) {
        return new TacOperand.TacVar(name, version, type);
    }

    private static TacOperand constInt(int v) {
        return new TacOperand.TacConst(v, INT);
    }

    // ──────────────── the TAC under test ────────────────

    /**
     * Mirrors the Clang backend's TAC for the Juliet
     * {@code CWE416_Use_After_Free__malloc_free_struct_01.c}
     * {@code goodB2G} function, with the element index made
     * constant so the test does not depend on the loop metadata:
     *
     * <pre>
     *   call_0 = malloc_0(800)
     *   cast_0 = (struct _twoIntsStruct*) call_0
     *   data_2 = cast_0
     *   gep_0  = gep data_2, &lt;index&gt;
     *   load_0 = *(gep_0)
     * </pre>
     *
     * @param byteSize     the malloc size (800 = 100 elements of 8 bytes)
     * @param elementIndex the element index that is accessed
     */
    private static TacFunction structBufferFunction(int byteSize, int elementIndex) {
        TacOperand.TacVar call0 = var("call_0", PTR_INT);
        TacOperand.TacVar cast0 = var("cast_0", PTR_STRUCT);
        TacOperand.TacVar data2 = var("data_2", PTR_STRUCT);
        TacOperand.TacVar gep0 = var("gep_0", PTR_STRUCT);
        TacOperand.TacVar load0 = var("load_0", STRUCT);

        TacBasicBlock entry = new TacBasicBlock("entry");
        entry.appendInstruction(new TacInstruction.Call(
                call0, new TacOperand.TacConst("malloc", PTR_INT),
                List.of(constInt(byteSize))));
        entry.appendInstruction(new TacInstruction.Cast(cast0, PTR_STRUCT, call0));
        entry.appendInstruction(new TacInstruction.Assign(data2, cast0));
        entry.appendInstruction(new TacInstruction.Goto("body"));

        TacBasicBlock body = new TacBasicBlock("body");
        body.appendInstruction(new TacInstruction.GetElementPtr(
                gep0, data2, List.of(constInt(elementIndex)), PTR_STRUCT));
        body.appendInstruction(new TacInstruction.Load(load0, gep0));
        body.appendInstruction(new TacInstruction.Goto("exit"));

        TacBasicBlock exit = new TacBasicBlock("exit");
        exit.appendInstruction(new TacInstruction.Return(null));

        entry.addSuccessor("body");
        body.addPredecessor("entry");
        body.addSuccessor("exit");
        exit.addPredecessor("body");

        TacFunction fn = new TacFunction("f", new TacType.Void(), List.of());
        fn.addBlock(entry);
        fn.addBlock(body);
        fn.addBlock(exit);
        return fn;
    }

    /**
     * Mirrors the Juliet CWE805 {@code struct_alloca} shape: TWO
     * same-shaped stack allocations in one function, the pointer
     * merged across a branch, and the element access made constant:
     *
     * <pre>
     *   entry:     call#0 = ALLOCA_0(400)     // the 50-element buffer
     *              cast#0 = (struct*) call#0
     *              dataBadBuffer = cast#0
     *              call#1 = ALLOCA_0(800)     // the 100-element buffer
     *              cast#1 = (struct*) call#1
     *              dataGoodBuffer = cast#1
     *   if_then:   data#1 = dataBadBuffer    // (or dataGoodBuffer)
     *   if_merge:  data#2 = phi(data#0@entry, data#1@if_then)
     *   body:      gep#0 = gep data#2, &lt;index&gt;
     *              load#0 = *(gep#0)
     * </pre>
     *
     * <p>Note the two call results share the NAME {@code call} and
     * differ only by SSA version — exactly like the real TAC — so
     * this shape discriminates a bare-name size table from an
     * exact-SSA one.</p>
     *
     * @param goodBuffer   {@code true} to merge the 800-byte buffer
     *                     (the Juliet GOOD path), {@code false} for
     *                     the 400-byte one (the Juliet BAD path)
     * @param elementIndex the element index that is accessed
     */
    private static TacFunction mergedStructBufferFunction(boolean goodBuffer,
                                                           int elementIndex) {
        TacOperand.TacVar call0 = var("call", 0, PTR_INT);
        TacOperand.TacVar cast0 = var("cast", 0, PTR_STRUCT);
        TacOperand.TacVar badBuf = var("dataBadBuffer", PTR_STRUCT);
        TacOperand.TacVar call1 = var("call", 1, PTR_INT);
        TacOperand.TacVar cast1 = var("cast", 1, PTR_STRUCT);
        TacOperand.TacVar goodBuf = var("dataGoodBuffer", PTR_STRUCT);
        TacOperand.TacVar data0 = var("data", 0, PTR_STRUCT);
        TacOperand.TacVar data1 = var("data", 1, PTR_STRUCT);
        TacOperand.TacVar data2 = var("data", 2, PTR_STRUCT);
        TacOperand.TacVar gep0 = var("gep", 0, PTR_STRUCT);
        TacOperand.TacVar load0 = var("load", 0, STRUCT);

        TacBasicBlock entry = new TacBasicBlock("entry");
        entry.appendInstruction(new TacInstruction.Call(
                call0, new TacOperand.TacConst("ALLOCA", PTR_INT),
                List.of(constInt(400))));
        entry.appendInstruction(new TacInstruction.Cast(cast0, PTR_STRUCT, call0));
        entry.appendInstruction(new TacInstruction.Assign(badBuf, cast0));
        entry.appendInstruction(new TacInstruction.Call(
                call1, new TacOperand.TacConst("ALLOCA", PTR_INT),
                List.of(constInt(800))));
        entry.appendInstruction(new TacInstruction.Cast(cast1, PTR_STRUCT, call1));
        entry.appendInstruction(new TacInstruction.Assign(goodBuf, cast1));
        entry.appendInstruction(new TacInstruction.Goto("if_then"));

        TacBasicBlock ifThen = new TacBasicBlock("if_then");
        ifThen.appendInstruction(new TacInstruction.Assign(
                data1, goodBuffer ? goodBuf : badBuf));
        ifThen.appendInstruction(new TacInstruction.Goto("if_merge"));

        TacBasicBlock ifMerge = new TacBasicBlock("if_merge");
        ifMerge.appendInstruction(new TacInstruction.Phi(data2, List.of(
                new TacInstruction.Phi.Incoming("entry", data0),
                new TacInstruction.Phi.Incoming("if_then", data1))));
        ifMerge.appendInstruction(new TacInstruction.Goto("body"));

        TacBasicBlock body = new TacBasicBlock("body");
        body.appendInstruction(new TacInstruction.GetElementPtr(
                gep0, data2, List.of(constInt(elementIndex)), PTR_STRUCT));
        body.appendInstruction(new TacInstruction.Load(load0, gep0));
        body.appendInstruction(new TacInstruction.Goto("exit"));

        TacBasicBlock exit = new TacBasicBlock("exit");
        exit.appendInstruction(new TacInstruction.Return(null));

        entry.addSuccessor("if_then");
        ifThen.addPredecessor("entry");
        ifThen.addSuccessor("if_merge");
        ifMerge.addPredecessor("if_then");
        ifMerge.addSuccessor("body");
        body.addPredecessor("if_merge");
        body.addSuccessor("exit");
        exit.addPredecessor("body");

        TacFunction fn = new TacFunction("f", new TacType.Void(), List.of());
        fn.addBlock(entry);
        fn.addBlock(ifThen);
        fn.addBlock(ifMerge);
        fn.addBlock(body);
        fn.addBlock(exit);
        return fn;
    }

    private static FindingReporter runEngine(TacFunction fn) {
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        TacProgram prog = new TacProgram();
        prog.addFunction(fn);
        store.register(prog, "test.c");
        GlobalTACStore global = store;
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(global,
                DefaultCheckerRegistry.outOfBoundsOnly(), reporter);
        engine.run();
        return reporter;
    }

    /**
     * R312: a finding names the <b>detector</b> that produced it, not a
     * weakness token.  The counted set is the out-of-bounds checker's
     * path findings - the same set the old "fathom:CWE-121" filter
     * selected - and the producer identifies them without depending on
     * how the finding happens to be named.
     */
    private static long countOobPathFindings(FindingReporter reporter) {
        return reporter.findings().stream()
                .filter(f -> f.kind() == Finding.Kind.SUSPICIOUS_PATH)
                .filter(f -> "OutOfBounds".equals(f.producerId()))
                .count();
    }

    // ──────────────── the gate ────────────────

    /**
     * 1. A pointer's pointee size must never be reported as the
     *    pointer's buffer size.
     */
    @Test
    void pointerToStructHasNoArrayLength() {
        assertNull(BufferSizeResolver.arrayLengthPublic(PTR_STRUCT),
                "a pointer to a struct has no array length: its pointee's "
                        + "size is an ELEMENT size, not a buffer size");
        assertNull(BufferSizeResolver.arrayLengthPublic(new TacType.Pointer(
                        new TacType.Union("_twoIntsUnion", List.of(INT, INT), 8))),
                "same for a pointer to a union");
        // The C++ `new T[N]` shape (R453) must keep working: the
        // array pointee really does carry the element count.
        assertEquals(10L, BufferSizeResolver.arrayLengthPublic(
                        new TacType.Pointer(new TacType.Array(INT, 10))),
                "a pointer to an array still carries the array's length");
        // A declared struct object still knows its own size.
        assertEquals(8L, BufferSizeResolver.arrayLengthPublic(STRUCT),
                "a declared struct object still reports its own byte size");
    }

    /**
     * 2. The bound of a malloc'd struct buffer is the allocation
     *    size (800), not the struct size (8).
     */
    @Test
    void mallocStructBufferBoundIsTheAllocationSize() {
        TacFunction fn = structBufferFunction(800, 99);
        TacOperand.TacVar data2 = var("data_2", PTR_STRUCT);
        Long bound = BufferSizeResolver.sizeOfPublicForDebug(data2, fn);
        assertNotNull(bound, "the malloc'd buffer must have a bound");
        assertEquals(800L, bound,
                "the bound must be the malloc size (800 bytes = 100 elements), "
                        + "not the struct's element size (8)");
    }

    /**
     * 3. End to end: an in-bounds element access on a malloc'd struct
     *    buffer must not be reported as a CWE-121 overflow. This is
     *    the exact shape that produced 356 false positives.
     */
    @Test
    void inBoundsStructElementAccessIsNotAnOverflow() {
        // 800 bytes = 100 elements of 8 bytes; index 99 is the last
        // valid element.
        FindingReporter reporter = runEngine(structBufferFunction(800, 99));
        assertEquals(0L, countOobPathFindings(reporter),
                "p[99] into a 100-element malloc'd struct buffer is in bounds "
                        + "and must not be reported as CWE-121");
    }

    /**
     * 4. Non-vacuity guard: the check must still fire on a genuine
     *    out-of-bounds access, so (3) is not passing because the
     *    checker went silent.
     */
    @Test
    void outOfBoundsStructElementAccessStillFires() {
        // index 800 is past the end of a 100-element buffer by a wide
        // margin (and past the end of the 800-byte allocation under
        // either the byte or the element reading of the bound).
        FindingReporter reporter = runEngine(structBufferFunction(800, 800));
        assertTrue(countOobPathFindings(reporter) > 0,
                "p[800] into a 100-element / 800-byte buffer is out of bounds "
                        + "and must still be reported as CWE-121");
    }

    /**
     * 5. The bound of a MERGED pointer must be recovered from the
     *    allocation on the incoming edge.
     *
     *    <p>The Juliet BAD path merges the 50-element buffer: the
     *    bound must be 400 bytes (50 elements), so element 50 is out
     *    of bounds and element 49 is not.</p>
     */
    @Test
    void mergedPointerBoundComesFromTheIncomingAllocation() {
        TacFunction fn = mergedStructBufferFunction(false, 50);
        TacOperand.TacVar data2 = var("data", 2, PTR_STRUCT);
        Long bound = BufferSizeResolver.sizeOfPublicForDebug(data2, fn);
        assertNotNull(bound,
                "a merged pointer must still get a bound from its incoming edge");
        assertEquals(400L, bound,
                "the merged pointer must resolve to the 400-byte (50-element) "
                        + "allocation, not to the struct size (8) and not to UNKNOWN");
        assertEquals(0L, countOobPathFindings(runEngine(mergedStructBufferFunction(false, 49))),
                "element 49 of the 50-element buffer is in bounds");
        assertTrue(countOobPathFindings(runEngine(mergedStructBufferFunction(false, 50))) > 0,
                "element 50 of the 50-element buffer is out of bounds "
                        + "and must be reported as CWE-121");
    }

    /**
     * 6. Two same-shaped allocations in one function must not shadow
     *    each other: the GOOD path merges the 100-element buffer, so
     *    its bound must be 800 bytes (100 elements), NOT the 400 bytes
     *    of the other allocation in the same function.
     */
    @Test
    void sameShapedAllocationsDoNotShadowEachOther() {
        TacFunction fn = mergedStructBufferFunction(true, 99);
        TacOperand.TacVar data2 = var("data", 2, PTR_STRUCT);
        Long bound = BufferSizeResolver.sizeOfPublicForDebug(data2, fn);
        assertNotNull(bound, "the merged pointer must have a bound");
        assertEquals(800L, bound,
                "the second ALLOCA (800 bytes) must not be shadowed by the "
                        + "first one (400 bytes)");
        assertEquals(0L, countOobPathFindings(runEngine(mergedStructBufferFunction(true, 99))),
                "element 99 of the 100-element buffer is in bounds "
                        + "and must not be reported as CWE-121");
        assertTrue(countOobPathFindings(runEngine(mergedStructBufferFunction(true, 100))) > 0,
                "element 100 of the 100-element buffer is out of bounds "
                        + "and must be reported as CWE-121");
    }
}
