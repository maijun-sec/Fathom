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

import io.github.maijunsec.fathom.dfa.analyze.pointer.AddressCells;
import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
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
import io.github.maijunsec.fathom.dfa.analyze.dataflow.SummaryComputer;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.TransferFunction;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;

/**
 * R617 (2026-11-17): the <b>address-of cell model</b>.
 *
 * <p><b>What was missing.</b> TAC spells "the address of a named
 * object" as {@code TacConst(AddressOf("x",""))} (R607). The
 * <em>producer</em> side of that fact was understood (the taint
 * checker resolves {@code &data} to {@code data}), but the
 * <em>consumer</em> side was not: nothing could answer "which object
 * does this pointer point at" or "what was written into that
 * object's cell". So a pointer initialised with {@code &x} was opaque:</p>
 *
 * <pre>
 *   int *p = &amp;x;
 *   *p = 5;        // the write to x was invisible
 *   d = *p;        // the read of x was invisible
 * </pre>
 *
 * <p><b>What it costs.</b> On the Juliet CWE-121 corpus the
 * {@code CWE805_struct_*} family (Flow Variant 32/41/44/45/51 —
 * "two pointers to the same value inside one function") is written
 * exactly like this:</p>
 *
 * <pre>
 *   twoIntsStruct  *data;
 *   twoIntsStruct **dataPtr1 = &amp;data;
 *   twoIntsStruct **dataPtr2 = &amp;data;
 *   { twoIntsStruct *data = *dataPtr1; data = dataBadBuffer; *dataPtr1 = data; }
 *   { twoIntsStruct *data = *dataPtr2; for (i=0;i&lt;100;i++) data[i] = source[i]; }
 * </pre>
 *
 * <p>The second block's {@code data} is a load through {@code
 * &amp;data}; the cell it reads was written through {@code &amp;data}
 * as well. Without the cell model the bound of that {@code data} was
 * UNKNOWN, so the 100-element write into a 50-element buffer was
 * silently treated as in-bounds — a false negative on every variant
 * of that family.</p>
 *
 * <p><b>What this gate pins.</b></p>
 * <ol>
 *   <li>{@code p = &amp;x} makes {@code p} designate {@code x} — the
 *       object is resolvable through the pointer.</li>
 *   <li>A store through that pointer lands in {@code x}'s cell, and the
 *       cell's value is the stored one.</li>
 *   <li>The bound of a value LOADED through {@code &amp;x} is the bound
 *       of what was stored into {@code x}'s cell — this is what turns
 *       the Juliet family from "no bound" into "50 elements".</li>
 *   <li>End to end: the out-of-bounds write through that pointer is
 *       reported and the in-bounds one is not (so the gate is not
 *       vacuous, and the new capability does not over-fire).</li>
 *   <li>The cross-function summary names the pointer that was written
 *       through (R617-B1 changed the TAC shape so the store's address
 *       IS the pointer; before that it was an intermediate
 *       {@code deref_assign} variable that named nothing).</li>
 * </ol>
 *
 * <p>The TAC is built by hand on purpose: it keeps the gate
 * independent of the frontend's struct handling (the CDT frontend
 * degrades {@code struct} to {@code int} in most shapes) and pins the
 * exact IR the model is defined over.</p>
 */
class R617AddressCellTest {

    // ──────────────── types ────────────────

    private static final TacType INT =
            new TacType.Primitive(TacType.PrimitiveKind.INT, 4);
    private static final TacType STRUCT = new TacType.Struct(
            "_twoIntsStruct", List.of(INT, INT), List.of("intOne", "intTwo"), 8);
    private static final TacType PTR_STRUCT = new TacType.Pointer(STRUCT);
    private static final TacType PTR_PTR_STRUCT = new TacType.Pointer(PTR_STRUCT);
    private static final TacType PTR_INT = new TacType.Pointer(INT);

    private static TacOperand.TacVar var(String name, TacType type) {
        return new TacOperand.TacVar(name, 0, type);
    }

    private static TacOperand.TacVar var(String name, int version, TacType type) {
        return new TacOperand.TacVar(name, version, type);
    }

    private static TacOperand constInt(int v) {
        return new TacOperand.TacConst(v, INT);
    }

    /** {@code &data} — the R607 address constant. */
    private static TacOperand addressOf(String name) {
        return new TacOperand.TacConst(
                new TacOperand.AddressOf(name, ""), PTR_STRUCT);
    }

    // ──────────────── the TAC under test ────────────────

    /**
     * The Juliet {@code CWE805_struct} "two pointers to the same value"
     * shape, hand-built:
     *
     * <pre>
     *   entry:  dataPtr1 = &amp;data
     *           dataPtr2 = &amp;data
     *           call#0  = ALLOCA(byteSize)        // 400 = 50 elements
     *           cast#0  = (struct*) call#0
     *           badBuf  = cast#0
     *           deref#0 = *(dataPtr1)             // reads data's cell
     *           data#1  = deref#0
     *           data#2  = badBuf
     *           *(dataPtr1) = data#2              // writes data's cell
     *           deref#1 = *(dataPtr2)             // reads data's cell
     *           data#3  = deref#1
     *   body:   gep#0   = gep data#3, &lt;index&gt;
     *           *(gep#0) = value
     * </pre>
     *
     * @param byteSize     the allocation size (400 = 50 elements of 8 bytes)
     * @param elementIndex the element index that is written
     */
    private static TacFunction twoPointerFunction(int byteSize, int elementIndex) {
        TacOperand.TacVar dataPtr1 = var("dataPtr1", PTR_PTR_STRUCT);
        TacOperand.TacVar dataPtr2 = var("dataPtr2", PTR_PTR_STRUCT);
        TacOperand.TacVar call0 = var("call", 0, PTR_INT);
        TacOperand.TacVar cast0 = var("cast", 0, PTR_STRUCT);
        TacOperand.TacVar badBuf = var("dataBadBuffer", PTR_STRUCT);
        TacOperand.TacVar deref0 = var("deref", 0, PTR_STRUCT);
        TacOperand.TacVar data1 = var("data", 1, PTR_STRUCT);
        TacOperand.TacVar data2 = var("data", 2, PTR_STRUCT);
        TacOperand.TacVar deref1 = var("deref", 1, PTR_STRUCT);
        TacOperand.TacVar data3 = var("data", 3, PTR_STRUCT);
        TacOperand.TacVar gep0 = var("gep", 0, PTR_STRUCT);
        TacOperand.TacVar value = var("value", STRUCT);

        TacBasicBlock entry = new TacBasicBlock("entry");
        entry.appendInstruction(new TacInstruction.Assign(dataPtr1, addressOf("data")));
        entry.appendInstruction(new TacInstruction.Assign(dataPtr2, addressOf("data")));
        entry.appendInstruction(new TacInstruction.Call(
                call0, new TacOperand.TacConst("ALLOCA", PTR_INT),
                List.of(constInt(byteSize))));
        entry.appendInstruction(new TacInstruction.Cast(cast0, PTR_STRUCT, call0));
        entry.appendInstruction(new TacInstruction.Assign(badBuf, cast0));
        entry.appendInstruction(new TacInstruction.Load(deref0, dataPtr1));
        entry.appendInstruction(new TacInstruction.Assign(data1, deref0));
        entry.appendInstruction(new TacInstruction.Assign(data2, badBuf));
        entry.appendInstruction(new TacInstruction.Store(dataPtr1, data2));
        entry.appendInstruction(new TacInstruction.Load(deref1, dataPtr2));
        entry.appendInstruction(new TacInstruction.Assign(data3, deref1));
        entry.appendInstruction(new TacInstruction.Goto("body"));

        TacBasicBlock body = new TacBasicBlock("body");
        body.appendInstruction(new TacInstruction.GetElementPtr(
                gep0, data3, List.of(constInt(elementIndex)), PTR_STRUCT));
        body.appendInstruction(new TacInstruction.Store(gep0, value));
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

    /** {@code void helper(int *x) { *x = 5; }} — the R617-B1 TAC shape. */
    private static TacFunction writeThroughFunction() {
        TacOperand.TacVar x = var("x", PTR_INT);
        TacOperand.TacVar v = var("v", INT);

        TacBasicBlock entry = new TacBasicBlock("entry");
        entry.appendInstruction(new TacInstruction.Assign(v, constInt(5)));
        entry.appendInstruction(new TacInstruction.Store(x, v));
        entry.appendInstruction(new TacInstruction.Return(null));

        TacFunction fn = new TacFunction("helper", new TacType.Void(), List.of(x));
        fn.addBlock(entry);
        return fn;
    }

    private static FindingReporter runEngine(TacFunction fn) {
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        TacProgram prog = new TacProgram();
        prog.addFunction(fn);
        store.register(prog, "test.c");
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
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
     * 1. {@code p = &x} makes {@code p} designate {@code x}.
     */
    @Test
    void pointerInitialisedWithAnAddressDesignatesThatObject() {
        TacFunction fn = twoPointerFunction(400, 50);
        AddressCells cells = AddressCells.of(fn);

        TacOperand.TacVar dataPtr1 = var("dataPtr1", PTR_PTR_STRUCT);
        assertEquals("data", cells.designatedObject(dataPtr1),
                "a pointer initialised with &data must designate the object 'data'");

        // The leaf itself resolves too — no pointer needed.
        assertEquals("data", cells.designatedObject(addressOf("data")),
                "the address constant itself designates 'data'");

        // A pointer that is NOT initialised with an address designates
        // nothing — the model must not invent an answer.
        TacOperand.TacVar unrelated = var("unrelated", PTR_STRUCT);
        assertNull(cells.designatedObject(unrelated),
                "a pointer with no address producer designates nothing");
    }

    /**
     * 2. A store through the pointer lands in the object's cell.
     */
    @Test
    void storeThroughThePointerLandsInTheObjectsCell() {
        TacFunction fn = twoPointerFunction(400, 50);
        AddressCells cells = AddressCells.of(fn);

        List<TacOperand.TacVar> values = cells.cellValues("data");
        assertEquals(1, values.size(),
                "exactly one store writes the cell of 'data' in this function; got "
                        + values);
        assertEquals("data", values.get(0).name(),
                "the cell holds the value that was stored through the pointer");
        assertEquals(2, values.get(0).version(),
                "the stored value is data#2 (the 50-element buffer)");
    }

    /**
     * 3. The bound of a value LOADED through {@code &x} is the bound of
     *    what was stored into {@code x}'s cell.
     *
     *    <p>This is the assertion that turns the Juliet
     *    {@code CWE805_struct_*} family from "no bound at all" into
     *    "50 elements".</p>
     */
    @Test
    void loadedValueInheritsTheBoundsOfTheCellsContent() {
        TacFunction fn = twoPointerFunction(400, 50);
        TacOperand.TacVar data3 = var("data", 3, PTR_STRUCT);
        Long bound = BufferSizeResolver.sizeOfPublicForDebug(data3, fn);
        assertNotNull(bound,
                "a pointer loaded through &data must get a bound from the cell's content");
        assertEquals(400L, bound,
                "the bound must be the 400-byte (50-element) allocation stored into "
                        + "data's cell, not the struct size (8) and not UNKNOWN");
    }

    /**
     * 4. End to end: the out-of-bounds write through the cell is
     *    reported, and the in-bounds one is not.
     */
    @Test
    void outOfBoundsWriteThroughTheCellIsReported() {
        // 400 bytes = 50 elements of 8 bytes. Element 50 starts at byte
        // 400, i.e. exactly at the end of the buffer.
        assertTrue(countOobPathFindings(runEngine(twoPointerFunction(400, 50))) > 0,
                "element 50 of a 50-element buffer is out of bounds "
                        + "and must be reported as CWE-121");
        assertEquals(0L, countOobPathFindings(runEngine(twoPointerFunction(400, 49))),
                "element 49 of a 50-element buffer is in bounds "
                        + "and must not be reported as CWE-121");
    }

    /**
     * 5. The cross-function summary names the pointer that was written
     *    through.
     *
     *    <p>Before the R617-B1 TAC fix the store's address was an
     *    intermediate {@code deref_assign} variable, so the summary
     *    could only say "modifies deref_assign" — a name the caller
     *    does not have. Now it names the pointer itself.</p>
     */
    @Test
    void summaryNamesThePointerThatWasWrittenThrough() {
        TacFunction fn = writeThroughFunction();
        io.github.maijunsec.fathom.dfa.analyze.dataflow.FunctionSummary<Object, Object, Object>
                summary = new io.github.maijunsec.fathom.dfa.analyze.dataflow.SummaryComputer()
                .compute(fn, new io.github.maijunsec.fathom.dfa.analyze.dataflow.TransferFunction<Object>() { });
        assertTrue(summary.modifies.contains("x"),
                "the summary must name the pointer that was written through; got "
                        + summary.modifies);
    }
}
