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

import java.util.Map;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.LoopInfo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R132: per-loop structural side-table on {@link TacFunction}.
 * The TAC builder populates {@code TacFunction.loopInfos()}
 * with one {@link LoopInfo} entry per lowered for / while /
 * do loop, keyed by the loop's header label. Canonical
 * {@code for (T i = init; i OP bound; i += step)} shapes
 * carry the induction triple; non-canonical shapes carry
 * only the four labels.
 */
public class R132LoopInfoTest {

    @Test
    void canonicalForLoopRecordsInductionTriple() {
        String src = ""
                + "void f() {\n"
                + "    for (int i = 0; i < 10; i++) {\n"
                + "        int x = i;\n"
                + "    }\n"
                + "}\n";
        var program = new TacBuilder().build(TacDemo.parse(src));
        TacFunction fn = program.functions().get(0);
        Map<String, LoopInfo> infos = fn.loopInfos();
        assertEquals(1, infos.size(),
                "expected 1 loop; got " + infos.size() + ": " + infos);
        LoopInfo info = infos.values().iterator().next();
        assertTrue(info.isCanonical(),
                "expected canonical for-loop detection; info=" + info.summary());
        assertNotNull(info.inductionVar(), "induction var should be set");
        assertEquals("i", info.inductionVar().name());
        assertNotNull(info.initExpr(), "init expr should be set");
        assertNotNull(info.boundExpr(), "bound expr should be set");
        assertNotNull(info.stepExpr(), "step expr should be set");
    }

    @Test
    void nonCanonicalForLoopStillRecordsLabels() {
        // No condition, no step. Just `for (;;)` style.
        String src = ""
                + "void f() {\n"
                + "    for (int i = 0; ; ) {\n"
                + "        int x = i;\n"
                + "        if (x > 5) break;\n"
                + "    }\n"
                + "}\n";
        var program = new TacBuilder().build(TacDemo.parse(src));
        TacFunction fn = program.functions().get(0);
        Map<String, LoopInfo> infos = fn.loopInfos();
        assertEquals(1, infos.size());
        LoopInfo info = infos.values().iterator().next();
        assertEquals(false, info.isCanonical(),
                "for-loop with no condition / step should not be canonical");
        // Labels are still populated.
        assertNotNull(info.headerLabel());
        assertNotNull(info.bodyLabel());
        assertNotNull(info.stepLabel());
        assertNotNull(info.exitLabel());
    }

    @Test
    void whileLoopStillRecordsLabels() {
        String src = ""
                + "void f() {\n"
                + "    int i = 0;\n"
                + "    while (i < 5) {\n"
                + "        i = i + 1;\n"
                + "    }\n"
                + "}\n";
        var program = new TacBuilder().build(TacDemo.parse(src));
        TacFunction fn = program.functions().get(0);
        Map<String, LoopInfo> infos = fn.loopInfos();
        assertEquals(1, infos.size(),
                "expected 1 while-loop entry; got " + infos);
        LoopInfo info = infos.values().iterator().next();
        assertEquals(false, info.isCanonical(),
                "while-loop is non-canonical (no init/step slots)");
        assertNotNull(info.headerLabel());
    }

    @Test
    void nestedForLoopsProduceTwoEntries() {
        String src = ""
                + "void f() {\n"
                + "    for (int i = 0; i < 3; i++) {\n"
                + "        for (int j = 0; j < 3; j++) {\n"
                + "            int x = i + j;\n"
                + "        }\n"
                + "    }\n"
                + "}\n";
        var program = new TacBuilder().build(TacDemo.parse(src));
        TacFunction fn = program.functions().get(0);
        Map<String, LoopInfo> infos = fn.loopInfos();
        assertEquals(2, infos.size(),
                "expected 2 nested for-loops; got " + infos);
        // Both should be canonical.
        for (LoopInfo info : infos.values()) {
            assertTrue(info.isCanonical(),
                    "nested for-loop should be canonical; info=" + info.summary());
        }
    }

    // ============== R134+ structural-helper tests ==============

    @Test
    void isLoopBodyEntryForCanonicalFor() {
        // R134+: the structural helper `isLoopBodyEntry`
        // returns true for the body's label and false for
        // unrelated labels. The replacement for the
        // R118-7 `incdec_post` / `incdec` name heuristic
        // (a future R round can drop the heuristic and use
        // this helper to detect "we are inside a loop
        // body").
        String src = ""
                + "void f() {\n"
                + "    for (int i = 0; i < 10; i++) {\n"
                + "        int x = i;\n"
                + "    }\n"
                + "}\n";
        var program = new TacBuilder().build(TacDemo.parse(src));
        TacFunction fn = program.functions().get(0);
        LoopInfo info = fn.loopInfos().values().iterator().next();
        assertTrue(info.isLoopBodyEntry(info.bodyLabel()),
                "body label should be a loop-body entry; got bodyLabel="
                        + info.bodyLabel());
        assertEquals(false, info.isLoopBodyEntry(info.exitLabel()),
                "exit label should NOT be a loop-body entry");
        assertEquals(false, info.isLoopBodyEntry(info.headerLabel()),
                "for-loop header (test) is NOT a body entry; it's the re-entry test");
        assertEquals(false, info.isLoopBodyEntry(info.stepLabel()),
                "for-loop step is NOT a body entry; it's the post-body step");
        assertEquals(false, info.isLoopBodyEntry("not_a_block"),
                "unrelated label should NOT be a body entry");
        assertEquals(false, info.isLoopBodyEntry(null),
                "null label should NOT be a body entry");
    }

    @Test
    void isLoopBodyEntryForWhileLoop() {
        // R134+: while-loop's bodyLabel is the body entry.
        // While-loops have stepLabel == headerLabel (the
        // `continue` target is the test), so the do-while
        // sentinel in the helper (stepLabel == headerLabel)
        // is false here and the helper only recognises the
        // body block.
        String src = ""
                + "void f() {\n"
                + "    int i = 0;\n"
                + "    while (i < 5) {\n"
                + "        i = i + 1;\n"
                + "    }\n"
                + "}\n";
        var program = new TacBuilder().build(TacDemo.parse(src));
        TacFunction fn = program.functions().get(0);
        LoopInfo info = fn.loopInfos().values().iterator().next();
        assertTrue(info.isLoopBodyEntry(info.bodyLabel()));
        assertEquals(false, info.isLoopBodyEntry(info.headerLabel()),
                "while-loop's test/header is NOT a body entry (unlike do-while)");
    }

    // ============== R135 LoopPhi emission tests ==============

    @Test
    void canonicalForEmitsLoopPhiAtTest() {
        // R135: a canonical for-loop's test block has a
        // LoopPhi instruction at the top, rebinding the
        // induction variable. The v1 emission is a no-op
        // SSA-wise (both incoming edges carry the same
        // version) but the structural marker is in the
        // IR. R136 / R137 will use the structural
        // information to drop the R118-7 / R120
        // workarounds.
        String src = ""
                + "void f() {\n"
                + "    for (int i = 0; i < 10; i++) {\n"
                + "        int x = i;\n"
                + "    }\n"
                + "}\n";
        var program = new TacBuilder().build(TacDemo.parse(src));
        TacFunction fn = program.functions().get(0);
        boolean hasLoopPhi = false;
        for (var block : fn.blocks()) {
            for (var ins : block.instructions()) {
                if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.LoopPhi lp) {
                    hasLoopPhi = true;
                    // v1: the target IS the induction var
                    // (no rebind yet), but the LoopPhi is
                    // a real instruction in the IR.
                    assertEquals("i", lp.target() instanceof
                                    io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar tv
                                    ? tv.name() : "?",
                            "LoopPhi target should be the induction var");
                    // headerLabel should be the test block
                    assertEquals(true, lp.headerLabel().startsWith("for_test_"),
                            "LoopPhi headerLabel should be the test block; got "
                                    + lp.headerLabel());
                    // v1: both incoming edges carry the same
                    // value (no-op rebind). The structural
                    // info is the labels, not the SSA.
                    assertEquals(2, lp.incoming().size(),
                            "v1 LoopPhi has two incoming edges");
                }
            }
        }
        assertEquals(true, hasLoopPhi,
                "canonical for-loop should emit a LoopPhi; blocks: " + fn.blocks());
    }

    @Test
    void nonCanonicalForDoesNotEmitLoopPhi() {
        // R135: a non-canonical for-loop (e.g. `for(;;)` with
        // no condition / step) doesn't fit the
        // detectCanonicalFor shape, so no LoopPhi is
        // emitted. The R118-7 incdec-post heuristic
        // still applies (it doesn't need the LoopPhi).
        String src = ""
                + "void f() {\n"
                + "    for (int i = 0; ; ) {\n"
                + "        if (i > 5) break;\n"
                + "        i = i + 1;\n"
                + "    }\n"
                + "}\n";
        var program = new TacBuilder().build(TacDemo.parse(src));
        TacFunction fn = program.functions().get(0);
        boolean hasLoopPhi = false;
        for (var block : fn.blocks()) {
            for (var ins : block.instructions()) {
                if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.LoopPhi) {
                    hasLoopPhi = true;
                }
            }
        }
        assertEquals(false, hasLoopPhi,
                "non-canonical for-loop should NOT emit a LoopPhi; "
                        + "the R118-7 name heuristic still applies");
    }

    @Test
    void whileLoopEmitsLoopPhi() {
        // R140: while-loops with an ID-bearing condition
        // (`i < 5`) emit a LoopPhi at the test block. The
        // induction var is detected from the condition's
        // leftmost ID expression. Both incoming edges
        // carry the pre-loop SSA version (no-op form).
        String src = ""
                + "void f() {\n"
                + "    int i = 0;\n"
                + "    while (i < 5) {\n"
                + "        i = i + 1;\n"
                + "    }\n"
                + "}\n";
        var program = new TacBuilder().build(TacDemo.parse(src));
        TacFunction fn = program.functions().get(0);
        boolean hasLoopPhi = false;
        String phiHeaderLabel = null;
        String phiTargetName = null;
        for (var block : fn.blocks()) {
            for (var ins : block.instructions()) {
                if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.LoopPhi lp) {
                    hasLoopPhi = true;
                    phiHeaderLabel = lp.headerLabel();
                    phiTargetName = lp.target() instanceof
                            io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar tv
                            ? tv.name() : "?";
                    assertEquals(2, lp.incoming().size(),
                            "v1 LoopPhi has two incoming edges (no-op rebind)");
                }
            }
        }
        assertEquals(true, hasLoopPhi,
                "while-loop with ID condition should emit a LoopPhi; blocks: "
                        + fn.blocks());
        assertNotNull(phiHeaderLabel, "LoopPhi header label should be set");
        assertEquals(true, phiHeaderLabel.startsWith("while_test_"),
                "while-loop LoopPhi headerLabel should be the test block; got "
                        + phiHeaderLabel);
        assertEquals("i", phiTargetName,
                "while-loop LoopPhi target should be the induction var `i`");
    }

    @Test
    void doWhileLoopEmitsLoopPhi() {
        // R140: do-while loops with an ID-bearing condition
        // also emit a LoopPhi at the test block. The
        // back-edge incoming is the body block (do-while
        // re-enters the test from the body). Both incoming
        // edges carry the post-body SSA version (no-op
        // form, same as the for / while siblings).
        String src = ""
                + "void f() {\n"
                + "    int i = 0;\n"
                + "    do {\n"
                + "        i = i + 1;\n"
                + "    } while (i < 5);\n"
                + "}\n";
        var program = new TacBuilder().build(TacDemo.parse(src));
        TacFunction fn = program.functions().get(0);
        boolean hasLoopPhi = false;
        String phiHeaderLabel = null;
        String phiTargetName = null;
        for (var block : fn.blocks()) {
            for (var ins : block.instructions()) {
                if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.LoopPhi lp) {
                    hasLoopPhi = true;
                    phiHeaderLabel = lp.headerLabel();
                    phiTargetName = lp.target() instanceof
                            io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar tv
                            ? tv.name() : "?";
                }
            }
        }
        assertEquals(true, hasLoopPhi,
                "do-while-loop with ID condition should emit a LoopPhi; blocks: "
                        + fn.blocks());
        assertNotNull(phiHeaderLabel, "LoopPhi header label should be set");
        assertEquals(true, phiHeaderLabel.startsWith("do_test_"),
                "do-while LoopPhi headerLabel should be the test block; got "
                        + phiHeaderLabel);
        assertEquals("i", phiTargetName,
                "do-while LoopPhi target should be the induction var `i`");
    }

    @Test
    void whileLoopWithConstConditionDoesNotEmitLoopPhi() {
        // R140: degenerate while-loops (no ID in condition,
        // e.g. `while (1)`, `while (foo())`) don't emit a
        // LoopPhi because there's no detectable induction
        // var. The R118-7 / R120 const-truthy path
        // already covers those cases.
        String src = ""
                + "void f() {\n"
                + "    int i = 0;\n"
                + "    while (1) {\n"
                + "        i = i + 1;\n"
                + "        if (i > 5) break;\n"
                + "    }\n"
                + "}\n";
        var program = new TacBuilder().build(TacDemo.parse(src));
        TacFunction fn = program.functions().get(0);
        boolean hasLoopPhi = false;
        for (var block : fn.blocks()) {
            for (var ins : block.instructions()) {
                if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.LoopPhi) {
                    hasLoopPhi = true;
                }
            }
        }
        assertEquals(false, hasLoopPhi,
                "while-loop with const-truthy condition should NOT emit a LoopPhi; "
                        + "the R118-7 const-truthy path still applies");
    }

    @Test
    void nonCanonicalForWithConditionEmitsLoopPhi() {
        // R140: non-canonical for-loops (e.g. no step, or
        // step that's not a simple +=) don't have a
        // detectable induction triple, but if the
        // condition has a leftmost ID we still emit a
        // structural LoopPhi. The back-edge incoming is
        // the body block (no separate step block) and the
        // target is the var's current SSA version (no
        // rebind). This unblocks R136 / R137 to drop the
        // label-prefix fallbacks.
        String src = ""
                + "void f() {\n"
                + "    for (int i = 0; i < 10; ) {\n"
                + "        i = i + 1;\n"
                + "    }\n"
                + "}\n";
        var program = new TacBuilder().build(TacDemo.parse(src));
        TacFunction fn = program.functions().get(0);
        boolean hasLoopPhi = false;
        String phiHeaderLabel = null;
        String phiTargetName = null;
        for (var block : fn.blocks()) {
            for (var ins : block.instructions()) {
                if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.LoopPhi lp) {
                    hasLoopPhi = true;
                    phiHeaderLabel = lp.headerLabel();
                    phiTargetName = lp.target() instanceof
                            io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar tv
                            ? tv.name() : "?";
                }
            }
        }
        assertEquals(true, hasLoopPhi,
                "non-canonical for-loop with ID condition should emit a LoopPhi; "
                        + "blocks: " + fn.blocks());
        assertNotNull(phiHeaderLabel, "LoopPhi header label should be set");
        assertEquals(true, phiHeaderLabel.startsWith("for_test_"),
                "non-canonical for-loop LoopPhi headerLabel should be the test block; "
                        + "got " + phiHeaderLabel);
        assertEquals("i", phiTargetName,
                "non-canonical for-loop LoopPhi target should be the induction var `i`");
    }
}
