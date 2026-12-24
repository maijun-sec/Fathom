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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.text.TacTextBuilder;

/**
 * Tests for {@link TacCfgBuilder} and the resulting {@link TacCfg}.
 *
 * <p>Each test builds a small IR by hand (no CDT parser involved) so the
 * expected edges are obvious from the source.</p>
 */
class TacCfgBuilderTest {

    // ───────────────────────────────────────── trivial / straight-line ─────

    @Test
    void singleBlockFallsThroughToExit() {
        TacProgram prog = new TacTextBuilder()
                .addFunction("main", fn -> fn
                        .block("entry", b -> b
                                .assign("x", 0, new TacOperand.TacConst(1L, TacType.UNKNOWN))
                                .ret()))
                .build();
        TacFunction f = prog.function("main");
        TacCfg cfg = TacCfgBuilder.build(f);

        assertEquals("entry", cfg.entryLabel());
        // The function has no "exit" block, so the builder synthesises one.
        assertEquals("__tac_exit__", cfg.exitLabel());
        assertEquals(2, cfg.blocks().size(), "1 real + 1 synthetic exit block");
        assertEquals(1, cfg.edges().size());
        TacCfg.CfgEdge e = cfg.edges().get(0);
        assertEquals("entry", e.from());
        assertEquals(cfg.exitLabel(), e.to());
        assertEquals(TacCfg.EdgeKind.RETURN, e.kind());
    }

    // ───────────────────────────────────────── if / else ──────────────────

    @Test
    void ifElseProducesTwoNormalEdges() {
        TacProgram prog = new TacTextBuilder()
                .addFunction("test", fn -> fn
                        .block("entry", b -> b
                                .branch(new TacOperand.TacConst(1L, TacType.UNKNOWN), "then", "else"))
                        .block("then",  b -> b.ret(new TacOperand.TacConst(1L, TacType.UNKNOWN)))
                        .block("else",  b -> b.ret(new TacOperand.TacConst(0L, TacType.UNKNOWN)))
                        .block("merge", b -> b.ret()))
                .build();
        TacCfg cfg = TacCfgBuilder.build(prog.function("test"));

        // 4 real blocks + 1 synthetic exit
        assertEquals(5, cfg.blocks().size());
        // entry → then (true)  / entry → else (false)  → 2 NORMAL edges
        List<String> entrySucc = cfg.successorsByKind("entry", TacCfg.EdgeKind.NORMAL);
        assertEquals(2, entrySucc.size());
        assertTrue(entrySucc.contains("then"));
        assertTrue(entrySucc.contains("else"));
        // both children → exit (RETURN)
        assertEquals(TacCfg.EdgeKind.RETURN, cfg.successors("then").get(0).kind());
        assertEquals(TacCfg.EdgeKind.RETURN, cfg.successors("else").get(0).kind());
        // merge is unreachable from the entry in this CFG (it's a phantom
        // block the user added)
        assertTrue(cfg.unreachable().contains("merge"));
    }

    // ───────────────────────────────────────── while loop ──────────────

    @Test
    void whileLoopRPOContainsEntryThenExit() {
        TacProgram prog = new TacTextBuilder()
                .addFunction("loop", fn -> fn
                        .block("entry",  b -> b.gotoL("test"))
                        .block("test",   b -> b
                                .branch(new TacOperand.TacConst(1L, TacType.UNKNOWN), "body", "exit"))
                        .block("body",   b -> b.gotoL("test"))
                        .block("exit",   b -> b.ret()))
                .build();
        TacCfg cfg = TacCfgBuilder.build(prog.function("loop"));

        List<String> rpo = cfg.reversePostOrder();
        assertTrue(rpo.contains("entry"));
        assertTrue(rpo.contains("test"));
        assertTrue(rpo.contains("body"));
        assertFalse(rpo.contains(cfg.exitLabel()),
                "exit label should not appear in RPO of reachable blocks");
    }

    // ───────────────────────────────────────── switch ────────────────────

    @Test
    void switchHasOneEdgePerCase() {
        TacProgram prog = new TacTextBuilder()
                .addFunction("sw", fn -> fn
                        .block("entry", b -> b
                                .branch(new TacOperand.TacConst(0L, TacType.UNKNOWN), "case1", "default"))
                        .block("case1",   b -> b.ret(new TacOperand.TacConst(1L, TacType.UNKNOWN)))
                        .block("default", b -> b.ret(new TacOperand.TacConst(0L, TacType.UNKNOWN))))
                .build();
        TacCfg cfg = TacCfgBuilder.build(prog.function("sw"));

        List<String> out = cfg.successorsByKind("entry", TacCfg.EdgeKind.NORMAL);
        assertEquals(2, out.size());
        assertTrue(out.contains("case1"));
        assertTrue(out.contains("default"));
    }

    // ───────────────────────────────────────── unreachable ─────────────

    @Test
    void unreachableDetection() {
        TacProgram prog = new TacTextBuilder()
                .addFunction("u", fn -> fn
                        .block("entry",  b -> b.ret())
                        .block("orphan", b -> b.ret()))
                .build();
        TacCfg cfg = TacCfgBuilder.build(prog.function("u"));

        assertTrue(cfg.unreachable().contains("orphan"));
        assertFalse(cfg.unreachable().contains("entry"));
    }

    // ───────────────────────────────────────── predecessors ──────────────

    @Test
    void predecessorsAreCorrect() {
        TacProgram prog = new TacTextBuilder()
                .addFunction("p", fn -> fn
                        .block("entry", b -> b
                                .branch(new TacOperand.TacConst(1L, TacType.UNKNOWN), "merge", "merge"))
                        .block("merge", b -> b.ret()))
                .build();
        TacCfg cfg = TacCfgBuilder.build(prog.function("p"));
        // both arms of the branch converge on merge
        List<TacCfg.CfgEdge> in = cfg.predecessors("merge");
        assertEquals(2, in.size());
        assertTrue(in.stream().allMatch(e -> "entry".equals(e.from())));
    }

    // ───────────────────────────────────────── return edge ──────────────

    @Test
    void returnEdgeIsClassified() {
        TacProgram prog = new TacTextBuilder()
                .addFunction("r", fn -> fn
                        .block("entry", b -> b.ret(new TacOperand.TacConst(0L, TacType.UNKNOWN))))
                .build();
        TacCfg cfg = TacCfgBuilder.build(prog.function("r"));
        TacCfg.CfgEdge e = cfg.edges().get(0);
        assertEquals(TacCfg.EdgeKind.RETURN, e.kind());
        assertEquals(cfg.exitLabel(), e.to());
    }

    // ───────────────────────────────────────── goto edges ───────────────

    @Test
    void gotoProducesNormalEdge() {
        TacProgram prog = new TacTextBuilder()
                .addFunction("g", fn -> fn
                        .block("entry", b -> b.gotoL("end"))
                        .block("end",   b -> b.ret()))
                .build();
        TacCfg cfg = TacCfgBuilder.build(prog.function("g"));
        List<TacCfg.CfgEdge> es = cfg.successors("entry");
        assertEquals(1, es.size());
        assertEquals(TacCfg.EdgeKind.NORMAL, es.get(0).kind());
        assertEquals("end", es.get(0).to());
    }

    // ───────────────────────────────────────── CFG shape sanity ──────────

    @Test
    void toStringContainsKeyInfo() {
        TacProgram prog = new TacTextBuilder()
                .addFunction("main", fn -> fn
                        .block("entry", b -> b.ret()))
                .build();
        TacCfg cfg = TacCfgBuilder.build(prog.function("main"));
        assertNotNull(cfg.toString());
        // 1 real + 1 synthetic exit
        assertTrue(cfg.toString().contains("2 blocks"));
    }
}