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
package io.github.maijunsec.fathom.dfa.analyze.dataflow;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R460-4b (2026-08-11): unit tests for
 * {@link TaintFlowTransfer} — the Cooddy-style transfer
 * function that mirrors the legacy {@code TaintChecker}'s
 * core propagation rules.
 *
 * <p>Each test asserts that one specific propagation rule
 * (assign, binary-op, load, store, call, sanitizer) is
 * honored by the new framework. These tests are
 * self-contained: the TaintFlowTransfer is invoked
 * directly (no engine) so the assertions are crisp and
 * don't depend on TAC / CFG / call-graph construction.</p>
 */
public class R460TaintFlowTransferTest {

    private static TaintSource src(String name) {
        return new TaintSource("caller", name, 0, "mock-source", 0);
    }

    private static TaintValue tainted(String name) {
        return TaintValue.tainted(src(name));
    }

    private static TacOperand.TacVar var(String name) {
        return new TacOperand.TacVar(name, 0, TacType.UNKNOWN);
    }

    private static TacType intType() {
        return new TacType.Primitive(TacType.Primitive.PrimitiveKind.INT, 4);
    }

    private static TacOperand.TacConst lit(int v) {
        return new TacOperand.TacConst(v, intType());
    }

    private static Map<TacOperand.TacVar, TaintValue> facts(
            Map.Entry<TacOperand.TacVar, TaintValue>... entries) {
        Map<TacOperand.TacVar, TaintValue> m = new LinkedHashMap<>();
        for (Map.Entry<TacOperand.TacVar, TaintValue> e : entries) {
            m.put(e.getKey(), e.getValue());
        }
        return m;
    }

    // ────────── Per-instruction propagation ──────────

    @Test
    void assignLiteralIsClean() {
        TaintFlowTransfer t = new TaintFlowTransfer();
        TacInstruction.Assign a = new TacInstruction.Assign(
                var("x"), lit(5));
        Map<TacOperand.TacVar, TaintValue> f = facts();
        TaintValue out = t.transferWithFacts(a, TaintValue.CLEAN, f);
        assertEquals(TaintValue.CLEAN, out, "literal source is CLEAN");
    }

    @Test
    void assignTaintedVarPropagates() {
        TaintFlowTransfer t = new TaintFlowTransfer();
        TacInstruction.Assign a = new TacInstruction.Assign(
                var("y"), var("x"));
        Map<TacOperand.TacVar, TaintValue> f = facts(
                Map.entry(var("x"), tainted("recv_call")));
        TaintValue out = t.transferWithFacts(a, TaintValue.CLEAN, f);
        assertTrue(out.isTainted(), "y should be tainted via x");
    }

    @Test
    void binaryOpTaintedAnyArgTaintsResult() {
        TaintFlowTransfer t = new TaintFlowTransfer();
        TacInstruction.BinaryOp b = new TacInstruction.BinaryOp(
                var("z"),
                io.github.maijunsec.fathom.tac.ir.BinaryOperator.PLUS,
                var("a"), var("c"));
        Map<TacOperand.TacVar, TaintValue> f = facts(
                Map.entry(var("a"), TaintValue.CLEAN),
                Map.entry(var("c"), tainted("fscanf_call")));
        TaintValue out = t.transferWithFacts(b, TaintValue.CLEAN, f);
        assertTrue(out.isTainted(), "z should be tainted when any arg is");
    }

    @Test
    void binaryOpBothCleanIsClean() {
        TaintFlowTransfer t = new TaintFlowTransfer();
        TacInstruction.BinaryOp b = new TacInstruction.BinaryOp(
                var("z"),
                io.github.maijunsec.fathom.tac.ir.BinaryOperator.PLUS,
                var("a"), var("b"));
        Map<TacOperand.TacVar, TaintValue> f = facts(
                Map.entry(var("a"), TaintValue.CLEAN),
                Map.entry(var("b"), TaintValue.CLEAN));
        TaintValue out = t.transferWithFacts(b, TaintValue.CLEAN, f);
        assertEquals(TaintValue.CLEAN, out, "two clean args → CLEAN");
    }

    @Test
    void loadPointerPropagatesTaint() {
        TaintFlowTransfer t = new TaintFlowTransfer();
        TacInstruction.Load ld = new TacInstruction.Load(
                var("y"), var("p"));
        Map<TacOperand.TacVar, TaintValue> f = facts(
                Map.entry(var("p"), tainted("recv_buf")));
        TaintValue out = t.transferWithFacts(ld, TaintValue.CLEAN, f);
        assertTrue(out.isTainted(), "load via tainted address → tainted");
    }

    @Test
    void castPassThrough() {
        TaintFlowTransfer t = new TaintFlowTransfer();
        TacInstruction.Cast c = new TacInstruction.Cast(
                var("y"), intType(), var("x"));
        Map<TacOperand.TacVar, TaintValue> f = facts(
                Map.entry(var("x"), tainted("src")));
        TaintValue out = t.transferWithFacts(c, TaintValue.CLEAN, f);
        assertTrue(out.isTainted(), "cast passes taint through");
    }

    @Test
    void callWithTaintedArgTaintsTarget() {
        TaintFlowTransfer t = new TaintFlowTransfer();
        TacInstruction.Call call = new TacInstruction.Call(
                var("c"), var("sink"),
                List.of(var("tainted_arg")));
        Map<TacOperand.TacVar, TaintValue> f = facts(
                Map.entry(var("tainted_arg"), tainted("recv")));
        TaintValue out = t.transferWithFacts(call, TaintValue.CLEAN, f);
        assertTrue(out.isTainted(),
                "call target is tainted when arg is tainted");
    }

    @Test
    void sanitizerResetsTaint() {
        // Use a custom TaintFlowTransfer with a sanitizer
        // set containing "sanitize".
        TaintFlowTransfer t = new TaintFlowTransfer(
                new TaintFlowTransfer.SanitizerSet(
                        java.util.Set.of("sanitize")),
                new java.util.HashMap<>());
        TacInstruction.Call call = new TacInstruction.Call(
                var("c"), var("sanitize"),
                List.of(var("tainted_arg")));
        Map<TacOperand.TacVar, TaintValue> f = facts(
                Map.entry(var("tainted_arg"), tainted("recv")));
        TaintValue out = t.transferWithFacts(call, TaintValue.CLEAN, f);
        assertEquals(TaintValue.CLEAN, out,
                "sanitizer resets taint on call target");
    }

    // ────────── Cross-function propagation ──────────

    @Test
    void propagateArgumentTaintedWinsOverClean() {
        TaintFlowTransfer t = new TaintFlowTransfer();
        TaintValue out = t.propagateArgument(
                var("x"), tainted("recv"), TaintValue.CLEAN);
        assertTrue(out.isTainted(), "tainted arg taints param");
    }

    @Test
    void propagateArgumentCleanParamKeepsClean() {
        TaintFlowTransfer t = new TaintFlowTransfer();
        TaintValue out = t.propagateArgument(
                var("x"), TaintValue.CLEAN, TaintValue.CLEAN);
        assertEquals(TaintValue.CLEAN, out,
                "clean arg + clean param = CLEAN");
    }

    @Test
    void propagateArgumentTopFallsBackToCallee() {
        TaintFlowTransfer t = new TaintFlowTransfer();
        TaintValue out = t.propagateArgument(
                var("x"), TaintValue.TOP, tainted("callee_seed"));
        assertTrue(out.isTainted(),
                "TOP arg falls back to callee param fact");
    }

    @Test
    void propagateReturnTaintedCalleeTaintsCaller() {
        TaintFlowTransfer t = new TaintFlowTransfer();
        TaintValue out = t.propagateReturn(
                tainted("callee_return"), TaintValue.CLEAN);
        assertTrue(out.isTainted(),
                "tainted return taints caller target");
    }

    // ────────── Join semantics ──────────

    @Test
    void joinCleanAndTaintedYieldsTainted() {
        TaintFlowTransfer t = new TaintFlowTransfer();
        TaintValue out = t.join(TaintValue.CLEAN, tainted("src"));
        assertTrue(out.isTainted(),
                "CLEAN ∨ TAINTED = TAINTED (one path tainted → all)");
    }

    @Test
    void joinTopOverriddenByTainted() {
        // Dataflow-specific: a new TAINTED fact overrides
        // a previous TOP. The lattice's symmetric join
        // would return TOP, but dataflow semantics say
        // "more specific wins".
        TaintFlowTransfer t = new TaintFlowTransfer();
        TaintValue out = t.join(TaintValue.TOP, tainted("src"));
        assertTrue(out.isTainted(),
                "TOP overridden by TAINTED (dataflow update)");
    }

    @Test
    void joinTopOverriddenByClean() {
        TaintFlowTransfer t = new TaintFlowTransfer();
        TaintValue out = t.join(TaintValue.TOP, TaintValue.CLEAN);
        assertEquals(TaintValue.CLEAN, out,
                "TOP overridden by CLEAN (dataflow update)");
    }

    @Test
    void joinNullPrefersNonNull() {
        TaintFlowTransfer t = new TaintFlowTransfer();
        assertEquals(TaintValue.CLEAN, t.join(null, TaintValue.CLEAN));
        assertEquals(TaintValue.CLEAN, t.join(TaintValue.CLEAN, null));
    }

    @Test
    void literalToValueAlwaysClean() {
        TaintFlowTransfer t = new TaintFlowTransfer();
        assertEquals(TaintValue.CLEAN, t.literalToValue(lit(42)));
        assertEquals(TaintValue.CLEAN, t.literalToValue(null));
    }

    // ────────── Propagator tests (R460-4c) ──────────

    @Test
    void strcpyPropagatesTaintFromSrc() {
        // strcpy(dst, src) → dst is TAINTED iff src is TAINTED
        TaintFlowTransfer t = new TaintFlowTransfer();
        TacInstruction.Call call = new TacInstruction.Call(
                var("dst"), var("strcpy"),
                List.of(var("dst"), var("src")));
        Map<TacOperand.TacVar, TaintValue> f = facts(
                Map.entry(var("src"), tainted("recv")));
        TaintValue out = t.transferWithFacts(call, TaintValue.CLEAN, f);
        assertTrue(out.isTainted(),
                "strcpy target tainted by src");
    }

    @Test
    void strcpyCleanStaysClean() {
        TaintFlowTransfer t = new TaintFlowTransfer();
        TacInstruction.Call call = new TacInstruction.Call(
                var("dst"), var("strcpy"),
                List.of(var("dst"), var("src")));
        Map<TacOperand.TacVar, TaintValue> f = facts(
                Map.entry(var("src"), TaintValue.CLEAN));
        TaintValue out = t.transferWithFacts(call, TaintValue.CLEAN, f);
        assertEquals(TaintValue.CLEAN, out);
    }

    // ────────── R460-13a: strncat + baseMap ──────────

    @Test
    void strncatPropagatesTaintFromSrc() {
        // strncat(dst, src, n) → dst is TAINTED iff src is TAINTED
        TaintFlowTransfer t = new TaintFlowTransfer();
        TacInstruction.Call call = new TacInstruction.Call(
                var("dst"), var("strncat"),
                List.of(var("dst"), var("src"), var("n")));
        Map<TacOperand.TacVar, TaintValue> f = facts(
                Map.entry(var("src"), tainted("getenv")));
        t.transferWithFacts(call, TaintValue.CLEAN, f);
        assertTrue(f.get(var("dst")).isTainted(),
                "strncat dst tainted by src");
    }

    @Test
    void strncatTaintsBaseWhenDestIsPointerArith() {
        // strncat(data + offset, src, n) where
        //   binop_1 = data_1 + offset
        // The dest arg is `binop_1` (a TacVar with base
        // data_1). After strncat, both binop_1 AND
        // data_1 should be TAINTED. This is the env_01
        // pattern:
        //   data = getenv();
        //   strncat(data + dataLen, env, n);
        //   execlp("sh", "sh", "-c", data, NULL);
        TaintFlowTransfer t = new TaintFlowTransfer();
        // Record base relationship: binop_1 derives from data_1
        t.getBaseMap().record(var("binop_1"), var("data_1"));
        TacInstruction.Call call = new TacInstruction.Call(
                var("ret"), var("strncat"),
                List.of(var("binop_1"), var("env"), var("n")));
        Map<TacOperand.TacVar, TaintValue> f = facts(
                Map.entry(var("env"), tainted("getenv")));
        t.transferWithFacts(call, TaintValue.CLEAN, f);
        assertTrue(f.get(var("binop_1")).isTainted(),
                "strncat dest arg tainted");
        assertTrue(f.get(var("data_1")).isTainted(),
                "strncat base tainted (env_01 fix)");
    }

    @Test
    void baseMapChainFollowsMultipleOffsets() {
        // binop_2 = binop_1 + 4, binop_1 = data_0 + n
        // → baseOf(binop_2) = data_0
        TaintFlowTransfer.BaseMap bm = new TaintFlowTransfer.BaseMap();
        bm.record(var("binop_1"), var("data_0"));
        bm.record(var("binop_2"), var("binop_1"));
        TacOperand.TacVar base = bm.baseOf(var("binop_2"));
        assertEquals("data_0", base.name(),
                "baseOf follows multi-hop chain");
    }

    // ────────── R460-13a+: fgets buffer base ──────────

    @Test
    void fgetsTaintsBaseWhenDestIsPointerArith() {
        // fgets(data + offset, n, stream) where
        //   binop_1 = data_1 + offset
        // The dest arg is `binop_1` (TacVar with
        // base data_1). After fgets, both binop_1
        // AND data_1 should be TAINTED. This is
        // the file_03 pattern:
        //   fgets(data + dataLen, (int)(100-dataLen), pFile);
        //   execlp("sh", "sh", "-c", data, NULL);
        TaintFlowTransfer t = new TaintFlowTransfer();
        t.getBaseMap().record(var("binop_1"), var("data_1"));
        TacInstruction.Call call = new TacInstruction.Call(
                var("ret"), var("fgets"),
                List.of(var("binop_1"), var("n"), var("pFile")));
        Map<TacOperand.TacVar, TaintValue> f = facts();
        t.transferWithFacts(call, TaintValue.CLEAN, f);
        assertTrue(f.get(var("binop_1")).isTainted(),
                "fgets dest arg tainted");
        assertTrue(f.get(var("data_1")).isTainted(),
                "fgets base tainted (file_03 fix)");
    }

    @Test
    void recvTaintsBaseAtArg1() {
        // recv(socket, buf, len, flags) — buffer
        // is at arg 1. The baseMap records
        // buf_1 = binop_1 + 0 → base = some_data.
        TaintFlowTransfer t = new TaintFlowTransfer();
        t.getBaseMap().record(var("buf_1"), var("data_1"));
        TacInstruction.Call call = new TacInstruction.Call(
                var("ret"), var("recv"),
                List.of(var("socket"), var("buf_1"), var("n"), var("0")));
        Map<TacOperand.TacVar, TaintValue> f = facts();
        t.transferWithFacts(call, TaintValue.CLEAN, f);
        assertTrue(f.get(var("data_1")).isTainted(),
                "recv arg-1 base tainted");
    }

    @Test
    void sprintfTaintedByDataArgs() {
        // sprintf(buf, fmt, arg) → buf tainted iff arg >= 2
        TaintFlowTransfer t = new TaintFlowTransfer();
        TacInstruction.Call call = new TacInstruction.Call(
                var("buf"), var("sprintf"),
                List.of(var("buf"), var("fmt"), var("data")));
        Map<TacOperand.TacVar, TaintValue> f = facts(
                Map.entry(var("data"), tainted("recv")));
        TaintValue out = t.transferWithFacts(call, TaintValue.CLEAN, f);
        assertTrue(out.isTainted(), "sprintf target tainted by data");
    }

    @Test
    void sprintfCleanFmtOnly() {
        // sprintf(buf, fmt) — no data args, target CLEAN
        TaintFlowTransfer t = new TaintFlowTransfer();
        TacInstruction.Call call = new TacInstruction.Call(
                var("buf"), var("sprintf"),
                List.of(var("buf"), var("fmt")));
        Map<TacOperand.TacVar, TaintValue> f = facts();
        TaintValue out = t.transferWithFacts(call, TaintValue.CLEAN, f);
        assertEquals(TaintValue.CLEAN, out);
    }

    @Test
    void sscanfTaintsOutputArgs() {
        // sscanf(buf, fmt, &out) → out tainted iff buf tainted;
        // call's target (return count) is CLEAN.
        TaintFlowTransfer t = new TaintFlowTransfer();
        TacInstruction.Call call = new TacInstruction.Call(
                var("ret"), var("sscanf"),
                List.of(var("buf"), var("fmt"), var("out")));
        Map<TacOperand.TacVar, TaintValue> f = facts(
                Map.entry(var("buf"), tainted("recv")),
                Map.entry(var("out"), TaintValue.CLEAN));
        TaintValue out = t.transferWithFacts(call, TaintValue.CLEAN, f);
        // Call target (ret) should be CLEAN
        assertEquals(TaintValue.CLEAN, out, "sscanf target CLEAN");
        // out arg should be tainted (side-effect)
        assertTrue(f.get(var("out")).isTainted(),
                "sscanf taints out arg");
    }

    @Test
    void sscanfCleanBufStaysClean() {
        TaintFlowTransfer t = new TaintFlowTransfer();
        TacInstruction.Call call = new TacInstruction.Call(
                var("ret"), var("sscanf"),
                List.of(var("buf"), var("fmt"), var("out")));
        Map<TacOperand.TacVar, TaintValue> f = facts(
                Map.entry(var("buf"), TaintValue.CLEAN),
                Map.entry(var("out"), TaintValue.CLEAN));
        TaintValue out = t.transferWithFacts(call, TaintValue.CLEAN, f);
        assertEquals(TaintValue.CLEAN, out);
        assertTrue(f.get(var("out")).isClean() || f.get(var("out")).isTop(),
                "sscanf out arg stays clean when buf is clean");
    }

    @Test
    void unknownCallJoinedArgs() {
        // Unknown call (not in propagators): default to
        // joined-args taint.
        TaintFlowTransfer t = new TaintFlowTransfer();
        TacInstruction.Call call = new TacInstruction.Call(
                var("ret"), var("someCall"),
                List.of(var("a"), var("b")));
        Map<TacOperand.TacVar, TaintValue> f = facts(
                Map.entry(var("a"), TaintValue.CLEAN),
                Map.entry(var("b"), tainted("recv")));
        TaintValue out = t.transferWithFacts(call, TaintValue.CLEAN, f);
        assertTrue(out.isTainted(),
                "unknown call: joined-args taint");
    }

    // ────────── Sanitizer tests (R460-4c) ──────────

    @Test
    void sanitizerResetsArgsAndTarget() {
        TaintFlowTransfer.SanitizerSet ss = new TaintFlowTransfer.SanitizerSet(
                Set.of("realpath"));
        TaintFlowTransfer t = new TaintFlowTransfer(ss,
                new java.util.HashMap<>());
        TacInstruction.Call call = new TacInstruction.Call(
                var("clean"), var("realpath"),
                List.of(var("dirty")));
        Map<TacOperand.TacVar, TaintValue> f = facts(
                Map.entry(var("dirty"), tainted("recv")));
        TaintValue out = t.transferWithFacts(call, TaintValue.CLEAN, f);
        assertEquals(TaintValue.CLEAN, out, "sanitizer target CLEAN");
        // Args also reset to CLEAN
        assertEquals(TaintValue.CLEAN, f.get(var("dirty")),
                "sanitizer resets arg taint");
    }

    @Test
    void sanitizerStripsSSASuffix() {
        TaintFlowTransfer.SanitizerSet ss = new TaintFlowTransfer.SanitizerSet(
                Set.of("realpath"));
        TaintFlowTransfer t = new TaintFlowTransfer(ss,
                new java.util.HashMap<>());
        // TAC names callee as `realpath_0` (SSA-suffixed)
        TacInstruction.Call call = new TacInstruction.Call(
                var("clean"), var("realpath_0"),
                List.of(var("dirty")));
        Map<TacOperand.TacVar, TaintValue> f = facts(
                Map.entry(var("dirty"), tainted("recv")));
        TaintValue out = t.transferWithFacts(call, TaintValue.CLEAN, f);
        assertEquals(TaintValue.CLEAN, out,
                "sanitizer works on SSA-suffixed callee name");
    }

    @Test
    void addPropagatorOverridesDefault() {
        TaintFlowTransfer t = new TaintFlowTransfer();
        // Custom propagator: "myFunc" target is always CLEAN
        t.addPropagator("myFunc", (call, facts) -> TaintValue.CLEAN);
        TacInstruction.Call call = new TacInstruction.Call(
                var("ret"), var("myFunc"),
                List.of(var("x")));
        Map<TacOperand.TacVar, TaintValue> f = facts(
                Map.entry(var("x"), tainted("recv")));
        TaintValue out = t.transferWithFacts(call, TaintValue.CLEAN, f);
        assertEquals(TaintValue.CLEAN, out,
                "custom propagator overrides default");
    }

    // ────────── End-to-end via DataFlowEngine on a small source ──────────

    @Test
    void endToEndTaintFlowsThroughAssign() throws Exception {
        // Source: a function that "seeds" a var as tainted
        // (via paramInit) and uses it in a binary-op. The
        // engine should propagate the taint to the result.
        String src = ""
                + "int test_fn(int x) {\n"
                + "    int y = x + 1;\n"
                + "    return y;\n"
                + "}\n";
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();
        TacFunction fn = null;
        for (TacFunction f : prog.functions()) {
            if ("test_fn".equals(f.name())) { fn = f; break; }
        }
        assertNotNull(fn, "test_fn not found");

        // Seed x as TAINTED.
        Map<TacOperand.TacVar, TaintValue> paramInit = new LinkedHashMap<>();
        for (TacOperand.TacVar v : fn.parameters()) {
            paramInit.put(v, tainted("seed"));
        }

        DataFlowEngine<TaintValue> engine = new DataFlowEngine<>(
                new TaintFlowTransfer(), TaintValue.TOP, TaintValue.BOTTOM);
        Map<TacOperand.TacVar, TaintValue> facts =
                engine.analyzeIntra(fn, paramInit);

        // After propagation, every var that derives
        // from x should be TAINTED. Find a var named "y".
        TacOperand.TacVar yVar = null;
        for (TacOperand.TacVar v : facts.keySet()) {
            if (v.name().equals("y")) { yVar = v; break; }
        }
        assertNotNull(yVar, "y var not found");
        TaintValue yFact = facts.get(yVar);
        assertNotNull(yFact, "no fact for y");
        assertTrue(yFact.isTainted(),
                "y (x + 1) should inherit x's taint; got " + yFact);
    }
}
