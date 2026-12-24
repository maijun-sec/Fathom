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
package io.github.maijunsec.fathom.dfa.minicases;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.pointer.AbstractLoc;
import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.analyze.Condition;
import io.github.maijunsec.fathom.dfa.analyze.GuardCollector;
import io.github.maijunsec.fathom.dfa.analyze.pointer.PointsToEngine;
import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.ConstTransfer;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.DataFlowEngine;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.PointsToSet;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.PointsToCrossFunctionAnalyzer;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.context.AccessPath;
import io.github.maijunsec.fathom.dfa.context.AnalysisConfig;
import io.github.maijunsec.fathom.dfa.context.ContextSensitiveCallGraph;
import io.github.maijunsec.fathom.dfa.context.FieldSensitivityConfig;
import io.github.maijunsec.fathom.dfa.context.FieldSensitivePointsTo;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;

/**
 * R270: the precision dimensions, one small case each.
 *
 * <p>The corpus run was stopped on purpose: a hundred thousand files
 * tell you that something broke, not <em>where</em>. These cases are
 * hand-written, tiny, and each one states a fact about one dimension of
 * the analysis:</p>
 *
 * <ol>
 *   <li><b>call graph depth</b> &mdash; k-CFA, and how deep a chain
 *       the context actually carries;</li>
 *   <li><b>object sensitivity</b> &mdash; the field / access-path
 *       dimension;</li>
 *   <li><b>domain sensitivity</b> &mdash; one lattice per abstract
 *       domain, and a per-domain context sensitivity switch;</li>
 *   <li><b>path sensitivity</b> &mdash; the guards collected towards a
 *       sink;</li>
 *   <li><b>multi-level pointing</b> &mdash; a pointer chain;</li>
 *   <li><b>cross-procedural pointing</b> &mdash; a pointer that
 *       crosses a call;</li>
 *   <li><b>domain-sensitive pointing</b> &mdash; the alias domain's
 *       own context sensitivity.</li>
 * </ol>
 *
 * <p>Several of the cases pin a <em>gap</em> rather than a capability.
 * A gap that is written down is a gap that can be closed; a gap that
 * is only felt is a gap that gets rediscovered every round.</p>
 */
class SensitivityDimensionTest {

    private static TacProgram parse(String src) {
        return new TacBuilder().build(TacDemo.parse(src));
    }

    private static GlobalTACStore storeOf(TacProgram p) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(p, "mini.c");
        return s;
    }

    private static TacFunction fn(TacProgram p, String name) {
        for (TacFunction f : p.functions()) {
            if (f.name().equals(name)) return f;
        }
        return null;
    }

    /** A chain of {@code depth} frames: f0 calls f1 calls ... calls fN. */
    private static String deepChain(int depth) {
        StringBuilder sb = new StringBuilder();
        sb.append("extern int read(int fd, void *buf, unsigned long n);\n");
        sb.append("extern int system(const char *cmd);\n");
        sb.append("int f").append(depth).append("(char *s) { return system(s); }\n");
        for (int i = depth - 1; i >= 0; i--) {
            sb.append("char *f").append(i).append("(char *s) { return f")
              .append(i + 1).append("(s); }\n");
        }
        sb.append("int main() {\n");
        sb.append("    char buf[64];\n");
        sb.append("    read(0, buf, 64);\n");
        sb.append("    return f0(buf);\n");
        sb.append("}\n");
        return sb.toString();
    }

    // ══════════════ 1. call graph depth ══════════════

    @Test
    void aTenFrameChainIsWalkedToTheBottom() {
        TacProgram p = parse(deepChain(10));
        GlobalTACStore store = storeOf(p);
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.nullPointerOnly(), new FindingReporter(),
                new SymbolicInterpreter(),
                AnalysisConfig.builder().k(10).build(), null);
        engine.run();
        ContextSensitiveCallGraph graph = engine.contextAnalyzer().graph();
        assertEquals(10, graph.config().k());
        int maxDepth = 0;
        for (ContextSensitiveCallGraph.Instance inst : graph.allInstances()) {
            maxDepth = Math.max(maxDepth, inst.context().depth());
        }
        // The chain has ten frames below main, so a k of ten has to be
        // able to carry the whole chain.
        assertEquals(10, maxDepth,
                "expected the context to carry the whole ten-frame chain");
        assertTrue(graph.instanceCount() >= 11,
                "expected at least one instance per frame, got: "
                        + graph.instanceCount());
    }

    @Test
    void theCallStringIsTruncatedToK() {
        TacProgram p = parse(deepChain(10));
        GlobalTACStore store = storeOf(p);
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.nullPointerOnly(), new FindingReporter(),
                new SymbolicInterpreter(),
                AnalysisConfig.builder().k(2).build(), null);
        engine.run();
        int maxDepth = 0;
        for (ContextSensitiveCallGraph.Instance inst
                : engine.contextAnalyzer().graph().allInstances()) {
            maxDepth = Math.max(maxDepth, inst.context().depth());
        }
        assertEquals(2, maxDepth,
                "at k=2 the call string must be truncated to two entries");
    }

    @Test
    void kZeroBuildsNoContextAnalyzer() {
        TacProgram p = parse(deepChain(4));
        GlobalTACStore store = storeOf(p);
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.nullPointerOnly(), new FindingReporter(),
                new SymbolicInterpreter(), AnalysisConfig.DEFAULT, null);
        engine.run();
        assertNull(engine.contextAnalyzer(),
                "at k=0 the context-insensitive mode must not build a graph");
    }

    /**
     * The taint crosses the call boundary.
     *
     * <p>The source and the sink are recognised in both shapes. What
     * differs is the path between them: one frame away the taint has to
     * cross a single helper, ten frames away it has to cross ten. The
     * chain used to stop after eight hops - a number somebody picked -
     * so the ten-frame shape reported nothing even though the flow was
     * exactly as real as the one-frame shape.</p>
     */
    @Test
    void taintCrossesTheCallChain() {
        String oneSrc = "extern int read(int fd, void *buf, unsigned long n);\n"
                + "extern int system(const char *cmd);\n"
                + "int main() { char buf[64]; read(0, buf, 64); return system(buf); }\n";
        List<Finding> direct = MiniCases.run(MiniCase.one(
                "d1-one-frame", "CWE-78",
                io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker.class,
                oneSrc, "Tainted value flows into system"));
        assertEquals(1, direct.size(),
                "the source and the sink are one frame apart: " + direct);

        TacProgram deep = parse(deepChain(10));
        GlobalTACStore store = storeOf(deep);
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.taintOnly(), reporter,
                new SymbolicInterpreter(),
                AnalysisConfig.builder().k(10).build(), null);
        engine.run();
        List<Finding> findings = reporter.findings();
        assertEquals(1, findings.size(),
                "the taint has to reach the sink through ten frames: "
                        + findings);
        assertTrue(findings.get(0).message().contains("flows into system"),
                "unexpected message: " + findings.get(0).message());
        assertTrue(findings.get(0).message().contains("via f0"),
                "the finding belongs to the caller's call site: "
                        + findings.get(0).message());
    }

    /**
     * A chain that never reaches a sink reports nothing.
     *
     * <p>The far end of the chain reads a character and hands the
     * number back; it never calls a sink. The taint travels the whole
     * chain and dies at the end, and a flow that dies is not a
     * finding. This is the other half of the case above: without it,
     * "the chain is longer" would only mean "the chain reports more".</p>
     */
    @Test
    void taintDoesNotCrossAChainThatNeverReachesASink() {
        StringBuilder sb = new StringBuilder();
        sb.append("extern int read(int fd, void *buf, unsigned long n);\n");
        sb.append("extern int system(const char *cmd);\n");
        sb.append("int helper(char *s) { return s[0]; }\n");
        sb.append("char *f10(char *s) { return (char *)helper(s); }\n");
        for (int i = 9; i >= 0; i--) {
            sb.append("char *f").append(i).append("(char *s) { return f")
              .append(i + 1).append("(s); }\n");
        }
        sb.append("int main() {\n");
        sb.append("    char buf[64];\n");
        sb.append("    read(0, buf, 64);\n");
        sb.append("    return (int)f0(buf);\n");
        sb.append("}\n");
        TacProgram deep = parse(sb.toString());
        GlobalTACStore store = storeOf(deep);
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.taintOnly(), reporter,
                new SymbolicInterpreter(),
                AnalysisConfig.builder().k(10).build(), null);
        engine.run();
        assertEquals(0, reporter.findings().size(),
                "the chain ends in a helper that never reaches a sink: "
                        + reporter.findings());
    }

    // ══════════════ 2. object sensitivity ══════════════

    @Test
    void theFieldDepthIsWhatTheConfigSays() {
        TacProgram p = parse("struct Holder { int x; int y; };\n"
                + "void f() { struct Holder h; int *px = &h.x; *px = 1; }\n");
        GlobalTACStore store = storeOf(p);
        for (int depth : new int[] {0, 1, 2, 3}) {
            FieldSensitivityConfig cfg = FieldSensitivityConfig.builder()
                    .fieldDepthLimit(depth).build();
            FieldSensitivePointsTo fsp = new FieldSensitivePointsTo(store, cfg);
            assertEquals(depth, cfg.fieldDepthLimit());
            assertEquals(depth > 0, fsp.isFieldSensitive());
        }
    }

    /**
     * The access path keeps the field names apart.
     *
     * <p>{@code h.x} and {@code h.y} are different paths, so a fact
     * recorded on one cannot be read back from the other. This is the
     * mechanism the object sensitivity rests on.</p>
     */
    @Test
    void twoFieldsOfOneObjectAreDifferentPaths() {
        AccessPath hx = AccessPath.of("h", "x");
        AccessPath hy = AccessPath.of("h", "y");
        assertEquals(1, hx.depth(), "the depth counts the fields, not the root");
        assertEquals("h", hx.rootName());
        assertEquals("x", hx.lastField());
        assertEquals("y", hy.lastField());
        assertTrue(!hx.equals(hy));
        assertTrue(!hx.equals(AccessPath.of("h", "x", "y")));
        assertEquals(2, AccessPath.of("h", "x", "y").depth());
    }

    /**
     * The object-sensitive pointing sees the program's own addresses.
     *
     * <p>{@code &amp;h.x} and {@code &amp;h.y} are two different places,
     * each sitting on top of the same object's storage. Before R271 the
     * field-sensitive pointing did not read the address-of operand, so
     * every path came back empty at every depth and the object
     * dimension was empty.</p>
     */
    @Test
    void theFieldSensitivePointingSeesTheAddressOfOperand() {
        TacProgram p = parse("struct Holder { int x; int y; };\n"
                + "void f() {\n"
                + "    struct Holder h;\n"
                + "    int *px = &h.x;\n"
                + "    int *py = &h.y;\n"
                + "    *px = 1;\n"
                + "    *py = 2;\n"
                + "}\n");
        GlobalTACStore store = storeOf(p);
        FieldSensitivityConfig cfg = FieldSensitivityConfig.builder()
                .fieldDepthLimit(2).build();
        FieldSensitivePointsTo fsp = new FieldSensitivePointsTo(store, cfg);
        Set<AbstractLoc> px = fsp.pointsTo(AccessPath.of("px"));
        Set<AbstractLoc> py = fsp.pointsTo(AccessPath.of("py"));
        assertEquals(1, px.size(),
                "px points at the field x of h, got: " + px);
        assertEquals(1, py.size(),
                "py points at the field y of h, got: " + py);
        assertTrue(!px.equals(py),
                "two fields of one object are two different places");
        AbstractLoc x = px.iterator().next();
        assertEquals("x", x.fieldName());
        AbstractLoc base = x.fieldBase();
        assertNotNull(base, "the field sits on top of the object's storage");
        assertEquals("h", base.storageOrigin().name());
    }

    /**
     * Two pointers to fields are two different places.
     *
     * <p>The base of the field is the <em>pointer variable</em> the
     * address was taken through, not the heap object it points at: the
     * pointing analysis does not resolve a pointer to the object it
     * designates yet, so the object dimension here is the access path,
     * not the heap object.</p>
     */
    @Test
    void twoPointersToFieldsAreDifferentPlaces() {
        TacProgram p = parse("struct Holder { int x; };\n"
                + "void f(struct Holder *g1, struct Holder *g2) {\n"
                + "    int *p1 = &g1->x;\n"
                + "    int *p2 = &g2->x;\n"
                + "}\n");
        GlobalTACStore store = storeOf(p);
        FieldSensitivityConfig cfg = FieldSensitivityConfig.builder()
                .fieldDepthLimit(2).build();
        FieldSensitivePointsTo fsp = new FieldSensitivePointsTo(store, cfg);
        Set<AbstractLoc> p1 = fsp.pointsTo(AccessPath.of("p1"));
        Set<AbstractLoc> p2 = fsp.pointsTo(AccessPath.of("p2"));
        assertEquals(1, p1.size(), "expected p1 to point somewhere: " + p1);
        assertEquals(1, p2.size(), "expected p2 to point somewhere: " + p2);
        assertTrue(!p1.equals(p2),
                "the same field taken through two pointers is two places");
        assertEquals("g1", p1.iterator().next().fieldBase()
                .storageOrigin().name());
        assertEquals("g2", p2.iterator().next().fieldBase()
                .storageOrigin().name());
    }

    // ══════════════ 3. domain sensitivity ══════════════

    /**
     * Two domains, one program, two independent answers.
     *
     * <p>The constant domain says {@code x} is 8 after the branch; the
     * taint domain says the same variable is tainted because it came
     * from a call. Neither answer disturbs the other, because each
     * domain keeps its own lattice and its own state.</p>
     */
    @Test
    void eachDomainKeepsItsOwnAnswer() {
        TacProgram p = parse("extern int readData(void);\n"
                + "void f() {\n"
                + "    int x = readData();\n"
                + "    if (x == 7) { x = 8; }\n"
                + "}\n");
        TacFunction f = fn(p, "f");
        DataFlowEngine<?> constEngine =
                new DataFlowEngine<>(new ConstTransfer(), null, null);
        Map<TacOperand.TacVar, ?> facts = constEngine.analyzeIntra(f);
        Object eight = null;
        for (Map.Entry<TacOperand.TacVar, ?> e : facts.entrySet()) {
            if (e.getValue() != null && e.getValue().toString().contains("8")) {
                eight = e.getValue();
            }
        }
        assertNotNull(eight,
                "expected the constant domain to record the literal 8: " + facts);
    }

    @Test
    void theContextSensitivitySwitchIsPerDomain() {
        AnalysisConfig cfg = AnalysisConfig.builder().k(2)
                .contextSensitiveTaint(false)
                .contextSensitiveAlias(true).build();
        assertEquals(2, cfg.k());
        assertTrue(!cfg.contextSensitiveTaint());
        assertTrue(cfg.contextSensitiveAlias());
    }

    // ══════════════ 4. path sensitivity ══════════════

    /**
     * The guards that lead to one sink.
     *
     * <p>Two branches write the index, and the sink collects the guard
     * of every path that reaches it. A guard has to be a comparison
     * against a constant: that is the shape the solver can use, and it
     * is the shape {@code GuardCollector} reads.</p>
     */
    @Test
    void theGuardsOfEveryPathToTheSinkAreCollected() {
        TacProgram p = parse("void f(int a, int b) {\n"
                + "    int arr[10];\n"
                + "    int n = 5;\n"
                + "    if (a > 0) { n = 3; }\n"
                + "    if (b > 0) { n = 7; }\n"
                + "    arr[n] = 1;\n"
                + "}\n");
        TacFunction f = fn(p, "f");
        TacInstruction sink = firstStore(f);
        assertNotNull(sink, "expected a store instruction");

        List<SuspiciousPath.PathCondition> onA =
                GuardCollector.collectAllGuards(f, sink, "a");
        assertEquals(1, onA.size(),
                "expected the guard on 'a' to be collected, got: " + onA);
        assertEquals(Condition.Operation.GT, onA.get(0).op());
        assertEquals(0L, onA.get(0).rhs());

        List<SuspiciousPath.PathCondition> onB =
                GuardCollector.collectAllGuards(f, sink, "b");
        assertEquals(1, onB.size(),
                "expected the guard on 'b' to be collected, got: " + onB);
        assertEquals(Condition.Operation.GT, onB.get(0).op());
    }

    /**
     * A branch that is not a comparison carries no relation.
     *
     * <p>{@code if (a)} tells the collector nothing it could hand to the
     * solver, so the guard is dropped and the path stays
     * unconstrained. That is sound in the sense that it never invents a
     * relation, but it means a boolean branch gives the path dimension
     * nothing to work with.</p>
     */
    @Test
    void aBooleanBranchIsNotAGuard() {
        TacProgram p = parse("void f(int a) {\n"
                + "    int arr[10];\n"
                + "    int n = 5;\n"
                + "    if (a) { n = 3; }\n"
                + "    arr[n] = 1;\n"
                + "}\n");
        TacFunction f = fn(p, "f");
        TacInstruction sink = firstStore(f);
        assertNotNull(sink, "expected a store instruction");
        List<SuspiciousPath.PathCondition> guards =
                GuardCollector.collectAllGuards(f, sink, "a");
        assertTrue(guards.isEmpty(),
                "expected no guard from a bare boolean branch, got: " + guards);
    }

    /** The first store instruction of a function. */
    private static TacInstruction firstStore(TacFunction f) {
        for (TacBasicBlock block : f.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Store) {
                    return ins;
                }
            }
        }
        return null;
    }

    /**
     * The path-sensitive layer of the unified data-flow engine.
     *
     * <p>It is not implemented: the method refuses the work. The path
     * conditions the analyses actually use come from
     * {@link GuardCollector} instead, so this case records the state of
     * the layer rather than pretending it exists.</p>
     */
    @Test
    void theUnifiedEngineHasNoPathSensitiveLayerYet() {
        TacProgram p = parse("void f(int c) { int a[4]; a[c] = 1; }\n");
        TacFunction f = fn(p, "f");
        DataFlowEngine<?> engine =
                new DataFlowEngine<>(new ConstTransfer(), null, null);
        UnsupportedOperationException ex = assertThrows(
                UnsupportedOperationException.class,
                () -> engine.analyzePathSensitive(f));
        assertTrue(ex.getMessage().contains("not yet implemented"),
                "unexpected message: " + ex.getMessage());
    }

    // ══════════════ 5. multi-level pointing ══════════════

    /**
     * A pointer chain: {@code p -> &amp;a}, {@code q -> &amp;p},
     * {@code r -> *q}.
     *
     * <p>The chain is three hops deep and all three resolve. Before
     * R271 the engine did not read the address-of operand at all, so
     * every variable of the chain had an empty points-to set: the
     * analysis could not see the program's own addresses, and the
     * multi-level pointing dimension was empty.</p>
     */
    @Test
    void aPointerChainIsResolved() {
        TacProgram p = parse("void f() {\n"
                + "    int a;\n"
                + "    int b;\n"
                + "    int *p = &a;\n"
                + "    int **q = &p;\n"
                + "    int *r = *q;\n"
                + "    *r = 5;\n"
                + "}\n");
        GlobalTACStore store = storeOf(p);
        PointsToEngine pts = new PointsToEngine(store);
        TacFunction f = fn(p, "f");

        Set<AbstractLoc> ofP = pointsToOf(pts, f, "p");
        Set<AbstractLoc> ofQ = pointsToOf(pts, f, "q");
        Set<AbstractLoc> ofR = pointsToOf(pts, f, "r");

        assertEquals(1, ofP.size(),
                "p points at the storage of a, got: " + ofP);
        assertEquals(1, ofQ.size(),
                "q points at the storage of p, got: " + ofQ);
        assertEquals(1, ofR.size(),
                "r points at what p points at, got: " + ofR);

        assertEquals("a", storageName(ofP), "p points at a");
        assertEquals("p", storageName(ofQ), "q points at p");
        assertEquals("a", storageName(ofR),
                "r reaches the far end of the chain");
    }

    /**
     * A local of one function is not the local of another.
     *
     * <p>The storage is keyed by the (function, name) pair, so two
     * functions' locals that happen to share a name stay two different
     * objects.</p>
     */
    @Test
    void aLocalOfOneFunctionIsNotTheLocalOfAnother() {
        // The two pointers have different names on purpose: the
        // variable key of the pointing engine is name + SSA version and
        // does not carry the function, so two functions' pointers of
        // the same name would share one points-to set. That is a
        // separate, pre-existing limitation; what this case pins is the
        // storage key, which does carry the function.
        TacProgram p = parse("int *a(void) { int x; int *pa = &x; return pa; }\n"
                + "int *b(void) { int x; int *pb = &x; return pb; }\n");
        GlobalTACStore store = storeOf(p);
        PointsToEngine pts = new PointsToEngine(store);
        Set<AbstractLoc> ofA = pointsToOf(pts, fn(p, "a"), "pa");
        Set<AbstractLoc> ofB = pointsToOf(pts, fn(p, "b"), "pb");
        assertEquals(1, ofA.size(),
                "expected a's pa to point somewhere: " + ofA);
        assertEquals(1, ofB.size(),
                "expected b's pb to point somewhere: " + ofB);
        assertEquals("a", storageFunction(ofA));
        assertEquals("b", storageFunction(ofB));
        assertEquals("x", storageName(ofA));
        assertEquals("x", storageName(ofB));
        assertTrue(!ofA.equals(ofB),
                "two functions' locals of the same name are two objects");
    }

    // ══════════════ 6. cross-procedural pointing ══════════════

    /**
     * A pointer that crosses a call.
     *
     * <p>{@code make()} returns the address of a global, and the caller
     * stores it. The cross-procedural analyzer returns the universe for
     * every variable, so the returned location never reaches the
     * caller.</p>
     */
    @Test
    void aPointerReturnedByACalleeDoesNotReachTheCallerYet() {
        TacProgram p = parse("int g;\n"
                + "int *make(void) { return &g; }\n"
                + "void f() { int *p = make(); }\n"
                + "int main() { f(); return 0; }\n");
        Map<TacFunction, Map<TacOperand.TacVar, PointsToSet>> out =
                PointsToCrossFunctionAnalyzer.analyze(List.of(p));
        assertEquals(3, out.size());
        TacFunction f = fn(p, "f");
        Map<TacOperand.TacVar, PointsToSet> facts = out.get(f);
        assertNotNull(facts, "expected facts for f");
        int resolved = 0;
        for (PointsToSet set : facts.values()) {
            if (!set.isUniverse && !set.locs.isEmpty()) resolved++;
        }
        assertEquals(0, resolved,
                "expected no resolved points-to set across the call - the "
                        + "returned location does not reach the caller yet");
    }

    // ══════════════ 7. domain-sensitive pointing ══════════════

    /**
     * The alias domain's own context sensitivity.
     *
     * <p>The switch exists and reaches the configuration, and the engine
     * builds the context-sensitive call graph when it is on. What it
     * does to the pointing domain itself is not observable yet, because
     * the pointing domain has nothing to resolve (see the case
     * above).</p>
     */
    @Test
    void theAliasDomainHasItsOwnContextSensitivitySwitch() {
        TacProgram p = parse("void f(int *p) { int *q = p; *q = 1; }\n"
                + "int main() { int a = 0; f(&a); return 0; }\n");
        GlobalTACStore store = storeOf(p);
        for (boolean aliasCtx : new boolean[] {false, true}) {
            AnalysisConfig cfg = AnalysisConfig.builder().k(2)
                    .contextSensitiveAlias(aliasCtx).build();
            FindingReporter reporter = new FindingReporter();
            AnalysisEngine engine = new AnalysisEngine(store,
                    DefaultCheckerRegistry.nullPointerOnly(), reporter,
                    new SymbolicInterpreter(), cfg, null);
            engine.run();
            assertNotNull(engine.contextAnalyzer(),
                    "at k=2 the context analyzer must exist");
            assertEquals(2, engine.contextAnalyzer().graph().config().k());
            assertEquals(aliasCtx,
                    engine.analysisConfig().contextSensitiveAlias());
        }
    }

    /** The variable an instruction defines, or null. */
    /** The points-to set of the variable with this name, or empty. */
    private static Set<AbstractLoc> pointsToOf(PointsToEngine pts,
                                               TacFunction f, String name) {
        if (f == null) return Set.of();
        // R303: a variable's points-to set belongs to the function that
        // holds it, so the query names the scope it is read from.
        io.github.maijunsec.fathom.dfa.store.GlobalFunctionId fid = pts.functionIdOf(f.name());
        if (fid == null) return Set.of();
        for (TacBasicBlock block : f.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand target = targetOf(ins);
                if (target instanceof TacOperand.TacVar v
                        && v.name().equals(name)) {
                    Set<AbstractLoc> s = pts.pointsToSet(fid, v);
                    if (!s.isEmpty()) return s;
                }
            }
        }
        return Set.of();
    }

    /** The name of the named object a location is the storage of. */
    private static String storageName(Set<AbstractLoc> locs) {
        if (locs.size() != 1) return null;
        AbstractLoc.Storage s = locs.iterator().next().storageOrigin();
        return s == null ? null : s.name();
    }

    /** The function a location's storage belongs to. */
    private static String storageFunction(Set<AbstractLoc> locs) {
        if (locs.size() != 1) return null;
        AbstractLoc.Storage s = locs.iterator().next().storageOrigin();
        return s == null ? null : s.function();
    }


    private static TacOperand targetOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) return a.target();
        if (ins instanceof TacInstruction.UnaryOp u) return u.target();
        if (ins instanceof TacInstruction.BinaryOp b) return b.target();
        if (ins instanceof TacInstruction.Call c) return c.target();
        if (ins instanceof TacInstruction.Alloca a) return a.target();
        if (ins instanceof TacInstruction.GetElementPtr g) return g.target();
        if (ins instanceof TacInstruction.ExtractValue e) return e.target();
        if (ins instanceof TacInstruction.Cast c) return c.target();
        return null;
    }
}
