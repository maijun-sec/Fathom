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
package io.github.maijunsec.fathom.dfa.checkers.taint;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker.TaintDomain;
import io.github.maijunsec.fathom.dfa.analyze.TaintDomainTestCaseGenerator.Case;
import io.github.maijunsec.fathom.dfa.analyze.TaintDomainTestCaseGenerator.DomainFlow;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;

import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.analyze.TaintDomainTestCaseGenerator;

/**
 * R89-6: pin the cross-domain + cross-TU taint
 * tracking contract.
 *
 * <p>The {@link TaintDomainTestCaseGenerator} produces
 * small C source snippets that exercise specific
 * domain flows (string source -> string sink, numeric
 * source -> string sink, etc.). These tests assert:</p>
 * <ol>
 *   <li>The generator's {@link Case} list has a stable
 *       order and a unique id for each scenario. This
 *       pins the test corpus so future changes to the
 *       generator surface as a test failure rather than
 *       a silent coverage shift.</li>
 *   <li>The {@link TaintDomain} enum's {@code merge}
 *       combinator follows the documented rules
 *       (UNKNOWN + anything = anything, same + same =
 *       same, different = MIXED).</li>
 *   <li>The {@link TaintChecker#classifySourceDomain}
 *       helper assigns the right domain to a sample of
 *       source callee names (recv -> STRING, strtol ->
 *       NUMERIC, malloc -> POINTER, scanf -> NUMERIC
 *       — see the test for the full table).</li>
 *   <li>Each generated C source builds through the TAC
 *       builder without error. This catches accidental
 *       C-syntax mistakes in the generator (a
 *       generator that produces parse-failed C is
 *       useless for downstream engine tests).</li>
 * </ol>
 *
 * <p>The full engine-level round-trip (run the engine
 * on the generated source and assert the taint set /
 * domain) is part of the future strict-mode work. The
 * R89-6 round pins the generator + the domain-tracking
 * foundation so the strict-mode work has a stable
 * surface to build on.</p>
 */
class R89TaintDomainTest {

    @Test
    void generatorProducesAllSixCases() {
        // The id sequence is part of the public contract:
        // report generators, cross-test referencing, and
        // regression tracking all key off it. Any change
        // to the order or naming must be deliberate.
        TaintDomainTestCaseGenerator gen = new TaintDomainTestCaseGenerator();
        List<Case> cases = gen.generateAll();
        assertEquals(6, cases.size());
        assertEquals("R89-6-DS-SS-01", cases.get(0).id);
        assertEquals(DomainFlow.DS_STRING_STRING,
                cases.get(0).flow);
        assertEquals("R89-6-DS-NN-01", cases.get(1).id);
        assertEquals(DomainFlow.DS_NUMERIC_NUMERIC,
                cases.get(1).flow);
        assertEquals("R89-6-DM-SN-01", cases.get(2).id);
        assertEquals(DomainFlow.DM_STRING_NUMERIC,
                cases.get(2).flow);
        assertEquals("R89-6-DM-NS-01", cases.get(3).id);
        assertEquals(DomainFlow.DM_NUMERIC_STRING,
                cases.get(3).flow);
        assertEquals("R89-6-DX-SS-01", cases.get(4).id);
        assertEquals(DomainFlow.DX_STRING_STRING,
                cases.get(4).flow);
        assertEquals("R89-6-DX-NS-01", cases.get(5).id);
        assertEquals(DomainFlow.DX_NUMERIC_STRING,
                cases.get(5).flow);
    }

    @Test
    void generatorMapIsCompleteAndUnique() {
        TaintDomainTestCaseGenerator gen = new TaintDomainTestCaseGenerator();
        Map<String, Case> map = gen.generateMap();
        // Every generated case must be present in the
        // map and the map must have no duplicate ids.
        assertEquals(gen.generateAll().size(), map.size());
        // The map is keyed by id; assert the id is in
        // the map and the flow matches (we don't
        // compare Case objects directly because Case
        // doesn't override equals — each generateAll()
        // call returns fresh Case instances).
        for (Case c : gen.generateAll()) {
            Case mapped = map.get(c.id);
            assertNotNull(mapped, c + " must be in the map");
            assertEquals(c.flow, mapped.flow,
                    c + " flow must match the map entry");
        }
    }

    @Test
    void crossTUCasesHaveSourceAndSink() {
        // Cross-TU cases must carry the source in
        // sourceCodeA and the sink in sourceCodeB
        // (so the test runner can register them in
        // one store and let the cross-TU call graph
        // resolve the call). The other cases carry
        // the entire source in sourceCode.
        TaintDomainTestCaseGenerator gen = new TaintDomainTestCaseGenerator();
        for (Case c : gen.generateAll()) {
            if (c.flow.name().startsWith("DX_")) {
                assertNotNull(c.sourceCodeA,
                        c + " must have a TU A source");
                assertNotNull(c.sourceCodeB,
                        c + " must have a TU B source");
                assertEquals(null, c.sourceCode,
                        c + " single-TU source must be null");
            } else {
                assertNotNull(c.sourceCode,
                        c + " must have a single-TU source");
                assertEquals(null, c.sourceCodeA,
                        c + " TU A source must be null");
                assertEquals(null, c.sourceCodeB,
                        c + " TU B source must be null");
            }
        }
    }

    @Test
    void generatedSingleTUSourceBuildsViaTacBuilder() {
        // Each single-TU case must build through the TAC
        // builder without error. Parse-failed C is
        // useless for the downstream engine tests.
        TaintDomainTestCaseGenerator gen = new TaintDomainTestCaseGenerator();
        for (Case c : gen.generateAll()) {
            if (c.flow.name().startsWith("DX_")) continue;
            TacProgram prog = new TacBuilder().build(
                    TacDemo.parse(c.sourceCode));
            assertNotNull(prog, c + " must build a TacProgram");
            // Each case declares at least a `bad` /
            // `goodG2B` / `good` triple.
            assertTrue(prog.functions().size() >= 3,
                    c + " must declare bad/goodG2B/good");
        }
    }

    @Test
    void generatedCrossTUSourceBuildsViaTacBuilder() {
        // Cross-TU cases need both TUs registered in the
        // same store so the cross-TU call graph can
        // resolve the call. We use the InMemoryGlobalTACStore
        // exactly the way the Juliet test runner does.
        TaintDomainTestCaseGenerator gen = new TaintDomainTestCaseGenerator();
        for (Case c : gen.generateAll()) {
            if (!c.flow.name().startsWith("DX_")) continue;
            InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
            s.register(new TacBuilder().build(
                    TacDemo.parse(c.sourceCodeA)), "a.c");
            s.register(new TacBuilder().build(
                    TacDemo.parse(c.sourceCodeB)), "b.c");
            // The cross-TU call graph must connect the
            // two TUs (i.e. it has at least one edge
            // from a function in b.c to a function in
            // a.c).
            GlobalCallGraph g = new GlobalCallGraphBuilder(s).build();
            assertTrue(g.edgeCount() >= 1,
                    c + " cross-TU graph must have at least one edge: "
                    + g.stats());
        }
    }

    // ──────────── TaintDomain.merge combinator ────────────

    @Test
    void taintDomainMergeRules() {
        // R89-6: same + same = same; UNKNOWN + x = x;
        // different concrete = MIXED; anything + MIXED
        // = MIXED. The combinator is the heart of the
        // strict-mode flow; getting the rules wrong
        // would let the strict mode miss or fabricate
        // findings.
        assertEquals(TaintDomain.STRING,
                TaintDomain.UNKNOWN.merge(TaintDomain.STRING));
        assertEquals(TaintDomain.NUMERIC,
                TaintDomain.NUMERIC.merge(TaintDomain.UNKNOWN));
        assertEquals(TaintDomain.NUMERIC,
                TaintDomain.NUMERIC.merge(TaintDomain.NUMERIC));
        assertEquals(TaintDomain.MIXED,
                TaintDomain.STRING.merge(TaintDomain.NUMERIC));
        assertEquals(TaintDomain.MIXED,
                TaintDomain.MIXED.merge(TaintDomain.STRING));
        assertEquals(TaintDomain.MIXED,
                TaintDomain.MIXED.merge(TaintDomain.NUMERIC));
        // POINTER + STRING = MIXED: a pointer to a
        // string and a raw string domain merge into the
        // "we don't know" MIXED bucket.
        assertEquals(TaintDomain.MIXED,
                TaintDomain.POINTER.merge(TaintDomain.STRING));
    }

    // ──────────── source classification ────────────

    @Test
    void classifySourceDomainAssignsCorrectBucket() {
        // R89-6: the classifier is intentionally narrow.
        // Anything not in the table below is
        // STRING (the catch-all for "reads a buffer
        // full of stuff"). The narrow table is the
        // reason the strict mode only suppresses the
        // cases the user explicitly asked for.
        assertEquals(TaintDomain.STRING,
                TaintChecker.classifySourceDomain("recv"));
        assertEquals(TaintDomain.STRING,
                TaintChecker.classifySourceDomain("fgets"));
        assertEquals(TaintDomain.STRING,
                TaintChecker.classifySourceDomain("getenv"));
        assertEquals(TaintDomain.STRING,
                TaintChecker.classifySourceDomain("read"));
        // Numeric sources
        assertEquals(TaintDomain.NUMERIC,
                TaintChecker.classifySourceDomain("strtol"));
        assertEquals(TaintDomain.NUMERIC,
                TaintChecker.classifySourceDomain("strtoul"));
        assertEquals(TaintDomain.NUMERIC,
                TaintChecker.classifySourceDomain("atoi"));
        assertEquals(TaintDomain.NUMERIC,
                TaintChecker.classifySourceDomain("scanf"));
        // Pointer sources
        assertEquals(TaintDomain.POINTER,
                TaintChecker.classifySourceDomain("malloc"));
        assertEquals(TaintDomain.POINTER,
                TaintChecker.classifySourceDomain("calloc"));
        assertEquals(TaintDomain.POINTER,
                TaintChecker.classifySourceDomain("operator new"));
        // Case-insensitive: the IR callee is
        // typically lowercase, but C macros can
        // preserve the macro's case (e.g. SYSTEM
        // after #define SYSTEM system).
        assertEquals(TaintDomain.STRING,
                TaintChecker.classifySourceDomain("RECV"));
    }

    // ──────────── domain propagation sanity ────────────

    @Test
    void everyGeneratedCaseIsParseableAndHasExpectedFunctions() {
        // Smoke test: every case in the generator's
        // output must declare the `bad()` /
        // `goodG2B()` / `good()` triple the
        // downstream engine analysis expects.
        TaintDomainTestCaseGenerator gen = new TaintDomainTestCaseGenerator();
        for (Case c : gen.generateAll()) {
            String src = c.sourceCode != null
                    ? c.sourceCode
                    : c.sourceCodeB;
            TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
            assertNotNull(prog);
            boolean hasBad = false;
            boolean hasGoodG2B = false;
            boolean hasGood = false;
            for (TacFunction fn : prog.functions()) {
                if (fn.name().equals("bad")) hasBad = true;
                if (fn.name().equals("goodG2B")) hasGoodG2B = true;
                if (fn.name().equals("good")) hasGood = true;
            }
            assertTrue(hasBad, c + " must declare `bad()`");
            assertTrue(hasGoodG2B, c + " must declare `goodG2B()`");
            assertTrue(hasGood, c + " must declare `good()`");
        }
    }

    @Test
    void caseIdsAreUnique() {
        TaintDomainTestCaseGenerator gen = new TaintDomainTestCaseGenerator();
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (Case c : gen.generateAll()) {
            // add() returns true if the id was new
            // (not in the set); we want to fail
            // when add() returns false (id already
            // present).
            assertTrue(seen.add(c.id),
                    "duplicate case id: " + c.id);
        }
    }
}
