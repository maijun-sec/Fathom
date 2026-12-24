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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;

import org.junit.jupiter.api.Test;

/**
 * R150: unit test for the C++ class-hierarchy side tables
 * added to {@link TacFunction} ({@code enclosingClass}) and
 * {@link TacProgram} ({@code classToParent}). These are the
 * new IR fields that the R150-increment implementor walk
 * (R151) will BFS up to resolve virtual-dispatch call
 * targets in cross-file C++ test cases like Juliet's
 * {@code ..._81a.cpp} / {@code ..._81_bad.cpp} split-flow
 * pattern. The R150 infra-only round establishes the
 * record-side / read-side API; the translator will fill
 * the records in a follow-up TacTranslator change.
 *
 * <p>This test is intentionally pure IR: it constructs the
 * side-table fields directly via the public setters and
 * checks the public getters, without depending on
 * TacBuilder / TacTranslator. That keeps the test fast
 * (no CDT parser), focused (only the new field contract),
 * and side-effect free (no real C++ source file).</p>
 */
public class R150ClassHierarchyTest {

    @Test
    public void functionEnclosingClassDefaultsToNull() {
        TacFunction fn = new TacFunction("foo", "foo", TacType.UNKNOWN,
                java.util.List.of());
        assertNull(fn.enclosingClass());
    }

    @Test
    public void functionEnclosingClassRoundTrips() {
        TacFunction fn = new TacFunction("foo", "foo", TacType.UNKNOWN,
                java.util.List.of());
        fn.setEnclosingClass("CWE78_..._w32_spawnlp_81_bad");
        assertEquals("CWE78_..._w32_spawnlp_81_bad",
                fn.enclosingClass());
    }

    @Test
    public void functionEnclosingClassClearedOnNullOrEmpty() {
        TacFunction fn = new TacFunction("foo", "foo", TacType.UNKNOWN,
                java.util.List.of());
        fn.setEnclosingClass("SomeClass");
        // setEnclosingClass normalises null / empty to null.
        fn.setEnclosingClass(null);
        assertNull(fn.enclosingClass());
        fn.setEnclosingClass("SomeClass");
        fn.setEnclosingClass("");
        assertNull(fn.enclosingClass());
    }

    @Test
    public void functionEnclosingClassIdempotent() {
        TacFunction fn = new TacFunction("foo", "foo", TacType.UNKNOWN,
                java.util.List.of());
        fn.setEnclosingClass("A");
        fn.setEnclosingClass("B");
        // Second call wins (matches the R132 recordLoop
        // contract — the latest record is canonical).
        assertEquals("B", fn.enclosingClass());
    }

    @Test
    public void programClassToParentDefaultsToEmpty() {
        TacProgram prog = new TacProgram();
        assertTrue(prog.classToParent().isEmpty());
    }

    @Test
    public void programClassToParentSingleEdge() {
        TacProgram prog = new TacProgram();
        prog.registerClassParent(
                "CWE78_..._w32_spawnlp_81_bad",
                "CWE78_..._w32_spawnlp_81_base");
        Map<String, String> map = prog.classToParent();
        assertEquals(1, map.size());
        assertEquals("CWE78_..._w32_spawnlp_81_base",
                map.get("CWE78_..._w32_spawnlp_81_bad"));
    }

    @Test
    public void programClassToParentMultiLevelChain() {
        TacProgram prog = new TacProgram();
        prog.registerClassParent("Derived", "Mid");
        prog.registerClassParent("Mid", "Base");
        prog.registerClassParent("Base", "Root");
        Map<String, String> map = prog.classToParent();
        assertEquals(3, map.size());
        // BFS from Derived should walk Derived -> Mid -> Base
        // -> Root in three steps. The map is one-level (it
        // only stores direct parent edges), so the BFS
        // code in R151 has to follow each entry one hop at
        // a time. This test pins the data shape.
        assertEquals("Mid", map.get("Derived"));
        assertEquals("Base", map.get("Mid"));
        assertEquals("Root", map.get("Base"));
    }

    @Test
    public void programClassToParentIdempotentSecondCallWins() {
        TacProgram prog = new TacProgram();
        prog.registerClassParent("Child", "FirstParent");
        prog.registerClassParent("Child", "SecondParent");
        // Same key, second call overwrites — matches the
        // R132 / R147 / R150-side-table contract.
        assertEquals("SecondParent",
                prog.classToParent().get("Child"));
    }

    @Test
    public void programClassToParentIgnoresNullOrEmpty() {
        TacProgram prog = new TacProgram();
        prog.registerClassParent(null, "Parent");
        prog.registerClassParent("", "Parent");
        prog.registerClassParent("Child", null);
        prog.registerClassParent("Child", "");
        // All four no-ops; map stays empty.
        assertTrue(prog.classToParent().isEmpty());
    }

    @Test
    public void programClassToParentReadOnlyView() {
        // The read-only view must throw on mutation attempts
        // (matches the R134 / R147 / R150 contract: a public
        // getter returns an unmodifiable wrapper, never the
        // backing map).
        TacProgram prog = new TacProgram();
        prog.registerClassParent("Child", "Parent");
        Map<String, String> view = prog.classToParent();
        assertNotNull(view);
        assertEquals(1, view.size());
        // The next two lines intentionally exercise the
        // unmodifiable contract; if someone in a future
        // round accidentally returns the backing map
        // directly, the assertion error below will fail
        // loudly at test time.
        try {
            view.put("X", "Y");
            assertFalse(true, "view should be unmodifiable");
        } catch (UnsupportedOperationException expected) {
            // ok
        }
    }
}
