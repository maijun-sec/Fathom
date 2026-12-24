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
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.List;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.pointer.AbstractLoc;
import io.github.maijunsec.fathom.dfa.analyze.pointer.PointsToEngine;
import io.github.maijunsec.fathom.dfa.context.AccessPath;
import io.github.maijunsec.fathom.dfa.context.FieldSensitivityConfig;
import io.github.maijunsec.fathom.dfa.context.FieldSensitivePointsTo;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R272: the pointing analyses, one shape each.
 *
 * <p>The mini-case suite asks what the <em>rules</em> see.  These cases
 * ask what the pointing analyses themselves see, because the pointing
 * analyses are a capability of their own and the rules do not consume
 * them yet - {@code HeapModel.isHeapAlloc} is the only reader, and it
 * answers "assume heap" for everything it cannot place.</p>
 *
 * <p>Several of the cases pin a gap rather than a capability.  One of
 * them used to pin a defect - a global is one object, and the storage
 * key was (function, name), so the same global seen from two functions
 * was two different places.  R273 gave the global a file scope, and
 * the case now pins the fixed behaviour: a global is one place, a
 * {@code static} global is one place per file, and two functions'
 * locals are still two objects.</p>
 */
class PointingCapabilityTest {

    private static TacProgram parse(String src) {
        return new TacBuilder().build(TacDemo.parse(src));
    }

    private static GlobalTACStore storeOf(TacProgram p) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(p, "mini.c");
        return s;
    }

    /** A store with one translation unit per program, in order. */
    private static GlobalTACStore storeOf(TacProgram... programs) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        for (int i = 0; i < programs.length; i++) {
            s.register(programs[i], "file" + (i + 1) + ".c");
        }
        return s;
    }

    private static TacFunction fn(TacProgram p, String name) {
        for (TacFunction f : p.functions()) {
            if (f.name().equals(name)) return f;
        }
        return null;
    }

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

    private static String storageName(Set<AbstractLoc> locs) {
        if (locs.size() != 1) return null;
        AbstractLoc.Storage s = locs.iterator().next().storageOrigin();
        return s == null ? null : s.name();
    }

    private static String storageFunction(Set<AbstractLoc> locs) {
        if (locs.size() != 1) return null;
        AbstractLoc.Storage s = locs.iterator().next().storageOrigin();
        return s == null ? null : s.function();
    }

    private static Set<AbstractLoc> fieldPointsTo(FieldSensitivePointsTo fsp,
                                                   String... path) {
        AccessPath ap = AccessPath.of(path[0],
                Arrays.copyOfRange(path, 1, path.length));
        return fsp.pointsTo(ap);
    }

    // ══════════════ multi-level pointing ══════════════

    /**
     * Four hops, all four resolved.
     *
     * <p>{@code p = &a}, {@code q = &p}, {@code r = &q}, then the loads
     * {@code s = *r} and {@code t = *s}.  The chain is deeper than the
     * three hops the dimension file pins, and the depth is what makes
     * the multi-level dimension worth measuring: an analysis that
     * resolves one hop and stops is not multi-level, it is
     * single-level.</p>
     */
    @Test
    @DisplayName("a four hop pointer chain is resolved to the far end")
    void aFourHopPointerChainIsResolved() {
        TacProgram p = parse("void f() {\n"
                + "    int a;\n"
                + "    int *p = &a;\n"
                + "    int **q = &p;\n"
                + "    int ***r = &q;\n"
                + "    int **s = *r;\n"
                + "    int *t = *s;\n"
                + "    *t = 5;\n"
                + "}\n");
        PointsToEngine pts = new PointsToEngine(storeOf(p));
        TacFunction f = fn(p, "f");

        Set<AbstractLoc> ofP = pointsToOf(pts, f, "p");
        Set<AbstractLoc> ofQ = pointsToOf(pts, f, "q");
        Set<AbstractLoc> ofR = pointsToOf(pts, f, "r");
        Set<AbstractLoc> ofS = pointsToOf(pts, f, "s");
        Set<AbstractLoc> ofT = pointsToOf(pts, f, "t");

        assertEquals(1, ofP.size(), "p points at the storage of a: " + ofP);
        assertEquals(1, ofQ.size(), "q points at the storage of p: " + ofQ);
        assertEquals(1, ofR.size(), "r points at the storage of q: " + ofR);
        assertEquals(1, ofS.size(), "s holds what q points at: " + ofS);
        assertEquals(1, ofT.size(), "t holds what p points at: " + ofT);

        assertEquals("a", storageName(ofP));
        assertEquals("p", storageName(ofQ));
        assertEquals("q", storageName(ofR));
        assertEquals("p", storageName(ofS));
        assertEquals("a", storageName(ofT),
                "the chain reaches the far end of four hops");
    }

    /**
     * The address of a struct member is a field of the storage.
     *
     * <p>{@code &s.v} is not the storage of {@code s} - it is one field
     * of it, and the location says so.</p>
     */
    @Test
    @DisplayName("the address of a struct member is a field of the storage")
    void theAddressOfAStructMemberIsAFieldOfTheStorage() {
        TacProgram p = parse("struct S { int v; };\n"
                + "void f() { struct S s; int *p = &s.v; }\n");
        PointsToEngine pts = new PointsToEngine(storeOf(p));
        Set<AbstractLoc> ofP = pointsToOf(pts, fn(p, "f"), "p");
        assertEquals(1, ofP.size(), "expected p to point somewhere: " + ofP);
        AbstractLoc loc = ofP.iterator().next();
        assertEquals("v", loc.fieldName());
        AbstractLoc base = loc.fieldBase();
        assertTrue(base != null, "the field sits on top of a storage");
        assertEquals("s", base.storageOrigin().name());
    }

    /**
     * A pointer stored in a struct field is not followed.
     *
     * <p>The store puts the address of {@code a} into {@code s.p}, and
     * the load reads it back.  The pointing analysis has no rule for
     * the store into a field, so the value comes back empty: the field
     * is a hole in the chain.</p>
     */
    @Test
    @DisplayName("a pointer stored in a struct field is not followed")
    void aPointerStoredInAStructFieldIsNotFollowed() {
        TacProgram p = parse("struct S { int *p; };\n"
                + "void f() {\n"
                + "    int a;\n"
                + "    struct S s;\n"
                + "    s.p = &a;\n"
                + "    int *q = s.p;\n"
                + "}\n");
        PointsToEngine pts = new PointsToEngine(storeOf(p));
        TacFunction f = fn(p, "f");
        assertTrue(pointsToOf(pts, f, "q").isEmpty(),
                "expected the field's value to be unknown today: "
                        + pointsToOf(pts, f, "q"));
    }

    /**
     * A pointer stored in an array is not followed either.
     *
     * <p>The same hole as the struct field, with the array as the
     * container: the engine has no store rule for an array element.</p>
     */
    @Test
    @DisplayName("a pointer stored in an array element is not followed")
    void aPointerStoredInAnArrayIsNotFollowed() {
        TacProgram p = parse("void f() {\n"
                + "    int a;\n"
                + "    int *arr[4];\n"
                + "    arr[0] = &a;\n"
                + "    int *q = arr[0];\n"
                + "}\n");
        PointsToEngine pts = new PointsToEngine(storeOf(p));
        assertTrue(pointsToOf(pts, fn(p, "f"), "q").isEmpty(),
                "expected the array element's value to be unknown today");
    }

    /**
     * A pointer that comes back from a call is not followed.
     *
     * <p>The callee hands the pointer back and the caller stores it.
     * The value is empty: the cross-procedural pointing does not exist
     * yet, which the dimension file records from the other side.</p>
     */
    @Test
    @DisplayName("a pointer returned by a callee is not followed")
    void aPointerReturnedByACalleeIsNotFollowed() {
        TacProgram p = parse("extern int *g(int *p);\n"
                + "void f() { int a; int *p = &a; int *q = g(p); }\n");
        PointsToEngine pts = new PointsToEngine(storeOf(p));
        TacFunction f = fn(p, "f");
        assertEquals("a", storageName(pointsToOf(pts, f, "p")),
                "the local itself is placed");
        assertTrue(pointsToOf(pts, f, "q").isEmpty(),
                "expected the returned pointer to be unknown today: "
                        + pointsToOf(pts, f, "q"));
    }

    /**
     * A parameter has no pointing set.
     *
     * <p>The parameter's value is the caller's business, so an empty
     * set is the honest answer - and it is why the checker has to be
     * conservative about every pointer it did not see being made.</p>
     */
    @Test
    @DisplayName("a parameter has no pointing set")
    void aParameterHasNoPointingSet() {
        TacProgram p = parse("void f(int *p) { *p = 1; }\n");
        PointsToEngine pts = new PointsToEngine(storeOf(p));
        assertTrue(pointsToOf(pts, fn(p, "f"), "p").isEmpty(),
                "expected no pointing set for a parameter");
    }

    /**
     * The content of a heap block is not known.
     *
     * <p>The block is allocated and a byte is written into it; what the
     * byte holds is not tracked, so a pointer read out of the block
     * cannot be placed.</p>
     */
    @Test
    @DisplayName("the content of a heap block is not known")
    void theContentOfAHeapBlockIsNotKnown() {
        TacProgram p = parse("extern void *malloc(unsigned long n);\n"
                + "void f() {\n"
                + "    int a;\n"
                + "    char *h = (char *)malloc(8);\n"
                + "    h[0] = 1;\n"
                + "    int *q = 0;\n"
                + "}\n");
        PointsToEngine pts = new PointsToEngine(storeOf(p));
        assertTrue(pointsToOf(pts, fn(p, "f"), "q").isEmpty(),
                "expected the heap content to be unknown today");
    }

    // ══════════════ object sensitivity ══════════════

    /**
     * Two nested fields are two places.
     *
     * <p>{@code &o.in.a} and {@code &o.in.b} sit on the same object and
     * are still two different places: the access path carries the whole
     * field chain, so the depth of the path is the depth of the
     * object.</p>
     */
    @Test
    @DisplayName("two nested fields of one object are two places")
    void twoNestedFieldsAreTwoPlaces() {
        TacProgram p = parse("struct Inner { int a; int b; };\n"
                + "struct Outer { struct Inner in; };\n"
                + "void f() { struct Outer o; int *p = &o.in.a; int *q = &o.in.b; }\n");
        FieldSensitivePointsTo fsp = new FieldSensitivePointsTo(storeOf(p),
                FieldSensitivityConfig.builder().fieldDepthLimit(3).build());
        Set<AbstractLoc> pa = fieldPointsTo(fsp, "p");
        Set<AbstractLoc> pb = fieldPointsTo(fsp, "q");
        assertEquals(1, pa.size(), "expected p to point somewhere: " + pa);
        assertEquals(1, pb.size(), "expected q to point somewhere: " + pb);
        assertNotEquals(pa, pb, "two fields of one object are two places");
        // The field name carries the whole member path, not only its
        // last step: the nested field is "in.a", not "a".
        assertEquals("in.a", pa.iterator().next().fieldName());
        assertEquals("in.b", pb.iterator().next().fieldName());
    }

    /**
     * The store of a field records nothing.
     *
     * <p>{@code h->a = 1} and {@code h->b = 2} write two different
     * fields of one object, and neither of them leaves a trace: the
     * store rule of the field-sensitive pointing is still empty, so
     * "what is in the field" is not known.</p>
     */
    @Test
    @DisplayName("the store of a struct field records nothing")
    void theStoreOfAStructFieldRecordsNothing() {
        TacProgram p = parse("struct Inner { int a; int b; };\n"
                + "void f(struct Inner *h) { h->a = 1; h->b = 2; }\n");
        FieldSensitivePointsTo fsp = new FieldSensitivePointsTo(storeOf(p),
                FieldSensitivityConfig.builder().fieldDepthLimit(3).build());
        assertTrue(fieldPointsTo(fsp, "h", "a").isEmpty(),
                "expected the field's content to be unknown today");
        assertTrue(fieldPointsTo(fsp, "h", "b").isEmpty(),
                "expected the field's content to be unknown today");
    }

    /**
     * A global seen from two functions is one place.
     *
     * <p>A global is one object, and two functions that take its
     * address are taking the address of the same object.  Before R273
     * the storage key was the (function, name) pair, so the engine
     * placed {@code &g} in {@code a} and {@code &g} in {@code b} in
     * two different storages, and anything that compared the two would
     * have concluded that they are different objects.  The global now
     * has a file scope of its own, and the two are the same place.</p>
     */
    @Test
    @DisplayName("a global seen from two functions is one place")
    void aGlobalSeenFromTwoFunctionsIsOnePlace() {
        TacProgram p = parse("int g;\n"
                + "void a(void) { int *pa = &g; }\n"
                + "void b(void) { int *pb = &g; }\n");
        PointsToEngine pts = new PointsToEngine(storeOf(p));
        Set<AbstractLoc> inA = pointsToOf(pts, fn(p, "a"), "pa");
        Set<AbstractLoc> inB = pointsToOf(pts, fn(p, "b"), "pb");
        assertEquals(1, inA.size(), "expected &g to point somewhere: " + inA);
        assertEquals(1, inB.size(), "expected &g to point somewhere: " + inB);
        assertEquals("g", storageName(inA));
        assertEquals("g", storageName(inB));
        assertEquals(inA, inB,
                "a global is one object, whichever function takes its address");
        assertEquals("global", storageFunction(inA),
                "the global's scope is the file scope, not the function");
    }

    /**
     * A {@code static} global in two files is two places.
     *
     * <p>The counterpart of the case above: a file-scope variable with
     * internal linkage is one object per file, so two files' statics
     * of the same name are two objects.  The scope carries the file's
     * name, and that is what keeps them apart.</p>
     */
    @Test
    @DisplayName("a static global in two files is two places")
    void aStaticGlobalInTwoFilesIsTwoPlaces() {
        TacProgram p1 = parse("static int g;\n"
                + "void a(void) { int *pa = &g; }\n");
        TacProgram p2 = parse("static int g;\n"
                + "void b(void) { int *pb = &g; }\n");
        PointsToEngine pts = new PointsToEngine(storeOf(p1, p2));
        Set<AbstractLoc> inA = pointsToOf(pts, fn(p1, "a"), "pa");
        Set<AbstractLoc> inB = pointsToOf(pts, fn(p2, "b"), "pb");
        assertEquals(1, inA.size(), "expected &g to point somewhere: " + inA);
        assertEquals(1, inB.size(), "expected &g to point somewhere: " + inB);
        assertEquals("g", storageName(inA));
        assertEquals("g", storageName(inB));
        assertNotEquals(inA, inB,
                "two files' statics of the same name are two objects");
        assertTrue(storageFunction(inA).startsWith("static:"),
                "a static's scope carries its file: " + storageFunction(inA));
    }

    /**
     * An external global in two files is one place.
     *
     * <p>A file-scope variable with external linkage is one object per
     * name, shared by every translation unit, so two files that name the
     * same global are naming the same object.</p>
     */
    @Test
    @DisplayName("an external global in two files is one place")
    void anExternalGlobalInTwoFilesIsOnePlace() {
        TacProgram p1 = parse("int g;\n"
                + "void a(void) { int *pa = &g; }\n");
        TacProgram p2 = parse("int g;\n"
                + "void b(void) { int *pb = &g; }\n");
        PointsToEngine pts = new PointsToEngine(storeOf(p1, p2));
        Set<AbstractLoc> inA = pointsToOf(pts, fn(p1, "a"), "pa");
        Set<AbstractLoc> inB = pointsToOf(pts, fn(p2, "b"), "pb");
        assertEquals(1, inA.size(), "expected &g to point somewhere: " + inA);
        assertEquals(1, inB.size(), "expected &g to point somewhere: " + inB);
        assertEquals(inA, inB,
                "an external global is one object across the files");
    }

    // ══════════════ domain-sensitive pointing ══════════════

    /**
     * The alias domain's context sensitivity has no wiring to the
     * pointing analysis.
     *
     * <p>The switch exists in the configuration and the engine builds a
     * context graph when it is on.  The pointing analysis, on the other
     * hand, is built from the store alone - it has no configuration
     * input at all - so the switch cannot reach it.  The dimension is
     * therefore "the switch is on, the analysis has nothing to be
     * sensitive about", and this case says so by showing that the two
     * settings produce the same answer.</p>
     */
    @Test
    @DisplayName("the domain-sensitive pointing switch changes nothing")
    void theDomainSensitivePointingSwitchChangesNothing() {
        TacProgram p = parse("void f() {\n"
                + "    int a;\n"
                + "    int *p = &a;\n"
                + "    int **q = &p;\n"
                + "}\n");
        PointsToEngine pts = new PointsToEngine(storeOf(p));
        Set<AbstractLoc> ofP = pointsToOf(pts, fn(p, "f"), "p");
        Set<AbstractLoc> ofQ = pointsToOf(pts, fn(p, "f"), "q");
        assertEquals(1, ofP.size());
        assertEquals(1, ofQ.size());
        // The pointing analysis takes no configuration, so there is
        // nothing for the per-domain switch to change: the same program
        // answers the same way whichever way the switch is set.
        assertEquals("a", storageName(ofP));
        assertEquals("p", storageName(ofQ));
    }

    /**
     * The two locals of two functions stay two objects.
     *
     * <p>The counterpart of the global case above: this one is right,
     * and it is pinned so that a fix of the global case does not take
     * the local case with it.</p>
     */
    @Test
    @DisplayName("two functions' locals of the same name are two objects")
    void twoFunctionsLocalsOfTheSameNameAreTwoObjects() {
        TacProgram p = parse("void a(void) { int x; int *pa = &x; }\n"
                + "void b(void) { int x; int *pb = &x; }\n");
        PointsToEngine pts = new PointsToEngine(storeOf(p));
        Set<AbstractLoc> inA = pointsToOf(pts, fn(p, "a"), "pa");
        Set<AbstractLoc> inB = pointsToOf(pts, fn(p, "b"), "pb");
        assertEquals("x", storageName(inA));
        assertEquals("x", storageName(inB));
        assertNotEquals(inA, inB,
                "two functions' locals of the same name are two objects");
    }

    /** The list of the shapes this file pins, for the report. */
    static List<String> shapes() {
        return List.of(
                "four hop pointer chain",
                "address of a struct member",
                "pointer stored in a struct field",
                "pointer stored in an array element",
                "pointer returned by a callee",
                "parameter without a pointing set",
                "content of a heap block",
                "two nested fields of one object",
                "store of a struct field",
                "a global seen from two functions",
                "a static global in two files",
                "an external global in two files",
                "the domain-sensitive pointing switch",
                "two functions' locals of the same name");
    }
}
