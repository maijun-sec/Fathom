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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.checkers;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import io.github.maijunsec.fathom.dfa.minicases.MiniCase;
import io.github.maijunsec.fathom.dfa.minicases.MiniCases;
import io.github.maijunsec.fathom.dfa.minicases.R301CapabilityMatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R302PointsToCases;
import io.github.maijunsec.fathom.dfa.minicases.R313MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R314MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R315MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R316MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R317MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R318MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R319MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R320MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R321MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R322MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R323MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R324MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R325MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R326MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R327MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R328MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R329MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R330MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R331MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R332MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R333MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R334MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R335MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R336MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R337MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R338MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R339MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R340MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R341MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R342MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R343MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R344MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R345MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R346MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R347MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R348MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R349MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R350MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R351MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R352MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R353MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R354MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R355MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R356MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R357MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R358MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R359MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R360MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R361MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R362MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R366MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R367MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R368MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R369MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R370MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R371MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R372MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R373MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R374MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R375MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R376MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R377MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R378MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R379MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R380MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R381MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R382MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R383MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R384MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R385MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R386MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R388MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R389MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R390MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R391MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R392MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R393MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R394MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R395MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R396MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R397MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R398MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R399MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R400MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R401MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R402MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R403MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R404MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R405MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R406MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R407MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R408MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R409MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R410MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R411MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R412MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R413MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R414MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R415MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R416MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R417MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R418MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R419MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R420MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R421MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R422MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R423MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R424MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R425MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R426MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R427MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R428MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R429MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R430MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R431MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R432MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R433MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R434MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R435MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R436MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R437MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R438MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R439MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R440MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R441MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R442MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R443MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R444MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R445MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R446MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R447MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R448MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R449MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R450MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R451MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R452MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R453MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R454MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R455MatrixCases;
import io.github.maijunsec.fathom.dfa.minicases.R456MatrixCases;
import io.github.maijunsec.fathom.reporter.Finding;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The capability matrix's own regression assertions.
 *
 * <p>The suite of small cases pins what the engine <em>does</em>: a case
 * carries the count the engine has to produce, and the suite fails when
 * the count moves.  That is enough to catch a regression that changes
 * the behaviour, but it is not enough to catch one that changes the
 * <em>expectation</em>.  A cell whose quiet half starts to fire can be
 * made green again by writing the new count into the cell - and then the
 * suite is green and the capability is gone.</p>
 *
 * <p>This class closes that hole.  It pins three things the suite does
 * not:</p>
 *
 * <ul>
 *   <li><b>the shape of the matrix</b> - every cell has two halves, and
 *       the cells of the null rule's line are the ones that are listed
 *       here, so a cell cannot be deleted without this file being
 *       touched;</li>
 *   <li><b>the verdict of the cells the rounds moved</b> - the load
 *       cells of the sixth edition, the points-to cell of the fifth and
 *       the initializer cells of the seventh are as-expected;</li>
 *   <li><b>the debt</b> - the matrix's list of gaps and false positives
 *       is exactly the list written down here, so a new one has to be
 *       recorded on purpose.</li>
 * </ul>
 *
 * <p>The pinned cells are also <em>run</em>: a claim that the engine no
 * longer honours has to fail here, not only in the suite.  The two
 * together are the capability - a change that makes the engine wrong
 * has to change a claim, and a change that changes a claim has to be
 * made on purpose.</p>
 *
 * <p>The class is not named after a round: every round that adds a cell
 * updates it, so a round's name on it would be wrong by the next one.</p>
 */
class MatrixRegressionTest {

    /** The cells of the null rule's line, as the matrix has them. */
    private static final List<String> NULL_LINE = List.of(
            "c476-r301-local",
            "c476-r301-cross-proc",
            "c476-r301-cross-file",
            "c476-r301-domain",
            "c476-r301-flow-sensitive",
            "c476-r302-pt-copy",
            "c476-r302-pt-deref",
            "c476-r302-pt-member",
            "c476-r302-pt-element",
            "c476-r302-pt-domain",
            "c476-r302-pt-cross-file",
            "c476-r313-cross-file",
            "c476-r313-domain",
            "c476-r313-points-to",
            "c476-r313-return-value",
            "c476-r313-flow-sensitive",
            "c476-r318-cross-file",
            "c476-r318-cross-proc",
            "c476-r318-domain",
            "c476-r318-points-to",
            "c476-r318-flow-sensitive",
            "c476-r319-member-load",
            "c476-r319-element-load",
            "c476-r319-slot-load",
            "c476-r320-global-init",
            "c476-r320-global-assigned-null",
            "c476-r321-array-decay",
            "c476-r321-string-literal",
            "c476-r321-null-literal-argument",
            "c476-r322-indirect-null",
            "c476-r322-indirect-global",
            "c476-r322-slot-non-null",
            "c476-r323-slot-content",
            "c476-r323-slot-cross-file",
            "c476-r323-slot-chain",
            "c476-r326-guard-null",
            "c476-r326-guard-zero",
            "c476-r326-guard-and",
            "c476-r326-rebind",
            "c476-r326-guard-copy",
            "c476-r326-call-arg",
            "c476-r327-call-strcpy",
            "c476-r327-call-memcpy-dst",
            "c476-r327-call-memcpy-src",
            "c476-r327-call-strlen",
            "c476-r327-call-free",
            "c476-r327-call-const-null",
            "c476-r327-user-fn-double",
            "c476-r328-const-null",
            "c476-r328-const-null-cast",
            "c476-r328-user-fn-null",
            "c476-r328-callee-guard",
            "c476-r328-two-callers",
            "c476-r329-null-macro-guard",
            "c476-r329-bitwise-and",
            "c476-r329-null-macro-swapped",
            "c476-r329-null-zero-spelling",
            "c476-r332-null-side",
            "c476-r332-constant-left",
            "c476-r332-read-before-check",
            "c476-r332-other-pointer",
            "c476-r333-guarded-element",
            "c476-r333-guarded-offset",
            "c476-r333-element-of-object",
            "c476-r333-null-side-element",
            "c476-r334-wide-guarded-element",
            "c476-r334-wide-guarded-malloc",
            "c476-r334-wide-null-side-element",
            "c476-r334-wide-arithmetic",
            "c476-r335-wide-arithmetic",
            "c476-r335-wide-arithmetic-alloc",
            "c476-r335-wide-mixed-forms",
            "c476-r335-wide-arithmetic-store",
            "c476-r390-new-result",
            "c476-r390-new-copy",
            "c476-r390-new-element",
            "c476-r390-new-member",
            "c476-r392-two-hop",
            "c476-r392-three-hop",
            "c476-r392-one-hop",
            "c476-r393-address-cast",
            "c476-r393-address-direct",
            "c476-r393-address-two-copies",
            "c476-r394-array-element",
            "c476-r394-array-mismatch",
            "c476-r394-array-local",
            "c476-r395-list-back",
            "c476-r395-list-last",
            "c476-r395-vector-element",
            "c476-r396-stream-close",
            "c476-r396-handle-close",
            "c476-r397-stream-open",
            "c476-r397-stream-funcptr",
            "c476-r397-alloc-twin",
            "c476-r398-override-dispatch",
            "c476-r398-override-dispatch-same-file",
            "c476-r398-override-unknown-receiver",
            "c476-r399-member-ctor-dtor",
            "c476-r399-member-ctor-dtor-heap",
            "c476-r399-member-element",
            "c476-r400-gate-string",
            "c476-r400-gate-object",
            "c476-r400-gate-heap",
            "c476-r401-funcptr-scope",
            "c476-r401-funcptr-cross-file",
            "c476-r402-field-read",
            "c476-r402-field-twin",
            "c476-r403-contamination",
            "c476-r403-gep-base",
            "c476-r404-twin-body",
            "c476-r404-single-class",
            "c476-r405-class-owned",
            "c476-r405-single-class",
            "c476-r406-inherited",
            "c476-r406-override",
            "c476-r407-same-file",
            "c476-r407-out-of-line",
            "c476-r407-single-class",
            "c476-r408-funcptr-param",
            "c476-r408-funcptr-param-chain",
            "c476-r408-funcptr-param-cross-file",
            "c476-r408-funcptr-param-own-local",
            "c476-r408-funcptr-param-local-bind",
            "c476-r409-funcptr-result-param",
            "c476-r409-funcptr-result-guarded",
            "c476-r409-funcptr-result-local",
            "c476-r410-funcptr-result-travel",
            "c476-r410-funcptr-result-travel-guarded",
            "c476-r410-funcptr-result-travel-two-hops",
            "c476-r410-funcptr-result-travel-local",
            "c476-r411-funcptr-result-returned",
            "c476-r411-funcptr-result-returned-copy",
            "c476-r411-funcptr-result-returned-guarded",
            "c476-r411-funcptr-result-returned-local",
            "c476-r412-funcptr-global-cross-function",
            "c476-r412-funcptr-global-cross-function-guarded",
            "c476-r412-funcptr-global-apart",
            "c476-r412-funcptr-global-cross-file",
            "c476-r412-funcptr-global-same-function",
            "c476-r421-global-copy-points-to",
            "c476-r421-global-copy-value",
            "c476-r421-global-copy-load",
            "c476-r421-global-points-to-control",
            "c476-r422-global-slot-null",
            "c476-r422-global-slot-zero",
            "c476-r422-global-slot-copy",
            "c476-r422-global-written-control");

    /** How many cells the matrix has, over all of its rounds. */
    /** R366: two cells are added - the receiver's class has to be
     *  CERTAIN for the member call to reach one override.
     *  R367: two more - a member call has to reach the override its
     *  receiver's class owns, so the CALLER decides the verdict.
     *  R368: three more - a guard that bounds the index has to be read
     *  even when the front end lowers it into a merge.
     *  R369: four more - the address of a local variable designates
     *  that variable's own storage, and only the front end knows
     *  where a local lives.
     *  R370: four more - a merge does not inherit the freedom of the
     *  values it merges.
     *  R371: three more - a placement new builds the object inside the
     *  buffer the caller supplies, so the object inherits the kind of
     *  that buffer.
     *  R372: four more - a merge inherits the kinds of the values that
     *  arrive at it.
     *  R373: three more - a call argument that carries an address is
     *  read in two ways, and the type says which.
     *  R374: three more - a member call reaches the override the
     *  receiver's class owns, and only that one.
     *  R375: three more - the release summary crosses the whole chain,
     *  so a release that is further down the chain reaches the caller.
     *  R376: three more - the returned pointer carries the release the
     *  callee did on it.
     *  R377: three more - a reference parameter is the caller's own
     *  variable, so a released object written into it is the caller's.
     *  R378: three more - an indirect call reaches the function its
     *  pointer holds.
     *  R379: four more - the release summary reads the ORIGIN of the
     *  R380: four more - the caller's own store names the variable
     *  the callee releases.
     *  R381: five more - the constructor releases a member the
     *  destructor releases too.
     *  R382: four more - the release travels through a
     *  file-scope object.
     *  R383: four more - the release travels through a
     *  branch.
     *  R384: four more - the release travels through a
     *  container.
     *  released value, so a copy of a load still reaches the
     *  parameter.
     *  R385: four more - the leak of a block a callee handed back.
     *  R386: four more - a leak is a path, not a name.
     *  R388: four more - a name is not a value.
     *  R390: four more - a `new` hands back an object, not a hole.
     *  R391: four more - a carrier is not a place.
     *  R392: three more - the null-unsafe parameter summary is a fixed
     *  point over the call graph.
     *  R393: three more - the value BEHIND a parameter is what the
     *  callee loads out of it, however many copies it made on the way.
     *  R394: three more - a PLACE inside the object the caller hands
     *  over is a path, and the two sides of the call have to name the
     *  same one.
     *  R395: three more - the element of a container the callee reads
     *  with a CALL is a place too, and it has to be the same one.
     *  R396: two more - the call that USES its argument is a use, and
     *  the catalogue says which calls do.
     *  R397: three more - the call that may return NULL is a null
     *  source, and the callee summary has to learn the catalogue too.
     *  R398: three more - a member call names the METHOD, so the
     *  receiver's class has to say which override the call reaches.
     *  R399: three more - the constructor and the destructor are two
     *  methods of one class, and the member's own identity links them.
     *  R400: three more - the gate's guess may not contradict the
     *  caller's fact about the value it hands over.
     *  R403: two more - the name-keyed null set carries the checker's
     *  own facts and nothing else, so one null dereference cannot make
     *  every other dereference of the function look null.
     *  R404: two more - a function the store dropped is a defect nobody
     *  reported, so the store must not merge two functions that merely
     *  have the same body.
     *  R405: two more - the class-qualified index has to know the class,
     *  or the lookup for "Class::method" meets nothing and the caller
     *  falls back to a summary that belongs to another class.
     *  R406: two more - a method the receiver INHERITS lives in the
     *  parent class, so the lookup has to walk up the class hierarchy
     *  and stop at the most derived definition.
     *  R407: three more - two methods of the same name in ONE file are
     *  two functions, so the identity of a definition has to carry the
     *  class it belongs to; and a method defined OUT of line carries the
     *  class in its qualified name, so both shapes have to be read.
     *  R408: five more - a function pointer that arrives as a PARAMETER
     *  can only be bound at the call site, so the target of the pointer
     *  has to be resolved where the caller states it, and the chain has
     *  to be followed when the helper only hands the pointer on.
     *  R409: three more - the RESULT of a call through a function pointer
     *  PARAMETER may be null, and the fact is split between the two sides
     *  of the call: the callee says "I dereference the result", the caller
     *  says "the target may return null", so the two have to meet at the
     *  call site.
     *  R410: four more - the result may TRAVEL ON: the callee does not
     *  read it, it hands it to another function that reads it.  Then the
     *  place the result arrives at is that function's own formal
     *  parameter, and the chain has to carry that index.
     *  R411: four more - the callee may RETURN the result to the caller
     *  instead of reading it.  Then the callee can only say "my return
     *  value is that result", the caller says "the target I bind may
     *  return null", and the caller reads the value - so the three
     *  halves meet at the call site.
     *  R413: four more - the SINK may sit behind a function pointer.
     *  Then the call carries the name of the POINTER and not the name of
     *  the sink, so the pointer's value has to be read to know which sink
     *  the call reaches.
     *  R452: one more - the BOUNDS of an index are known on ONE side at a
     *  time, and a side that is not there has to stay "no bound": the
     *  reader combines two fact sets, and the missing end used to be
     *  unboxed on the way.
     *
     *  R453: two more - a write covers a RANGE of an object's elements,
     *  not the whole object.
     *
     *  R454: two more - a FIELD is written on an ELEMENT, not on an
     *  object.
     *
     *  R455: three more - the stack allocator is an allocation, so the
     *  block behind it is judged the way a heap block is judged. */
    private static final int MATRIX_CELLS = 544;

    @Test
    @DisplayName("every matrix cell has a reporting half and a quiet half")
    void everyCellHasBothHalves() {
        Map<String, List<String>> halves = new LinkedHashMap<>();
        for (MiniCase c : matrixCases()) {
            halves.computeIfAbsent(cellId(c.id()), k -> new ArrayList<>()).add(c.id());
        }
        for (Map.Entry<String, List<String>> e : halves.entrySet()) {
            List<String> ids = e.getValue();
            assertTrue(ids.contains(e.getKey() + "-report"),
                    "the cell " + e.getKey() + " has no reporting half: " + ids);
            assertTrue(ids.contains(e.getKey() + "-quiet"),
                    "the cell " + e.getKey() + " has no quiet half: " + ids);
            assertEquals(2, ids.size(),
                    "the cell " + e.getKey() + " has " + ids.size()
                            + " halves; a cell has exactly two");
        }
        assertEquals(MATRIX_CELLS, halves.size(),
                "the matrix has " + halves.size() + " cells; the expected number is "
                        + MATRIX_CELLS + ".  A cell that is added or removed has to "
                        + "be written down here on purpose.");
    }

    @Test
    @DisplayName("the fifty-third edition's receiver-class cells are green on both halves")
    void theFiftyThirdEditionCellsAreGreen() {
        // The receiver's class IS certain - the object was built as
        // one class - but the function that builds it holds a SECOND
        // `new` expression, and the front end gives every temporary
        // of a function the same BASE name.  The walk that keyed its
        // answer by the base name therefore merged the array's type
        // into the receiver's class set, the set never had one entry,
        // and the member call reached EVERY override: the good
        // override inherited the bad side's allocation kind and
        // reported a defect that is not there.
        //
        // The first cell is the older member-call lowering; the
        // second is the R88A-1 one, the one the corpus is measured
        // with.
        for (String cell : List.of("c762-r366-receiver-class",
                "c762-r366-receiver-class-r88a1")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the fifty-fourth edition's member-dispatch cells are green on both halves")
    void theFiftyFourthEditionCellsAreGreen() {
        // A call through a member names the METHOD, and every override
        // of a method shares that name - so a lookup by that name
        // cannot tell the two overrides apart.  The first definition of
        // that name in the program won, and EVERY call site landed on
        // it: the cross-function constant propagation then handed it
        // the arguments of all the callers, so the safe caller's
        // constant silenced the override the program never runs, and
        // the override the program DOES run was judged as if the caller
        // had handed over something nobody can bound.
        //
        // The receiver's class says which definition runs.  With it,
        // the bad caller's dirty value reaches the bad override and
        // the good caller's constant reaches the good one - so the
        // finding lands on the class the program allocates.
        //
        // The first cell is the older member-call lowering; the
        // second is the R88A-1 one, the one the corpus is measured
        // with.
        for (String cell : List.of("c190-r367-member-dispatch",
                "c190-r367-member-dispatch-r88a1")) {
            assertCellGreen(cell, 2);
        }
    }

    @Test
    @DisplayName("the fifty-fifth edition's short-circuit guard cells are green on both halves")
    void theFiftyFifthEditionCellsAreGreen() {
        // The front end lowers a short-circuit `&&` into a MERGE, not
        // into a comparison, so the reader of the branch condition saw
        // no comparison at all and lost the constraint the programmer
        // wrote on the right operand: `if (data >= 0 && data < 10)`
        // kept `buffer[data]` in bounds, and the access was reported
        // as out of bounds anyway.
        //
        // The merge carries a CONSTANT on the edge the short circuit
        // skipped - 0 for `&&`, 1 for `||` - and that constant says
        // which edge can reach a branch that takes the merge as TRUE.
        // The reader has to look at it: without it, the comparison
        // behind the merge is either lost or claimed with the wrong
        // polarity, and the second is a false NEGATIVE.
        //
        // The three cells are the `&&` that bounds the index, the same
        // `&&` bounding another variable (the index stays unbounded),
        // and the `||` in the ELSE arm (the merge is FALSE there, so
        // the right operand's comparison has to be flipped).
        for (String cell : List.of("c121-r368-short-circuit-guard",
                "c121-r368-short-circuit-other-var",
                "c121-r368-short-circuit-else-arm")) {
            assertCellGreen(cell, 2);
        }
    }

    @Test
    @DisplayName("the fifty-sixth edition's local-storage cells are green on both halves")
    void theFiftySixthEditionCellsAreGreen() {
        // The IR used to lower an aggregate declaration to an Alloca and
        // a scalar declaration to nothing at all, so the storage
        // duration of a scalar local was not in the IR.  An analysis
        // that asks "where does &x point" had no way to tell a stack
        // object from a heap one, and a release of it stayed silent.
        //
        // The property is a fact about the DECLARATION, so the front
        // end publishes it: every block-scope variable of a function
        // comes with the storage duration it has.
        //
        // The four cells are the address of a scalar local, of a
        // block-scope `static`, of a class object, and of a POINTER
        // variable - whose slot is on the stack even though the block
        // it holds is on the heap.  Every quiet half is the twin: the
        // same code with the designated object on the heap.
        //
        // One release reports ONE finding: the rule is about the
        // release, not about the number of ways the address can be
        // written down.
        for (String cell : List.of("c590-r369-scalar-local-address",
                "c590-r369-static-local-address",
                "c590-r369-struct-local-address",
                "c590-r369-pointer-local-address")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the fifty-seventh edition's merge-freedom cells are green on both halves")
    void theFiftySeventhEditionCellsAreGreen() {
        // The freed set is keyed by the SSA version of a variable, and a
        // branch that assigns to a variable produces a NEW version at
        // the merge.  The free and the use therefore sat on two
        // different variables, and a checker that only asks "is this
        // variable in the freed set" never saw the connection - which
        // is why the straight-line shape of the Juliet use-after-free
        // family reported and every control-flow variant of it was
        // silent.
        //
        // The freedom is a property of the VALUE, and a merge produces a
        // value out of the values that arrive at it.  Two things
        // decide it: the incoming edge has to be live, and the free has
        // to have happened on the way to that edge.
        //
        // The last cell pins the DIRECTION of the question: the free
        // happens AFTER the merge, so the merged value was never freed
        // and its use is not a use after free.
        for (String cell : List.of("c416-r370-merge-freedom",
                "c416-r370-merge-two-loops",
                "c416-r370-merge-switch")) {
            assertCellGreen(cell, 1);
        }
        assertCellGreen("c416-r370-merge-free-after", 0);
    }

    @Test
    @DisplayName("the fifty-eighth edition's placement cells are green on both halves")
    void theFiftyEighthEditionCellsAreGreen() {
        // A placement new (`new (buf) T`) builds the object INSIDE the
        // buffer the caller supplies - it allocates nothing - and the
        // front end used to drop the placement argument.  The
        // allocation then looked exactly like a plain `new T`, so an
        // analysis could not tell "the object is on the heap" from "the
        // object sits in a stack buffer", and the release of the latter
        // stayed silent.
        //
        // The object inherits the kind of its buffer: the memory it
        // lives in is the buffer's memory.  So the release is judged
        // the way every other release is judged - against the kind of
        // the memory it gives back.
        //
        // The third cell pins the OTHER side of the same fact: a
        // buffer from the C allocator has to be released with `free`,
        // and `delete` on it is a mismatch.
        for (String cell : List.of("c590-r371-placement-stack-buffer",
                "c590-r371-placement-static-buffer")) {
            assertCellGreen(cell, 1);
        }
        assertCellGreen("c590-r371-placement-heap-buffer", 1);
    }

    @Test
    @DisplayName("the fifty-ninth edition's merge cells are green on both halves")
    void theFiftyNinthEditionCellsAreGreen() {
        // The allocation kind used to be a property of a NAME, and a
        // name holds one kind at a time.  The two arms of a branch
        // define two different SSA VERSIONS of the same variable, and
        // the merge produces a third one that may carry either kind -
        // so the last write won, and the release after the merge saw
        // one arm and never the other.  That is why every control-flow
        // variant of the Juliet CWE-590 family stayed silent while the
        // straight-line one reported.
        //
        // The kinds now live on the version, and a merge inherits the
        // UNION of the kinds that arrive at it.  The union is a may
        // set: the release may see any of the kinds, so a kind that
        // contradicts the release is a potential flaw.
        //
        // The third cell pins the COPY: the release names a copy of the
        // merged value, so the copy has to carry the kinds the merge
        // inherited.
        for (String cell : List.of("c590-r372-merge-stack-and-heap",
                "c590-r372-merge-free-stack-and-malloc",
                "c590-r372-merge-copy",
                "c590-r372-merge-new-and-array")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the sixtieth edition's cross-function cells are green on both halves")
    void theSixtiethEditionCellsAreGreen() {
        // A call argument that holds the ADDRESS of one of the caller's
        // variables can be read in two ways, and they are different
        // things: a variable that holds a POINTER is read by the callee
        // as a pointer to that pointer, and any other variable is read
        // as the object itself - so the argument carries a pointer
        // VALUE and the caller's kind of it belongs to the callee's
        // parameter.
        //
        // The reader used to ask "which object does this pointer
        // designate?" and always answered the first way, so the kind
        // never crossed the call edge for a pointer to a plain object -
        // and the release of a stack address in the CALLEE stayed
        // silent (the Juliet CWE-590 flow 41 shape).
        //
        // The third cell pins the CHAIN: the pointer travels through a
        // middle function, so the kind has to cross two call edges.
        for (String cell : List.of("c590-r373-cross-function-scalar-local",
                "c590-r373-cross-function-static-local",
                "c590-r373-cross-function-two-hops")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the sixty-first edition's virtual-method cells are green on both halves")
    void theSixtyFirstEditionCellsAreGreen() {
        // A member call names the METHOD, so the call graph reaches every
        // override that shares the name - but only ONE of them runs: the
        // one the receiver's class owns.  Before this round the engine
        // read "this call releases the argument" off the bad side's
        // override and then judged the good side's caller against it, so
        // a caller that frees the block once was called a double free.
        //
        // The third cell pins the UNCERTAIN receiver: the call reaches
        // both overrides then, and the round must not turn that into
        // silence - the bad override is one of them.
        for (String cell : List.of("c415-r374-virtual-method-reference",
                "c415-r374-virtual-method-pointer",
                "c415-r374-virtual-method-class-uncertain")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the sixty-second edition's chain cells are green on both halves")
    void theSixtySecondEditionCellsAreGreen() {
        // A callee that releases one of its parameters releases the
        // CALLER's argument - and a callee that only PASSES its parameter
        // on to a function that releases it releases the caller's
        // argument just the same.  Before this round the summary read
        // the callee's OWN body only, so a chain of two or three call
        // edges was silent, and the Juliet CWE-415 flow 52 family is
        // made of that shape.
        //
        // The third cell pins the POSITION: the released parameter is
        // the second one, so a mapping that went by the name would
        // answer the first parameter - and the caller's first argument
        // is a different block.
        for (String cell : List.of("c415-r375-chain-two-hops",
                "c415-r375-chain-cross-file",
                "c415-r375-chain-second-parameter")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the sixty-third edition's return-value cells are green on both halves")
    void theSixtyThirdEditionCellsAreGreen() {
        // A callee that frees a pointer and RETURNS it hands the caller a
        // pointer that is already released, and the caller's own release
        // of it is the second release of one block.  Before this round
        // the release summary only knew about the ARGUMENTS of a call,
        // so a value that came back out of a call was no release at all.
        //
        // The third cell pins the DIRECT shape: the result is freed
        // without a variable ever receiving it, so the release is
        // carried by the call itself.
        for (String cell : List.of("c415-r376-return-value-released",
                "c415-r376-return-value-cross-file",
                "c415-r376-return-value-direct-free")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the sixty-fourth edition's reference cells are green on both halves")
    void theSixtyFourthEditionCellsAreGreen() {
        // A C++ reference parameter IS the caller's variable, so what
        // the callee writes into it lands in the caller's variable.  A
        // released object written into it leaves the caller holding a
        // released pointer, and the caller's own release of that
        // variable is the second release.
        //
        // The first cell pins the DISCRIMINATOR: the same code with a
        // by-value parameter releases the callee's own copy, and there
        // is no double free - the parameter's type is what decides.
        for (String cell : List.of("c415-r377-reference-parameter",
                "c415-r377-reference-cross-file",
                "c415-r377-reference-second-parameter")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the sixty-fifth edition's function-pointer cells are green on both halves")
    void theSixtyFifthEditionCellsAreGreen() {
        // A call through a function pointer names a VARIABLE, so the
        // call graph gives it a phantom id and the release summary sees
        // no callee at all.  The target is in the IR: the pointer holds
        // the function's name, and the shared reader follows it.
        //
        // The first cell pins the TWIN: the same code with a pointer to
        // a sink that frees nothing - the block is released once.
        for (String cell : List.of("c415-r378-function-pointer",
                "c415-r378-function-pointer-cross-file",
                "c415-r378-function-pointer-chain")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the sixty-sixth edition's local-copy cells are green on both halves")
    void theSixtySixthEditionCellsAreGreen() {
        // The caller hands over the ADDRESS of its pointer, and the
        // callee reads the block out of it, into a local, and releases
        // the local.  The summary used to read the PLACE the released
        // value sits in - and a copy is a place of its own - so it
        // stopped at the local and said nothing.  The summary asks
        // WHICH PARAMETER the release reaches, so it reads the ORIGIN.
        //
        // The first cell pins the TWIN: the same code with a callee
        // that reads the value and releases nothing - the block is
        // released once.
        for (String cell : List.of("c415-r379-local-copy",
                "c415-r379-void-pointer",
                "c415-r379-cross-file",
                "c415-r379-parameter-copy")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the sixty-ninth edition's global cells are green on both halves")
    void theSixtyNinthEditionCellsAreGreen() {
        // A caller that frees a block, stores the freed
        // pointer into a file-scope object and calls a sink
        // that reads the object back releases that block
        // twice.
        //
        // Two statements have to meet: the caller says
        // "I put a released value into this object" and the
        // callee says "I release the content of that object".
        for (String cell : List.of("c415-r382-file-scope-global",
                "c415-r382-cross-file",
                "c415-r382-copy-into-global",
                "c415-r382-call-before-store")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the seventieth edition's branch cells are green on both halves")
    void theSeventiethEditionCellsAreGreen() {
        // A release on one path of a branch and a release of the
        // merged value give the block back twice.
        //
        // The two facts the verdict needs are both about the path:
        // an allocation in the other arm does not happen after the
        // release, and two releases in the two arms of one branch are
        // exclusive.
        for (String cell : List.of("c415-r383-branch-merge",
                "c415-r383-mutually-exclusive",
                "c415-r383-realloc-after",
                "c415-r383-null-in-other-arm")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the seventy-first edition's container cells are green on both halves")
    void theSeventyFirstEditionCellsAreGreen() {
        // A release of a value the caller put into a container and
        // the helper reads one element of the container back give the
        // block back twice.
        //
        // The element an append fills is named by the ordinal of the
        // append, and the container's final append fills the element
        // its back() reads.
        for (String cell : List.of("c415-r384-container-element",
                "c415-r384-container-back",
                "c415-r384-container-other-element",
                "c415-r384-container-parameter")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the seventy-second edition's returned-block cells are green on both halves")
    void theSeventySecondEditionCellsAreGreen() {
        // A callee that allocates a block and returns it hands the
        // block to its caller, and the caller owns it from then on.
        //
        // The caller's two versions of one name share the bare name,
        // so the alias class of the block that came back also held
        // the variable that went IN - and the call that took it as
        // its argument looked like an escape of the block.
        //
        // And a stack allocation that a callee hands back is not a
        // block the caller can lose.
        for (String cell : List.of("c401-r385-returned-block",
                "c401-r385-returned-stack-block",
                "c401-r385-returned-block-cross-file",
                "c401-r385-returned-block-two-callers")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the seventy-third edition's path cells are green on both halves")
    void theSeventyThirdEditionCellsAreGreen() {
        // A leak is a PATH: a block that is released on one arm of a
        // branch and not on the other one leaks on the other arm, and
        // the engine used to stop at "this variable is freed
        // somewhere".
        //
        // And a release that runs under a test of the value it
        // releases leaves nothing behind on the other side of that
        // test - that side is the side on which the acquisition never
        // produced anything.
        for (String cell : List.of("c401-r386-free-on-one-arm",
                "c401-r386-release-under-test",
                "c401-r386-release-in-loop-body",
                "c401-r386-free-in-the-other-arm")) {
            assertCellGreen(cell, 3);
        }
    }

    @Test
    @DisplayName("the seventy-fourth edition's value cells are green on both halves")
    void theSeventyFourthEditionCellsAreGreen() {
        // A name is not a value.  The variable can be freed and the
        // block still leak, when the release frees ANOTHER value of the
        // same name: the handle that was allocated first and then
        // overwritten by a second allocation.
        //
        // The third cell is the guard: the value is still held by a
        // copy, so the block is not lost - and the cell pins the COUNT,
        // because a reader that lost the value anyway would report the
        // same block twice.
        for (String cell : List.of("c401-r388-overwritten-value",
                "c401-r388-overwritten-in-live-arm",
                "c401-r388-new-overwritten",
                "c401-r388-value-kept-in-a-copy")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the seventy-fifth edition's loop cells are green on both halves")
    void theSeventyFifthEditionCellsAreGreen() {
        // A loop that runs at least once is a PASSAGE: the loop's exit
        // is reachable only through its body, so a release inside the
        // body happens on every path.  The CFG has an edge from the
        // header straight to the exit - the arm on which the condition
        // is false - and a walk that takes that edge reads a path that
        // skips the release.
        //
        // The second cell is the guard: the trip count is a NUMBER, and
        // that number is zero - the loop never runs, so the release
        // never happens and the leak is real.
        //
        // The third cell is the other guard: the body always runs, but
        // the release sits under a test of something else, so the
        // release does not.
        for (String cell : List.of("c401-r389-loop-runs-once",
                "c401-r389-loop-runs-zero-times",
                "c401-r389-free-under-a-test")) {
            assertCellGreen(cell, 3);
        }
        assertCellGreen("c401-r389-new-in-a-loop", 2);
    }

    @Test
    @DisplayName("the seventy-sixth edition's allocation cells are green on both halves")
    void theSeventySixthEditionCellsAreGreen() {
        // A `new` expression either creates the object or throws: it
        // never hands back a null pointer.  The engine knew that of the
        // STACK allocation and not of the heap one, so a pointer the
        // program had just allocated was reported as a null
        // dereference.
        //
        // The second cell is the copy: the pointer travels one copy
        // further, and the copy carries the value.
        //
        // The third cell is the element read: it lowers to a step plus
        // a load, and the step is a dereference of its own - so the
        // shape is reported twice when the pointer may be null.
        //
        // The fourth cell is the member read: it lowers to a load of
        // the whole object.
        assertCellGreen("c476-r390-new-result", 1);
        assertCellGreen("c476-r390-new-copy", 1);
        assertCellGreen("c476-r390-new-element", 2);
        assertCellGreen("c476-r390-new-member", 1);
    }

    @Test
    @DisplayName("the seventy-seventh edition's carrier cells are green on both halves")
    void theSeventySeventhEditionCellsAreGreen() {
        // The value-level leak rule asks whether every PLACE that holds
        // the value is overwritten.  It used to ask that of every
        // CARRIER - every variable that holds the value - and a cast
        // is a carrier that is never overwritten: the TAC names every
        // cast "cast" and recycles the name, so no later cast
        // overwrites an earlier one.  The question therefore had no
        // answer for any value that travelled through a cast, and the
        // rule stayed silent on the whole shape - the block the
        // allocation handed back was never released and nobody said
        // so.
        //
        // A carrier the value is copied OUT of again is a temporary on
        // the way to the next carrier: nothing can be lost from it,
        // because the value it holds is copied on.  The places are the
        // carriers that are copied no further.
        //
        // The first cell is the straight-line shape, the second is the
        // overwrite by the null pointer, the third is the corpus shape
        // with the overwrite in an arm that always runs, and the
        // fourth is the CONTROL: two allocations mean two casts, and
        // the second cast overwrote the first one, so the shape worked
        // before the round and still works.
        assertCellGreen("c401-r391-cast-temp", 1);
        assertCellGreen("c401-r391-overwritten-by-null", 1);
        assertCellGreen("c401-r391-overwritten-in-live-arm", 1);
        assertCellGreen("c401-r391-two-allocations", 1);
    }

    @Test
    @DisplayName("the seventy-eighth edition's chain cells are green on both halves")
    void theSeventyEighthEditionCellsAreGreen() {
        // The call site asks two questions: is the argument null here,
        // and does the callee dereference that parameter?  The second
        // one comes from a summary - the parameters every function
        // dereferences - and the summary was built from the function's
        // own body only.
        //
        // A function that only PASSES a parameter on dereferences
        // nothing, so it is not in the summary, so the call that
        // carries the null is not a defect in the summary's eyes: a
        // chain of two, three and four functions - and of as many
        // FILES - was silent.
        //
        // The summary is a fixed point now: a function is null-unsafe
        // at a parameter when it hands that parameter to a callee that
        // is null-unsafe at the position it hands it over.  The guard
        // at the leaf silences the whole chain, and that is what keeps
        // the quiet halves quiet.
        //
        // The third cell is the CONTROL: the caller hands the null
        // straight to the function that dereferences it.  That shape
        // worked before the round, and the cell pins that the fix does
        // not change it.
        assertCellGreen("c476-r392-two-hop", 1);
        assertCellGreen("c476-r392-three-hop", 1);
        assertCellGreen("c476-r392-one-hop", 1);
    }

    @Test
    @DisplayName("the seventy-ninth edition's address cells are green on both halves")
    void theSeventyNinthEditionCellsAreGreen() {
        // The caller hands over the ADDRESS of one of its own variables,
        // so the value BEHIND the callee's parameter is that variable -
        // and a null variable makes the value behind the parameter null.
        //
        // The reader that answered "which names does the callee load out
        // of its parameter" only saw a load whose address WAS the
        // parameter.  A `void *` parameter has to be cast before it can
        // be read, so every callee that takes one was invisible: the
        // whole shape - the Juliet CWE-476 flows 64, 66 and 67 - was
        // silent.
        //
        // The reader is the shared one now, and it follows the copies
        // the callee made of the parameter on the way to the load.  The
        // second cell is the CONTROL: the callee reads the parameter
        // itself, with no copy in between.  That shape worked before the
        // round, and the cell pins that the fix does not change it.
        assertCellGreen("c476-r393-address-cast", 1);
        assertCellGreen("c476-r393-address-direct", 1);
        assertCellGreen("c476-r393-address-two-copies", 1);
    }

    @Test
    @DisplayName("the eightieth edition's place cells are green on both halves")
    void theEightiethEditionCellsAreGreen() {
        // The caller hands over an OBJECT - an array, a struct - and puts
        // a null into one PLACE of it; the callee reads that place out of
        // its parameter.  The caller knows the first half, the callee the
        // second, and a defect that neither side can see alone is a defect
        // nobody reports.
        //
        // A place is a PATH, not a name: the caller fills element 2 and
        // the callee reads element 3, and NOTHING travels.  The second
        // cell pins that - its two halves differ in one thing only, which
        // element the caller fills.
        //
        // The third cell is the CONTROL: the same store and the same
        // read inside ONE function.  That shape worked before the round,
        // and the cell pins that the fix does not change it.
        assertCellGreen("c476-r394-array-element", 1);
        assertCellGreen("c476-r394-array-mismatch", 1);
        assertCellGreen("c476-r394-array-local", 1);
    }

    @Test
    @DisplayName("the eighty-first edition's container cells are green on both halves")
    void theEightyFirstEditionCellsAreGreen() {
        // A standard-library container keeps its elements on the heap, so
        // the TAC shows no load: `v.back()` of a `std::list` is a CALL
        // through a member, and `v[2]` of a `std::vector` is a pointer
        // arithmetic step.  The summary of what a callee reads out of its
        // parameters knew the load and the member read and nothing else,
        // so for the list it was EMPTY - and the flow was silent.
        //
        // The first cell is the shape: the caller puts a null into the
        // list and the callee reads the last element of it.
        //
        // The second cell pins the PLACE: its two halves differ in one
        // thing only - where the null sits.  `back()` reads the element
        // the container's FINAL append filled, so a null in the first
        // element does not travel.
        //
        // The third cell is the CONTROL: the same family read the other
        // way - a subscript, which is a load.  That shape worked before
        // the round, and the cell pins that the fix does not change it.
        assertCellGreen("c476-r395-list-back", 1);
        assertCellGreen("c476-r395-list-last", 1);
        assertCellGreen("c476-r395-vector-element", 1);
    }

    @Test
    @DisplayName("the eighty-second edition's use cells are green on both halves")
    void theEightySecondEditionCellsAreGreen() {
        // The engine has a catalogue of the library calls that USE (read
        // or write through) which of their arguments.  A call into that
        // catalogue with a possibly-null pointer is a defect - and the
        // catalogue had no entry for the stream closers, so the Juliet
        // CWE-690 file-stream family was silent.
        //
        // The first cell is the shape: the stream is closed without a
        // check.  Its quiet half is the TWIN - the same code with the
        // null check a correct program has, and the guard silences the
        // call.
        //
        // The second cell pins the other side of the boundary: a HANDLE
        // closer validates the handle it is given, it does not
        // dereference it - `CloseHandle(NULL)` fails, it does not crash.
        // The catalogue is not "every closer".
        assertCellGreen("c476-r396-stream-close", 1);
        assertCellGreen("c476-r396-handle-close", 1);
    }

    @Test
    @DisplayName("the eighty-third edition's null-source cells are green on both halves")
    void theEightyThirdEditionCellsAreGreen() {
        // A null dereference is TWO facts: the value is null, and the
        // value is used.  The engine knew the second one for the calls
        // it can see inside (the catalogue of the calls that use their
        // arguments) but only the first one for the HEAP allocators -
        // the family of the calls that may return NULL was the family of
        // the calls that allocate, and `fopen` allocates no heap.  So
        // the file-stream half of the Juliet CWE-690 family was silent.
        //
        // The first cell is the shape: the opener's result reaches a
        // closer in another function, unchecked.  Its quiet half is the
        // TWIN - the same code with the check a correct program has.
        //
        // The second cell reaches the closer through a FUNCTION POINTER,
        // which is the shape the indirect-call path reads.  Its quiet half
        // moves the check INTO the closer: a callee that checks the
        // parameter before using it is not null-unsafe, so handing it a
        // null is not a defect.
        //
        // The third cell is the heap allocator in the same shape.  The
        // engine has always known that malloc may return NULL, and the
        // cell pins that the hole the round closes was open for the
        // allocator too - the closer was a library call, so the wrapper
        // that handed the pointer over had no summary and the call site
        // saw no use.
        assertCellGreen("c476-r397-stream-open", 1);
        assertCellGreen("c476-r397-stream-funcptr", 1);
        assertCellGreen("c476-r397-alloc-twin", 1);
    }

    @Test
    @DisplayName("the eighty-fourth edition's override cells are green on both halves")
    void theEightyFourthEditionCellsAreGreen() {
        // A member call names the METHOD, not the class: every override
        // of a method shares the name.  The summary of the callee was
        // keyed by that name, so it was the summary of whichever
        // definition the map kept - and the call site read it for every
        // caller, including the callers whose receiver is the OTHER
        // class.  The Juliet CWE-690 flow 81/82 families are that shape:
        // the good override checks the pointer and the bad one does
        // not, and the good caller was judged by the bad override.
        //
        // The first cell is the shape: the caller reaches the bad
        // override.  Its quiet half is the TWIN - the same code with the
        // caller reaching the good override, whose method checks.
        //
        // The second cell puts the caller next to the override it
        // reaches, and the third cell is the OTHER side of the
        // boundary: the receiver comes in as a parameter, so its class
        // is unknown and the call may reach EVERY override.  The
        // analysis must not narrow it - the quiet half is the TWIN
        // whose overrides both check the pointer.
        assertCellGreen("c476-r398-override-dispatch", 1);
        assertCellGreen("c476-r398-override-dispatch-same-file", 1);
        assertCellGreen("c476-r398-override-unknown-receiver", 1);
    }

    @Test
    @DisplayName("the eighty-fifth edition's member cells are green on both halves")
    void theEightyFifthEditionCellsAreGreen() {
        // A constructor that stores the result of an unchecked
        // allocation into a member, and a destructor that reads that
        // member without a NULL check, is a null pointer dereference
        // waiting for the allocation to fail.  Neither end can see the
        // defect on its own: the constructor does not dereference the
        // member, and the destructor does not know where the member's
        // value came from - the value was stored by another method of
        // the same class.  The Juliet CWE-690 flow 83 and 84 families
        // are that shape.
        //
        // What links the two ends is the member's own identity - the
        // class-field key the front end gives both sides.
        //
        // The first cell is the shape: the member itself is
        // dereferenced, and the object sits on the stack.  Its quiet
        // half is the TWIN - the same code with a destructor that checks
        // the member first.
        //
        // The second cell is the heap shape: `new C(arg)` is an
        // ALLOCATION in the IR and not a call, so the construction has
        // to be read in a second shape.  The third cell reads the
        // member THROUGH an element, which is a step on the member and
        // not the member itself.
        assertCellGreen("c476-r399-member-ctor-dtor", 1);
        assertCellGreen("c476-r399-member-ctor-dtor-heap", 1);
        assertCellGreen("c476-r399-member-element", 1);
    }

    @Test
    @DisplayName("the eighty-sixth edition's gate cells are green on both halves")
    void theEightySixthEditionCellsAreGreen() {
        // The "global gating" rule fires on every argument of every
        // call from a caller that writes a global, and it says the
        // argument is null.  A guess may not contradict a fact the
        // caller established: a value that NAMES AN OBJECT - the
        // address of a named object, of a heap object, of a static
        // string - is not a null pointer.
        //
        // The three cells differ in the VALUE the caller hands over,
        // and that is the one thing that decides the verdict.  The
        // report half hands over a null - the defect - and the quiet
        // half hands over an object.
        //
        // The first cell is the shape the reader did not know: the
        // address of a static string.  The second hands over the
        // address of the caller's own local.  The third is the C++
        // heap shape, where `new` lowers to an ALLOCATION rather than
        // a call, so the two readings have to be two.
        assertCellGreen("c476-r400-gate-string", 2);
        assertCellGreen("c476-r400-gate-object", 2);
        assertCellGreen("c476-r400-gate-heap", 2);
    }

    @Test
    @DisplayName("the eighty-seventh edition's function-pointer cells are green on both halves")
    void theEightySeventhEditionCellsAreGreen() {
        // A function pointer is a LOCAL of the function that holds it,
        // and two functions may both name their local `funcPtr`.  The
        // table of what the pointer may hold used to be keyed by the
        // variable's name alone, so the two functions' locals shared
        // one entry - and the good side's call was judged against the
        // BAD side's sink.
        //
        // The first cell is the shape: the two callers and the two
        // sinks in one translation unit.  The second is the flow 65
        // shape: the callers in one file and the sinks in another.
        //
        // The quiet half of each cell is the TWIN: the same callers,
        // the same sinks, and the one value that differs - the bad
        // caller hands over a value that is not null, so the only
        // defect left is the good side's call, which has none.
        assertCellGreen("c476-r401-funcptr-scope", 1);
        assertCellGreen("c476-r401-funcptr-cross-file", 1);
    }

    @Test
    @DisplayName("the eighty-eighth edition's field-read cells are green on both halves")
    void theEightyEighthEditionCellsAreGreen() {
        // The null set of a function is keyed by NAME, and the place
        // model's conclusions are folded into it - which is lossy, because
        // the TAC gives every load the base name "load".  The field-read
        // sink asked that set about the aggregate it was looking at, so
        // ONE null load made every other load of the function look null.
        //
        // The first cell is the shape: a C++ REFERENCE bound to a null
        // variable, read through a load.  The second is the narrowness
        // guard: the same read through a plain pointer to a pointer,
        // which was already right and must stay right.
        //
        // In each cell the quiet half is the twin of the report half:
        // the same program with one guard added.
        assertCellGreen("c476-r402-field-read", 1);
        assertCellGreen("c476-r402-field-twin", 1);
    }

    @Test
    @DisplayName("the eighty-ninth edition's name-channel cells are green on both halves")
    void theEightyNinthEditionCellsAreGreen() {
        // The place model concludes that a VALUE is null, and its
        // conclusion used to be folded into the checker's name-keyed null
        // set.  The fold is lossy: the TAC gives every dereference the
        // base name "deref", so ONE null dereference made every other
        // dereference of the function look null - and the call site
        // asked the name-keyed set about the argument it was handing
        // over.
        //
        // The first cell is the shape: a null pointer read out of a slot,
        // and a call that hands over a GOOD pointer that happens to share
        // the base name.  The second is the guard: the element read
        // through the null pointer, which was already right and must stay
        // right - the fix must not lose it.
        //
        // In the first cell the quiet half is the twin of the report
        // half: the same program, handing over the good pointer instead
        // of the null one.  In the second cell the quiet half adds the
        // guard around the element read.
        assertCellGreen("c476-r403-contamination", 1);
        assertCellGreen("c476-r403-gep-base", 1);
    }

    @Test
    @DisplayName("the ninetieth edition's store cells are green on both halves")
    void theNinetiethEditionCellsAreGreen() {
        // The global store merged two functions when their BODIES were
        // equal.  Two classes may define the same method with the same
        // body, and those are two different functions - and merging them
        // made both invisible: the id of the first one was taken over by
        // the second registration, and the id no longer named the file
        // the lookup computed it from.  A function nobody can reach is a
        // defect nobody reports.
        //
        // The first cell is the shape: two classes with the same method
        // body, and a call that hands a null pointer to the method.  The
        // second is the narrowness guard: one class only, which was
        // already right and must stay right.
        //
        // In each cell the quiet half is the twin of the report half:
        // the same program with a guard around the call.
        assertCellGreen("c476-r404-twin-body", 1);
        assertCellGreen("c476-r404-single-class", 1);
    }

    @Test
    @DisplayName("the ninety-first edition's class-index cells are green on both halves")
    void theNinetyFirstEditionCellsAreGreen() {
        // A call through a member names the METHOD, and every override
        // of a method shares the name - so the class of the RECEIVER is
        // what says which definition runs.  The index that answers
        // "which definition owns Class::method" was keyed by the
        // function's QUALIFIED NAME, and a method defined inside its
        // class body has a qualified name of just the leaf name.  So
        // the lookup met the key of one shape of method definition and
        // missed the other, and the call fell back to a summary that
        // belonged to another class.
        //
        // The first cell is the shape: two classes with the same method
        // name, one of which checks the pointer, and a receiver that
        // holds the one that checks.  The second is the narrowness
        // guard: one class only, which was already right and must stay
        // right.
        //
        // In each cell the quiet half is the twin of the report half:
        // the same two classes with the same method name, and the
        // receiver holding the other one.
        assertCellGreen("c476-r405-class-owned", 1);
        assertCellGreen("c476-r405-single-class", 1);
    }

    @Test
    @DisplayName("the ninety-second edition's inherited-method cells are green on both halves")
    void theNinetySecondEditionCellsAreGreen() {
        // A member call reaches the definition its receiver's class
        // OWNS.  A class that does not define the method INHERITS it,
        // and the definition it inherits is the one the call runs - but
        // the lookup asked the receiver's own class, and a class that
        // does not define the method has no entry there.  The call fell
        // back to the summary that is keyed by the NAME, and that
        // summary belongs to whichever definition of the name the
        // program registered last.
        //
        // The first cell is the shape: the receiver's class inherits the
        // method from a base class that checks the pointer.  The second
        // is the narrowness guard: the receiver's class defines its OWN
        // method, so the walk up the hierarchy must stop there - the
        // most derived definition is the one virtual dispatch runs.
        assertCellGreen("c476-r406-inherited", 1);
        assertCellGreen("c476-r406-override", 1);
    }

    @Test
    @DisplayName("the ninety-third edition's one-file cells are green on both halves")
    void theNinetyThirdEditionCellsAreGreen() {
        // The store names a definition by its file and its leaf name.
        // Two classes in ONE file may define a method of the SAME name,
        // and those are two different functions - but with one id for
        // both, the second registration replaced the first, and the
        // defect inside the dropped one was never reported.
        //
        // The first cell is the shape: two classes with the same method
        // name in one file, and a call that hands a null pointer to the
        // one that does NOT check it.  The second is the same shape with
        // the method defined OUT of line, where the class is in the
        // qualified name and not in the enclosing-class field.  The third
        // is the narrowness guard: one class only, which was already
        // right and must stay right.
        //
        // In each cell the quiet half is the twin of the report half:
        // the same two classes with the same method name, and the
        // receiver holding the other one.
        assertCellGreen("c476-r407-same-file", 1);
        assertCellGreen("c476-r407-out-of-line", 1);
        assertCellGreen("c476-r407-single-class", 1);
    }

    @Test
    @DisplayName("the ninety-fourth edition's function-pointer cells are green on both halves")
    void theNinetyFourthEditionCellsAreGreen() {
        // A function pointer that arrives as a FORMAL PARAMETER is the one
        // shape a callee cannot speak about: the callee holds the pointer
        // and calls through it, but it does not know which function the
        // pointer holds - only the caller that bound it does.
        //
        // The fact therefore belongs to the CALL SITE, and the verdict
        // lands on the caller - the function that owns the null pointer.
        // It is also per call site: the same helper, called with two
        // different targets, gets two different verdicts.
        //
        // The first cell is the shape: the pointer is the parameter of the
        // helper.  The second is the chain: the helper only HANDS the
        // pointer on, so the binding has to be followed down.  The third
        // is the cross-file shape: the helper and the callers sit in
        // different translation units.
        //
        // In each cell the quiet half is the twin of the report half: the
        // same sinks, the same helper, the same pointer - and the one
        // value that differs.
        assertCellGreen("c476-r408-funcptr-param", 1);
        assertCellGreen("c476-r408-funcptr-param-chain", 1);
        assertCellGreen("c476-r408-funcptr-param-cross-file", 1);
        assertCellGreen("c476-r408-funcptr-param-own-local", 1);
        assertCellGreen("c476-r408-funcptr-param-local-bind", 1);
    }

    @Test
    @DisplayName("the ninety-fifth edition's function-pointer result cells are green on both halves")
    void theNinetyFifthEditionCellsAreGreen() {
        // The RESULT of a call through a function pointer PARAMETER may be
        // null, and the fact is SPLIT between the two sides of the call:
        // the callee says "I dereference the result of the call through my
        // parameter", and the caller says "the target I bind may return
        // null".  Neither side can say the whole thing, so the two
        // statements have to meet at the call site - and the verdict
        // lands on the caller, the function that chose the target.
        //
        // The first cell is the shape.  The second is the narrowness
        // guard: the callee CHECKS the result before it reads it, so a
        // null result is harmless.  The third is the control: the pointer
        // is the caller's own local, which R401 already covered and which
        // has to keep working.
        assertCellGreen("c476-r409-funcptr-result-param", 1);
        assertCellGreen("c476-r409-funcptr-result-guarded", 1);
        assertCellGreen("c476-r409-funcptr-result-local", 1);
    }

    @Test
    @DisplayName("the ninety-sixth edition's travelling-result cells are green on both halves")
    void theNinetySixthEditionCellsAreGreen() {
        // The RESULT of a call through a function pointer PARAMETER may
        // be null, and it may TRAVEL ON: the callee does not read it, it
        // hands it to another function that reads it.  Then the place the
        // result arrives at is that function's own formal parameter, and
        // the chain has to carry that index - a chain that forgets where
        // it is stops after one hop.
        //
        // The first cell is the shape.  The second is the narrowness
        // guard: the callee CHECKS the result before it hands it on, so a
        // null result is harmless.  The third is the chain: the result
        // travels through two functions before anybody reads it.  The
        // fourth is the control: the pointer is the caller's own local,
        // which R401 already covered and which has to keep working.
        assertCellGreen("c476-r410-funcptr-result-travel", 1);
        assertCellGreen("c476-r410-funcptr-result-travel-guarded", 1);
        assertCellGreen("c476-r410-funcptr-result-travel-two-hops", 1);
        assertCellGreen("c476-r410-funcptr-result-travel-local", 1);
    }

    @Test
    @DisplayName("the ninety-seventh edition's returned-result cells are green on both halves")
    void theNinetySeventhEditionCellsAreGreen() {
        // The RESULT of a call through a function pointer PARAMETER may be
        // null, and the callee may RETURN it instead of reading it.  Then
        // the callee cannot say "the result may be null" - the target
        // decides, and the target is the caller's.  What the callee CAN
        // say is "my return value is the result of the call through my
        // parameter", and the caller says the rest: "the target I bind may
        // return null" and "I read the value".  All three halves meet at
        // the call site, and the verdict lands on the caller.
        //
        // The first cell is the shape.  The second is the copy: the
        // callee returns the result through a local, so the reader has to
        // follow the copy chain.  The third is the narrowness guard: the
        // CALLER checks the value before it reads it.  The fourth is the
        // control: the pointer is the caller's own local, which R401
        // already covered.
        assertCellGreen("c476-r411-funcptr-result-returned", 1);
        assertCellGreen("c476-r411-funcptr-result-returned-copy", 1);
        assertCellGreen("c476-r411-funcptr-result-returned-guarded", 1);
        assertCellGreen("c476-r411-funcptr-result-returned-local", 1);
    }

    @Test
    @DisplayName("the ninety-eighth edition's file-scope callback cells are green on both halves")
    void theNinetyEighthEditionCellsAreGreen() {
        // A function pointer that is a FILE-SCOPE variable is ONE object of
        // the whole program, so the binding may sit in a function that has
        // nothing to do with the call - or in another translation unit
        // altogether.  The engine had been silent on that shape, and the
        // reason was in the FRONT END: the declarator of a pointer to a
        // function carries its name on a nested declarator, so the
        // declaration was dropped, and with it the fact that the object is
        // a file-scope one at all.  Without that fact the scope table had
        // no key for the name, so the binding was filed as a local one and
        // only the function that made it could see it.
        //
        // The first cell is the shape: the binding sits in another
        // function.  The second is the narrowness guard: the caller CHECKS
        // the result before it reads it.  The third is the binding in a
        // function that is neither the caller nor the callee.  The fourth
        // is the cross-file shape: the callback has external linkage, so
        // it is one object for the whole program.  The fifth is the
        // control: the binding and the call sit in the same function,
        // which the engine already covered.
        assertCellGreen("c476-r412-funcptr-global-cross-function", 1);
        assertCellGreen("c476-r412-funcptr-global-cross-function-guarded", 1);
        assertCellGreen("c476-r412-funcptr-global-apart", 1);
        assertCellGreen("c476-r412-funcptr-global-cross-file", 1);
        assertCellGreen("c476-r412-funcptr-global-same-function", 1);
    }

    @Test
    @DisplayName("the ninety-ninth edition's function-pointer sink cells are green on both halves")
    void theNinetyNinthEditionCellsAreGreen() {
        // The SINK is behind a function pointer: the call carries the
        // name of the pointer, so the pointer's value is what says which
        // sink the call reaches.
        //
        // The first cell is the shape: the binding and the call sit in
        // the same function.  The second is the cross-function shape: the
        // pointer is a file-scope object, so the binding travels with
        // the object.  The third is the cross-file shape: the binding
        // sits in another translation unit.  The fourth is the control:
        // a direct call to the same sink, which the engine already
        // covered.
        assertCellGreen("c78-r413-funcptr-sink-local", 1);
        assertCellGreen("c78-r413-funcptr-sink-cross-function", 1);
        assertCellGreen("c78-r413-funcptr-sink-cross-file", 1);
        assertCellGreen("c78-r413-funcptr-sink-direct", 1);
    }

    @Test
    @DisplayName("the hundredth edition's function-address cells are green on both halves")
    void theHundredthEditionCellsAreGreen() {
        // The function pointer holds the ADDRESS of the sink.  In
        // the IR an address is a VALUE inside a constant - the
        // operand kinds are only variables and constants - so the
        // reader of the program's function-pointer targets did not
        // know the shape and the binding was never recorded.
        //
        // The first cell is the shape: the binding and the call sit
        // in the same function.  The second is the cross-function
        // shape: the pointer is a file-scope object, so the binding
        // travels with the object.  The third is the cross-file
        // shape: the binding sits in another translation unit.  The
        // fourth is the control: the same shape without the
        // address-of, which R413 covered.
        assertCellGreen("c78-r414-funcptr-addr-local", 1);
        assertCellGreen("c78-r414-funcptr-addr-cross-function", 1);
        assertCellGreen("c78-r414-funcptr-addr-cross-file", 1);
        assertCellGreen("c78-r414-funcptr-plain-control", 1);
    }

    @Test
    @DisplayName("the hundred-and-first edition's direct-declarator cells are green on both halves")
    void theHundredAndFirstEditionCellsAreGreen() {
        // The pointer has a DIRECT declarator and holds the
        // ADDRESS of the sink.  The recovery of that declaration
        // accepts a plain identifier only, so the address did not
        // match and the whole declaration was dropped - with it
        // the binding the pointer holds.
        //
        // The first cell is the shape: a local pointer.  The
        // second is the control: the same declarator without the
        // address-of, which R413 covered.  (The file-scope shape
        // of the same declarator is a pure negative - the binding
        // is not in the program there - so it is pinned by the unit
        // test instead of by a cell.)
        assertCellGreen("c78-r415-funcptr-addr-direct-local", 1);
        assertCellGreen("c78-r415-funcptr-plain-direct-control", 1);
    }

    @Test
    @DisplayName("the hundred-and-second edition's file-scope cells are green on both halves")
    void theHundredAndSecondEditionCellsAreGreen() {
        // The pointer is a FILE-SCOPE object, so the binding it holds
        // lives in the program's global table and not in an
        // instruction.  The reader of the program's function-pointer
        // targets walked the instructions only, so the binding was
        // invisible and the call through the pointer reached no sink.
        //
        // The first cell is the shape: the pointer is file-scope.  The
        // second is the control: the same binding in a local, which
        // R414 covered.  (The direct declarator form of the same
        // declaration is a different mechanism - the front end records
        // no initializer for it - so it is pinned by the unit test
        // instead of by a cell.)
        assertCellGreen("c78-r416-funcptr-addr-file-scope", 1);
        assertCellGreen("c78-r416-funcptr-addr-local-control", 1);
    }

    @Test
    @DisplayName("the hundred-and-third edition's direct-declarator cells are green on both halves")
    void theHundredAndThirdEditionCellsAreGreen() {
        // The pointer is a FILE-SCOPE object of the DIRECT declarator
        // form.  The front end registered the global but emitted no
        // value for it - there is no function body to hold an
        // assignment - so the binding the pointer holds was not in the
        // program and a call through it reached no sink.
        //
        // The first cell is the shape: the direct declarator at file
        // scope.  The second is the control: the same declarator in a
        // local, which R415 covered.
        assertCellGreen("c78-r417-funcptr-addr-direct-file-scope", 1);
        assertCellGreen("c78-r417-funcptr-addr-local-control", 1);
    }

    @Test
    @DisplayName("the hundred-and-fourth edition's copy cells are green on both halves")
    void theHundredAndFourthEditionCellsAreGreen() {
        // A pointer may hold the value of ANOTHER pointer - `cmd_fn b = a;`
        // - and that is not one of the shapes the reader of the program's
        // function-pointer targets knew: a string constant, the address of
        // a function, and a variable that names a function.  So the copy
        // was not a binding, and a call through the copy reached no sink.
        //
        // The three cells are the three places a copy can sit: a local
        // that copies a local, a local that copies a file-scope pointer,
        // and a file-scope pointer that is copied inside a function.  The
        // fourth is the CHAIN: the chain of file-scope copies has to be
        // followed to the end.  The fifth is the control: the shape
        // R416 and R417 covered.
        assertCellGreen("c78-r418-funcptr-copy-local", 1);
        assertCellGreen("c78-r418-funcptr-copy-of-file-scope", 1);
        assertCellGreen("c78-r418-funcptr-copy-file-scope", 1);
        assertCellGreen("c78-r418-funcptr-copy-chain", 1);
        assertCellGreen("c78-r418-funcptr-addr-file-scope-control", 1);
    }

    @Test
    @DisplayName("the hundred-and-seventh edition's global-copy cells are green on both halves")
    void theHundredAndSeventhEditionCellsAreGreen() {
        // A file-scope pointer may be initialised from another one - and
        // the initializer names the variable whose value the copy takes.
        // R420 put that fact into the IR; the NULL side never read it, so
        // the program-wide slot table gave the copy the value UNKNOWN:
        // a copy of a pointer to the null pointer pointed at nothing,
        // and a copy of a pointer that holds a value that is not null
        // looked like a pointer of unknown provenance - so it was
        // reported as a null dereference.
        //
        // The first cell is the PLACE: a copy points at the same variable
        // the pointer it copies points at.  The second is the VALUE: the
        // slot a copy owns holds what the variable it copies holds.  The
        // third is the NON-NULL direction: the copy of a pointer that is
        // not null is not a null dereference.  The fourth is the CONTROL:
        // the same shapes without the copy, which R323 covered.
        assertCellGreen("c476-r421-global-copy-points-to", 1);
        assertCellGreen("c476-r421-global-copy-value", 1);
        assertCellGreen("c476-r421-global-copy-load", 1);
        assertCellGreen("c476-r421-global-points-to-control", 1);
    }

    @Test
    @DisplayName("the hundred-and-eighth edition's global-slot cells are green on both halves")
    void theHundredAndEighthEditionCellsAreGreen() {
        // Reading a file-scope pointer into a local lowers to an
        // ASSIGNMENT, and the checker's global bridge answered one
        // question about it: "is this global WRITTEN null somewhere in
        // the program".  A global that holds the null pointer because of
        // its INITIALIZER, and that nothing ever writes to, is not
        // written null anywhere - so the copy of it was not a null
        // pointer either, and the simplest null dereference in C was
        // silent.
        //
        // A slot that holds the null pointer holds it wherever the
        // program is, so the copy of it is the null pointer wherever the
        // copy is made.  The first cell is the INITIALIZER that is the
        // null pointer; the second is the slot with NO initializer, which
        // an object with static storage duration makes zero-initialised;
        // the third is the COPY of such a variable.  The fourth is the
        // CONTROL: the bridge that was already there - a global that is
        // written null somewhere - keeps working, and it is the other
        // half of the distinction: "may hold null" is not "holds null".
        assertCellGreen("c476-r422-global-slot-null", 1);
        assertCellGreen("c476-r422-global-slot-zero", 1);
        assertCellGreen("c476-r422-global-slot-copy", 1);
        assertCellGreen("c476-r422-global-written-control", 1);
    }

    @Test
    @DisplayName("the hundred-and-ninth edition's string-copy cells are green on both halves")
    void theHundredAndNinthEditionCellsAreGreen() {
        // The cross-procedural buffer check asks the CALLEE how many
        // bytes it writes into each of its formal parameters, and
        // compares that with the size of the buffer the CALLER passes.
        // The callee could only say it for a copy whose size is an
        // ARGUMENT - memcpy with a constant length.  A copy of a
        // STRING has no length argument: the length is the length of
        // the source, and the callee knows its own source.  The callee
        // said nothing, so the caller had nothing to compare, and a
        // helper that copied a long string into a caller's short buffer
        // was silent.
        //
        // The first cell is the COPY OF A STRING; the second is the
        // CONTROL: the same shape with a length ARGUMENT, which R318
        // covered and which has to keep working.
        assertCellGreen("c119-r423-cross-proc-strlen", 1);
        assertCellGreen("c119-r423-cross-proc-strlen-control", 1);
    }

    @Test
    @DisplayName("the hundred-and-tenth edition's string-length cells are green on both halves")
    void theHundredAndTenthEditionCellsAreGreen() {
        // The size of a copy is often written as `strlen(src)` - a
        // CALL, and the value of a call is not something the
        // string-length walk knew: the walk stopped at the call, so
        // the size stayed unknown and the copy that overflowed the
        // buffer was silent.
        //
        // The first cell is the size written as the length itself,
        // with a LITERAL source: the function holds no other string,
        // so no other bound can answer for it.  The second is the
        // same length SCALED - the shape the corpus writes, and a
        // different one.  The third is the WIDE copy: its size is a
        // byte count, and so is the destination's capacity.  The
        // fourth is the size of a copy of one string in a function
        // that ALSO holds another string: the quiet half copies
        // three characters, and the old engine measured that copy
        // with the other string's bound.  The fifth is the CONTROL:
        // the size is a CONSTANT, which R318 covered.
        assertCellGreen("c119-r424-strlen-size", 1);
        assertCellGreen("c119-r424-strlen-size-scaled", 1);
        assertCellGreen("c119-r424-strlen-size-wide-scaled", 1);
        assertCellGreen("c119-r424-strlen-size-other-buffer", 1);
        assertCellGreen("c119-r424-strlen-size-control", 1);
    }

    @Test
    @DisplayName("the hundred-and-twelfth edition's base-name cells are green on both halves")
    void theHundredAndTwelfthEditionCellsAreGreen() {
        // The BASE NAME of a variable is not an identity, and two places
        // in the string-length reader took it for one.
        //
        // The first cell is the cycle guard: every call result shares the
        // base name "call", so the guard that stops a walk from going in
        // circles called the SECOND call result of the function a repeat
        // - and the walk stopped one call short of the allocation that
        // holds the length.
        //
        // The second cell is the tables: two locals of one function can
        // share their base name, and the table had one entry for the
        // name - and the entry of a set is the TIGHTEST one, so the
        // longer of the two strings was measured with the shorter one's
        // bound and the overflow was not reported.
        assertCellGreen("c119-r425-alloca-buffer", 1);
        assertCellGreen("c119-r425-shadowed-local", 1);
    }

    @Test
    @DisplayName("the hundred-and-thirteenth edition's cells are green on both halves")
    void theHundredAndThirteenthEditionCellsAreGreen() {
        // An ALLOCATION says how many BYTES it hands out, and a wide length
        // is measured in ELEMENTS.  The tracker recorded the byte count in
        // the NARROW table, and nothing ever turned it into an element
        // count - so the wide twin of a program the narrow side measured
        // all along was silent.
        //
        // The place where the element size is known is the CAST: the
        // allocation has no type, and the cast is what gives the buffer
        // its element type.
        //
        // The second cell is the CONTROL: the same allocation, but the
        // fill is in this very function, so the length is exact.  It
        // pins that the exact length wins over the capacity - a capacity
        // that overwrote it would report a program that fits.
        assertCellGreen("c119-r426-wide-allocated-buffer", 1);
        assertCellGreen("c119-r426-wide-fill-here", 1);
    }

    @Test
    @DisplayName("the hundred-and-fourteenth edition's cells are green on both halves")
    void theHundredAndFourteenthEditionCellsAreGreen() {
        // A PRINTF writes into its first argument AT MOST the size its
        // second argument carries - so the size argument is the
        // program's own statement of how much the call is about to
        // write.  The whole family was silent: the checker only ever
        // looked at the copy families.
        //
        // The shape of the call now lives in ONE reader, because the
        // copy family carries its size in the THIRD argument and the
        // printf family in the SECOND.
        //
        // The second cell is the WIDE family: the size counts wide
        // characters, and it is measured against the destination's
        // ELEMENT count.  A reader that counted the wide size in bytes
        // would compare four hundred bytes against fifty elements and
        // report a program that fits.
        assertCellGreen("c119-r427-printf-size-over-capacity", 1);
        assertCellGreen("c119-r427-wide-printf-size-over-capacity", 1);
    }

    @Test
    @DisplayName("the hundred-and-fifth edition's cells are green on both halves")
    void theHundredAndFifthEditionCellsAreGreen() {
        // A string length is a fact about a BUFFER, and a buffer behind a
        // file-scope pointer was filled in another function - so the
        // length has to travel with the pointer.  The reader of a length
        // reads the body of one function, and the length did not travel:
        // the whole family of the corpus that hands its data over through
        // a file-scope variable was silent because of it.
        //
        // The table that answers it is a property of the PROGRAM, and it
        // is keyed by the scope key of the variable - so the two sides of
        // a file boundary meet on one key when the variable has external
        // linkage, which is the third cell.
        //
        // The second cell is the WIDE family: the length counts WIDE
        // CHARACTERS, and the copy is measured in bytes - a hundred wide
        // characters are four hundred bytes.
        assertCellGreen("c119-r428-global-length-over-capacity", 1);
        assertCellGreen("c119-r428-global-length-wide", 1);
        assertCellGreen("c119-r428-global-length-cross-file", 1);
    }

    @Test
    @DisplayName("the hundred-and-sixth edition's wide-literal cells are green on both halves")
    void theHundredAndSixthEditionCellsAreGreen() {
        // A file that defines a macro goes through the textual expander,
        // and the expander used to split the WIDE CHARACTER literal: the
        // identifier `L` and the character literal `'x'` became two
        // tokens, the reconstruct step put a space between them, and the
        // statement that carried the literal was dropped from the IR.
        //
        // The fill that establishes the length of a wide string was
        // therefore invisible, and the engine was left with the CAPACITY
        // of the buffer - so a program that fits was measured against the
        // capacity, and the good side of the corpus family was reported.
        //
        // The second cell is the CROSS-FILE family: the writer's file
        // defines the macro, the reader's file is another one, and the
        // variable has external linkage.
        //
        // The third cell is the WIDE PRINTF family: the size of a wide
        // printf is a count of ELEMENTS, and the destination's capacity is
        // read in the same unit.
        assertCellGreen("c119-r429-wide-literal-macro", 1);
        assertCellGreen("c119-r429-wide-literal-cross-file", 1);
        assertCellGreen("c119-r429-wide-printf-macro", 1);
    }

    @Test
    @DisplayName("the hundred-and-fifteenth edition's length-plus-one cells are green on both halves")
    void theHundredAndFifteenthEditionCellsAreGreen() {
        // The canonical off-by-one idiom writes the size of a copy as the
        // length of the source plus one - the extra byte is the
        // terminator.  The length of the source was a fact the engine
        // already had; the ADDITION was not, so the size of such a copy
        // was unknown and the overflow - one byte past the end of the
        // destination - was never reported.
        //
        // The second cell is the corpus' shape: the size carries the
        // sizeof multiplier and the destination is a pointer that a
        // branch merges.
        //
        // The third cell is the WIDE family: the length is a count of
        // wide characters and the size is a count of BYTES, so the
        // element size is what turns one into the other.
        assertCellGreen("c119-r430-strlen-plus-one", 1);
        assertCellGreen("c119-r430-strlen-plus-one-merged", 1);
        assertCellGreen("c119-r430-wcslen-plus-one", 1);
    }

    @Test
    @DisplayName("the hundred-and-sixteenth edition's file-scope capacity cells are green on both halves")
    void theHundredAndSixteenthEditionCellsAreGreen() {
        // The reader of a capacity reads the body of ONE function, so a
        // destination that was allocated in ANOTHER function had no size
        // where the copy happens - and the copy was measured against
        // nothing.  The capacity has to travel with the pointer.
        //
        // The second cell is the same shape with EXTERNAL linkage: one
        // object for the whole program, not one per translation unit.
        //
        // The third cell is a copy that states its size: the capacity
        // travels for that one as well.
        assertCellGreen("c119-r431-file-scope-capacity", 1);
        assertCellGreen("c119-r431-file-scope-capacity-external", 1);
        assertCellGreen("c119-r431-file-scope-capacity-explicit", 1);
    }

    @Test
    @DisplayName("the hundred-and-seventeenth edition's formal-capacity cells are green on both halves")
    void theHundredAndSeventeenthEditionCellsAreGreen() {
        // The statement a callee makes about its own formal parameters
        // stops at the callee: a helper that forwards its parameter to
        // another helper says nothing about it, so the caller cannot tell
        // that the buffer it hands over is too small.
        //
        // The second cell is the same shape with TWO helpers in between:
        // the chain has to be solved to its end.
        //
        // The third cell is one helper with two call sites and two
        // different buffers: the verdict is made per call site, so
        // exactly one of them is a finding.
        assertCellGreen("c119-r432-formal-capacity", 1);
        assertCellGreen("c119-r432-formal-capacity-chain", 1);
        assertCellGreen("c119-r432-formal-capacity-domains", 1);
    }

    @Test
    @DisplayName("the hundred-and-eighteenth edition's wide-length cells are green on both halves")
    void theHundredAndEighteenthEditionCellsAreGreen() {
        // The value of a string literal is its SOURCE TEXT: for a wide
        // literal the whole spelling ("L\"...\""), so the length the
        // reader derives from it is the length of the TEXT and not the
        // length of the STRING.  The TYPE of the literal is the array of
        // its characters, and it says both how long the string is and how
        // wide it is.
        //
        // The first cell is the WIDE pointer travelling through one
        // helper: the statement of the callee counts ELEMENTS and the
        // capacity of the buffer counts BYTES, so the two have to meet.
        //
        // The second cell is the wide copy in one function, and the third
        // is the wide literal with an ESCAPE - the length of the content,
        // not the length of the text.
        assertCellGreen("c119-r433-wide-chain", 1);
        assertCellGreen("c119-r433-wide-length", 1);
        assertCellGreen("c119-r433-wide-escape", 1);
        assertCellGreen("c119-r433-wide-alloca", 1);
    }

    @Test
    @DisplayName("the hundred-and-nineteenth edition's symbolic-size cells are green on both halves")
    void theHundredAndNineteenthEditionCellsAreGreen() {
        // The corpus writes the size of its copies as the LENGTH of the
        // source, with or without the terminator:
        //   memcpy(dst, src, (strlen(src) + 1) * sizeof(char));
        // The length is a fact the program has - the string bound tracker
        // holds it - so the size is known too, as an upper bound.  The
        // side that makes the statement about a formal parameter used to
        // ask only the constant facts, and a length is not a constant: the
        // helper said nothing and the caller had nothing to compare.
        //
        // The first cell is the copy of bytes, the second the bounded
        // copy, and the third and the fourth the WIDE shapes: there the
        // length counts ELEMENTS and the capacity of the buffer counts
        // BYTES.
        assertCellGreen("c119-r434-symbolic-memcpy", 1);
        assertCellGreen("c119-r434-symbolic-strncpy", 1);
        assertCellGreen("c119-r434-symbolic-wide-memcpy", 1);
        assertCellGreen("c119-r434-symbolic-wide-strncpy", 1);
    }

    @Test
    @DisplayName("the hundred-and-twentieth edition's underwrite cells are green on both halves")
    void theHundredAndTwentiethEditionCellsAreGreen() {
        // The corpus moves the pointer BEFORE the buffer it came from:
        //   data = dataBuffer - 8;
        // The pointer then names a region that is eight bytes SHORTER than
        // the allocation, and the helper writes into that region.  The
        // copy at the call site has known the offset since R49/R367; the
        // copy inside a helper did not - the caller compared the write
        // with the size of the ALLOCATION, and the family was silent.
        //
        // The first cell is the copy of bytes, the second the copy of a
        // string (whose size is the length of its source), the third the
        // buffer that comes from the stack allocator, and the fourth the
        // pointer that travels through two helpers.
        assertCellGreen("c119-r435-underwrite-memcpy", 1);
        assertCellGreen("c119-r435-underwrite-strcpy", 1);
        assertCellGreen("c119-r435-underwrite-alloca", 1);
        assertCellGreen("c119-r435-underwrite-chain", 1);
    }

    @Test
    @DisplayName("the hundred-and-twenty-first edition's returned-buffer cells are green on both halves")
    void theHundredAndTwentyFirstEditionCellsAreGreen() {
        // A buffer can come BACK through a return value instead of being
        // handed over as an argument:
        //   static char *pick(void) { char buf[8]; return buf; }
        //   char *p = pick(); p[16] = 1;
        // The reader of a capacity reads the body of ONE function, so the
        // size of the buffer that was made in another function did not
        // travel, and the write past its end was measured against nothing.
        //
        // The first cell is the returned buffer indexed past its end, the
        // second the buffer that comes back through TWO return values, and
        // the third the returned buffer that comes from the heap.
        assertCellGreen("c121-r436-return-buffer-index", 1);
        assertCellGreen("c121-r436-return-buffer-chain", 1);
        assertCellGreen("c121-r436-return-buffer-heap", 1);
    }

    @Test
    @DisplayName("the hundred-and-twenty-second edition's cast cells are green on both halves")
    void theHundredAndTwentySecondEditionCellsAreGreen() {
        // A cast does not make a new object: `cast_0 = (wchar*) call_0`
        // names the same memory as `call_0`.  The summary reads the SIZE
        // of the region through the cast - the number was right - but its
        // UNIT was read by name, and the cast variable is not in that
        // table, so the unit came back UNKNOWN.  A size whose unit is not
        // known counts ELEMENTS, and a byte count was multiplied by the
        // element size.  A wide buffer was four times too large, and the
        // copy that overflowed it went unreported.
        //
        // The first cell is the wide buffer taken from the stack
        // allocator, the second the same from the heap, and the third the
        // narrow shape - which the round does NOT change, because a narrow
        // element is one byte and the two readings are the same number.
        assertCellGreen("c121-r437-cast-wide-alloca", 1);
        assertCellGreen("c121-r437-cast-wide-malloc", 1);
        assertCellGreen("c121-r437-cast-narrow-alloca", 1);
    }

    @Test
    @DisplayName("the hundred-and-twenty-third edition's free cells are green on both halves")
    void theHundredAndTwentyThirdEditionCellsAreGreen() {
        // R269's summary of "which parameters does this callee free"
        // was ONE FRAME deep: it scanned the callee's own body for a
        // `Free` instruction or a `free(...)` call.  A chain like
        // `caller -> release -> drop -> free` therefore produced an
        // EMPTY summary for `release`, and the caller's use of the
        // pointer after `release(p)` was never a use after free.
        //
        // The summary is now the fixed point of "frees it itself" and
        // "hands a parameter to a function that frees that parameter",
        // and the hand-over is matched BY POSITION.
        //
        // The first cell is the free two frames deep, the second the
        // free three frames deep - the closure is a fixed point, not a
        // two-hop shortcut - and the third the free that travels
        // through the SECOND argument position.
        assertCellGreen("c416-r438-two-frames", 1);
        assertCellGreen("c416-r438-three-frames", 1);
        assertCellGreen("c416-r438-second-position", 1);
    }

    @Test
    @DisplayName("the hundred-and-twenty-fourth edition's return cells are green on both halves")
    void theHundredAndTwentyFourthEditionCellsAreGreen() {
        // A function that frees a pointer and then returns it hands the
        // caller a pointer that no longer names live memory.  The
        // release happened INSIDE the callee, so the call graph is the
        // only place that knows it - and the caller's use of the value
        // is a use after free.
        //
        // The first cell binds the result to a variable and uses it, the
        // second passes it through a cast on the way (a cast does not
        // make a new object - R437), and the third uses the result
        // directly, without a variable of its own.
        assertCellGreen("c416-r439-freed-return", 1);
        assertCellGreen("c416-r439-freed-return-cast", 1);
        assertCellGreen("c416-r439-freed-return-direct", 1);
    }

    @Test
    @DisplayName("the hundred-and-twenty-fifth edition's address cells are green on both halves")
    void theHundredAndTwentyFifthEditionCellsAreGreen() {
        // A use of a released block does not have to name the pointer.
        // The address of a place INSIDE the block - `&data[0]`,
        // `&data->field` - is a use of the block too, and the operand
        // the IR carries for it is the address, not the pointer.  The
        // checker read the variable operands only, so every flow that
        // hands an element to a sink was silent.
        //
        // The first cell is the address of an element, the second the
        // address of a field - and its quiet half is the address of the
        // pointer's OWN slot, which is not a place inside the block and
        // survives the release.  The third cell is the address carried
        // by a variable, and its quiet half gives the pointer a new
        // value after the release.
        assertCellGreen("c416-r440-address-element", 1);
        assertCellGreen("c416-r440-address-field", 1);
        assertCellGreen("c416-r440-address-carried", 1);
    }

    @Test
    @DisplayName("the hundred-and-twenty-sixth edition's slot cells are green on both halves")
    void theHundredAndTwentySixthEditionCellsAreGreen() {
        // A caller that hands over the ADDRESS of its own pointer
        // variable hands over a SLOT, not the pointer, and the callee
        // reads the pointer out of that slot.  The slot survives the
        // release of the block it named, so the hand-over on its own is
        // not a defect - the defect is the USE of what the slot holds,
        // and the use happens in the callee.
        //
        // The first cell is the hand-over across two files, the second
        // one's quiet half is a callee that reads the slot and stops
        // there, and the third is the same hand-over with a void * in
        // between.
        assertCellGreen("c416-r441-slot-handover", 1);
        assertCellGreen("c416-r441-slot-unused", 1);
        assertCellGreen("c416-r441-slot-void", 1);
    }

    @Test
    @DisplayName("the hundred-and-twenty-seventh edition's address cells are green on both halves")
    void theHundredAndTwentySeventhEditionCellsAreGreen() {
        // The use a callee makes of the pointer it reads out of the
        // slot need not be the pointer VALUE: it can be an ADDRESS of a
        // place inside the block.  `useStruct(&d[0])` hands the callee
        // a pointer into the block and touches it just as much as
        // passing the pointer does.
        //
        // The first cell is the address of an element, and its quiet
        // half is the address of the pointer's OWN slot - not a place
        // inside the block, and it survives the release.  The second
        // cell is the address of a field, and the third one is the
        // read-out value copied into another variable; its quiet half
        // gives that variable a NEW value, so the address no longer
        // reaches the value that was read out.
        assertCellGreen("c416-r442-address-element", 1);
        assertCellGreen("c416-r442-address-field", 1);
        assertCellGreen("c416-r442-address-copy", 1);
        assertCellGreen("c416-r442-address-carried", 1);
    }

    @Test
    @DisplayName("the hundred-and-twenty-eighth edition's reference cells are green on both halves")
    void theHundredAndTwentyEighthEditionCellsAreGreen() {
        // A buffer can come back through a C++ REFERENCE parameter, and
        // then the capacity has to travel with it: the reference is the
        // caller's own variable, so after the call the caller holds the
        // buffer the callee made - and the write past its end happens in
        // the CALLER.
        //
        // The first cell's callee makes the buffer with malloc, the
        // second with new[] (the corpus's own shape), and the third sits
        // in another translation unit, so the capacity has to cross the
        // file boundary.  Each quiet half is the twin that fits.
        assertCellGreen("c121-r443-reference-malloc", 1);
        assertCellGreen("c121-r443-reference-new", 1);
        assertCellGreen("c121-r443-reference-crossfile", 1);
    }

    @Test
    @DisplayName("the hundred-and-twenty-ninth edition's pointer-to-pointer cells are green on both halves")
    void theHundredAndTwentyNinthEditionCellsAreGreen() {
        // The caller can hand the callee the ADDRESS of one of its
        // pointers, and the callee writes into the buffer that pointer
        // names.  The write lands one dereference BELOW the parameter's
        // pointee, so the two sides of the call have to name the same
        // place: the callee says "I write eleven bytes into the buffer
        // behind my parameter", the caller says "the buffer my pointer
        // names holds ten bytes".
        //
        // The first cell is the corpus's own shape, the second puts the
        // callee in another translation unit, and the third counts the
        // buffer in BYTES: fifty ints are two hundred bytes.
        assertCellGreen("c122-r444-pointer-to-pointer", 1);
        assertCellGreen("c122-r444-pointer-to-pointer-crossfile", 1);
        assertCellGreen("c122-r444-pointer-to-pointer-int", 1);
    }

    @Test
    @DisplayName("the hundred-and-thirtieth edition's cast cells are green on both halves")
    void theHundredAndThirtiethEditionCellsAreGreen() {
        // A cast does not make a new object: in
        //   char *data = (char *)malloc(10);
        // the variable names the same memory as the allocation.  The
        // summary of buffer sizes used to stop at the cast - its tables
        // are keyed by the bare name, and the cast's own name is not in
        // them - so the variable the cast defines had NO size.
        //
        // That shows exactly where the size has to travel BY NAME: the
        // caller hands the callee the ADDRESS of one of its pointers, and
        // an address carries a name and nothing else.  So the caller
        // could not say how big its own buffer was, and the write the
        // callee makes through that pointer went unreported.
        //
        // The first cell is the corpus's own shape, the second counts the
        // buffer in BYTES (ten ints are forty bytes), and the third puts
        // the callee in another translation unit.
        assertCellGreen("c122-r445-cast-in-the-name-table", 1);
        assertCellGreen("c122-r445-cast-int-elements", 1);
        assertCellGreen("c122-r445-cast-crossfile", 1);
    }

    @Test
    @DisplayName("the hundred-and-thirty-first edition's reference-binding cells are green on both halves")
    void theHundredAndThirtyFirstEditionCellsAreGreen() {
        // A C++ reference binding binds a second NAME to the storage of a
        // local variable, so the load through the reference reads that
        // variable's cell - and the cell of a plain local variable holds
        // the variable's OWN value.  The cell model collected only stores
        // THROUGH a pointer, so the cell of a local variable came out
        // empty: the value that flowed through the reference was lost, the
        // buffer it points at had no size, and the copy that overflowed it
        // went unreported.
        //
        // The first cell is the corpus's own shape, the second gives the
        // variable a buffer TWICE - it holds ONE value, so the LAST
        // assignment is the one that counts - and the third has the inner
        // declaration that SHADOWS the outer variable: that is a DIFFERENT
        // variable that carries the same source name, and its value must
        // not be read as the outer variable's.
        assertCellGreen("c122-r446-reference-binding", 1);
        assertCellGreen("c122-r446-reference-binding-last-assignment", 1);
        assertCellGreen("c122-r446-reference-binding-shadow", 1);
    }

    @Test
    @DisplayName("the hundred-and-thirty-second edition's storage-duration cells are green on both halves")
    void theHundredAndThirtySecondEditionCellsAreGreen() {
        // A local that the function never gives a value is read before it is
        // written.  The call-argument pattern used to ask "is the argument
        // pointer-like?", and that proxy was wrong in both directions: a
        // SCALAR local is not pointer-like, so the whole Juliet CWE-457
        // int / long / int64_t / double family was silent - and a file-scope
        // pointer IS pointer-like, so it was reported although a file-scope
        // object is zero-initialised and reading it is defined behaviour.
        //
        // The discriminator is the storage duration the front end records
        // for the declaration: only an AUTOMATIC local can be
        // uninitialised.
        //
        // The fourth cell is the CROSS-FUNCTION half of the round: a
        // callee that writes THROUGH a reference parameter writes the
        // caller's object, so the value the caller reads afterwards is
        // the callee's business.
        assertCellGreen("c457-r447-scalar-local", 1);
        assertCellGreen("c457-r447-file-scope-object", 1);
        assertCellGreen("c457-r447-static-local", 1);
        assertCellGreen("c457-r447-reference-write", 2);
    }

    @Test
    @DisplayName("the hundred-and-thirty-third edition's value-and-storage cells are green on both halves")
    void theHundredAndThirtyThirdEditionCellsAreGreen() {
        // The value a local holds and the storage behind a pointer are two
        // things, and the checker was answering both with one mechanism.
        //
        // The first cell is the CALLER'S OBJECT: the callee reads the
        // caller's object through a pointer parameter, so the caller's
        // state decides - the two halves are the same program with the
        // caller initialising the object or not.
        //
        // The second cell is ONE LOCAL, TWO QUESTIONS: read as a value it
        // is defined (a call's result), read THROUGH it the storage behind
        // it is not initialised.
        assertCellGreen("c457-r448-caller-object", 1);
        assertCellGreen("c457-r448-value-and-storage", 1);
    }

    @Test
    @DisplayName("the hundred-and-thirty-fourth edition's aggregate-slot cells are green on both halves")
    void theHundredAndThirtyFourthEditionCellsAreGreen() {
        // A SLOT exists from the first instruction; its CONTENTS do not.
        // An aggregate local lowers to a stack slot, and the old rule
        // took the Alloca as evidence that the variable was initialised -
        // so the member read was never questioned.
        //
        // The first cell is the C shape (a struct local), the second the
        // C++ shape (a class object).
        assertCellGreen("c457-r449-aggregate-slot", 1);
        assertCellGreen("c457-r449-class-slot", 1);
    }

    @Test
    @DisplayName("the hundred-and-thirty-fifth edition's reference-write cells are green on both halves")
    void theHundredAndThirtyFifthEditionCellsAreGreen() {
        // The caller hands its object over; the CALLEE decides what
        // happens to the content.  The two halves differ only in the
        // callee - the caller's own body is byte for byte the same.
        assertCellGreen("c457-r449-reference-write", 1);
    }

    @Test
    @DisplayName("the hundred-and-thirty-sixth edition's array-slot cells are green on both halves")
    void theHundredAndThirtySixthEditionCellsAreGreen() {
        // An ARRAY SLOT exists from the first instruction; its STORAGE
        // does not.  The value that comes out of `*(gep(arr, i))` lives
        // in the slot's storage, and the storage holds nothing until
        // something stores into it.
        //
        // The first cell is the scalar shape, the second the shape the
        // corpus uses (the address copied into a pointer), the third the
        // aggregate one - which was already green before the round and
        // pins that the new mechanism does not report it twice.
        assertCellGreen("c457-r450-array-slot", 1);
        assertCellGreen("c457-r450-array-through-pointer", 1);
        assertCellGreen("c457-r450-struct-array-slot", 1);
    }

    @Test
    @DisplayName("the hundred-and-thirty-seventh edition's heap cells are green on both halves")
    void theHundredAndThirtySeventhEditionCellsAreGreen() {
        // A HEAP BLOCK is an object with its own storage, and that
        // storage holds nothing until something stores into it.  The
        // block was allocated and read, and nothing ever wrote into it.
        assertCellGreen("c457-r451-heap-slot", 1);
    }

    @Test
    @DisplayName("the hundred-and-thirty-eighth edition's missing-bound cells are green on both halves")
    void theHundredAndThirtyEighthEditionCellsAreGreen() {
        // A bound that is NOT THERE is "no bound", not a value to be
        // unboxed.  The reader that answers "is this index inside the
        // array?" combines two fact sets with "the tighter bound wins",
        // and a fact set bounds the index from ONE side at a time - so
        // the missing end has to stay missing.
        //
        // The combination ran through a conditional expression over a
        // boxed and an unboxed number, so the missing end was unboxed -
        // and unboxing a missing bound throws instead of answering "no
        // bound".  The engine caught the throw, the whole function was
        // dropped, and the buffer error on that function went with it.
        assertCellGreen("c119-r452-missing-bound", 1);
    }

    @Test
    @DisplayName("the hundred-and-thirty-ninth edition's partial-initialisation cells are green on both halves")
    void theHundredAndThirtyNinthEditionCellsAreGreen() {
        // A write covers a RANGE of an object's elements, not the whole
        // object: the first half written and the whole length read is a
        // read of elements nobody wrote.
        assertCellGreen("c457-r453-partial-init", 1);
        assertCellGreen("c457-r453-heap-partial-init", 1);
    }

    @Test
    @DisplayName("the hundred-and-fortieth edition's field-level partial-initialisation cells are green on both halves")
    void theHundredAndFortiethEditionCellsAreGreen() {
        // A field is written on an ELEMENT, not on an object: the first
        // half of the elements written and the whole length read is a
        // read of a field nobody wrote on those elements.
        assertCellGreen("c457-r454-struct-partial-init", 1);
        assertCellGreen("c457-r454-struct-heap-partial-init", 1);
    }

    @Test
    @DisplayName("the hundred-and-forty-first edition's stack-allocator cells are green on both halves")
    void theHundredAndFortyFirstEditionCellsAreGreen() {
        // The stack allocator is an allocation: its result is a defined
        // pointer, and the block behind it is uninitialised storage.  So
        // the first half of the elements written and the whole length read
        // is a read of elements nobody wrote.
        assertCellGreen("c457-r455-alloca-partial-init", 1);
        assertCellGreen("c457-r455-alloca-macro-partial-init", 1);
        assertCellGreen("c457-r455-alloca-no-init", 1);
    }

    @Test
    @DisplayName("the hundred-and-forty-second edition's C++ new cells are green on both halves")
    void theHundredAndFortySecondEditionCellsAreGreen() {
        // The C++ `new` is an allocation: its result is a defined pointer,
        // and the block behind it is uninitialised storage - so the first
        // half of the elements written and the whole length read is a read
        // of elements nobody wrote.  The block that is never written is
        // reported too, but the finding that names it is the one that says
        // the CONTENT is uninitialised, not the one that says the ADDRESS
        // is: the address a `new` hands back is defined.
        assertCellGreen("c457-r456-new-partial-init", 1);
        assertCellGreen("c457-r456-new-no-init", 1);
    }

    @Test
    @DisplayName("the sixty-eighth edition's class cells are green on both halves")
    void theSixtyEighthEditionCellsAreGreen() {
        // A class whose constructor releases one of its members
        // and whose destructor releases the same member releases
        // that block twice: the object is built once and
        // destroyed once.
        //
        // The member is a member because the CLASS says so - the
        // field names and the field types come from the class's
        // own type.  The type of the variable the destructor
        // releases is no help, so the pointer test is made on
        // the class's field type.
        for (String cell : List.of("c415-r381-constructor-destructor",
                "c415-r381-heap-object",
                "c415-r381-delete-member",
                "c415-r381-other-member",
                "c415-r381-declared-elsewhere")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the sixty-seventh edition's place cells are green on both halves")
    void theSixtySeventhEditionCellsAreGreen() {
        // The caller puts the block into a PLACE - an element of
        // an array, a member of a struct - and hands the container
        // over; the callee reads the place out and releases it.
        // The two sides of the call agree on the PLACE, and the
        // caller's own store says what the place holds - so the
        // release is the caller's own variable.
        //
        // The first cell pins the TWIN: the caller puts another
        // block into the element, and the callee releases that
        // one - the caller's own release is not a second release.
        for (String cell : List.of("c415-r380-array-element",
                "c415-r380-struct-member",
                "c415-r380-cross-file",
                "c415-r380-second-parameter")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the null rule's line of the matrix keeps its cells")
    void theNullLineKeepsItsCells() {
        Set<String> actual = new TreeSet<>();
        for (MiniCase c : matrixCases()) {
            if ("CWE-476".equals(c.rule())) {
                actual.add(cellId(c.id()));
            }
        }
        Set<String> expected = new TreeSet<>(NULL_LINE);
        assertEquals(expected, actual,
                "the null rule's line of the matrix changed; the change has to be "
                        + "written down on purpose");
    }

    @Test
    @DisplayName("the load cells of the sixth edition are green on both halves")
    void theLoadCellsAreGreen() {
        for (String cell : List.of("c476-r319-member-load",
                "c476-r319-element-load",
                "c476-r319-slot-load")) {
            assertVerdict(cell + "-report", MiniCase.Verdict.AS_EXPECTED, 1);
            assertVerdict(cell + "-quiet", MiniCase.Verdict.AS_EXPECTED, 0);
            assertEngine(cell + "-report", 1);
            assertEngine(cell + "-quiet", 0);
        }
    }

    @Test
    @DisplayName("the points-to cell of the fifth edition is green")
    void thePointsToCellIsGreen() {
        assertVerdict("c476-r318-points-to-report", MiniCase.Verdict.AS_EXPECTED, 1);
        assertVerdict("c476-r318-points-to-quiet", MiniCase.Verdict.AS_EXPECTED, 0);
        assertEngine("c476-r318-points-to-report", 1);
        assertEngine("c476-r318-points-to-quiet", 0);
    }

    @Test
    @DisplayName("the cross-file cell of the fifth edition is green")
    void theCrossFileCellIsGreen() {
        assertVerdict("c476-r318-cross-file-report", MiniCase.Verdict.AS_EXPECTED, 1);
        // R320: the cell used to be the matrix's one known false positive
        // - a file-scope pointer initialised with the address of an
        // object was reported as maybe-null.  The initializer's address
        // is a constant value now, so the cell is green.
        assertVerdict("c476-r318-cross-file-quiet", MiniCase.Verdict.AS_EXPECTED, 0);
        assertEngine("c476-r318-cross-file-report", 1);
        assertEngine("c476-r318-cross-file-quiet", 0);
    }

    @Test
    @DisplayName("the initializer cells of the seventh edition are green on both halves")
    void theInitializerCellsAreGreen() {
        for (String cell : List.of("c476-r320-global-init",
                "c476-r320-global-assigned-null")) {
            assertVerdict(cell + "-report", MiniCase.Verdict.AS_EXPECTED, 1);
            assertVerdict(cell + "-quiet", MiniCase.Verdict.AS_EXPECTED, 0);
            assertEngine(cell + "-report", 1);
            assertEngine(cell + "-quiet", 0);
        }
    }

    @Test
    @DisplayName("the eighth edition's cells are green on both halves")
    void theEighthEditionCellsAreGreen() {
        for (String cell : List.of("c476-r321-array-decay",
                "c476-r321-string-literal",
                "c476-r321-null-literal-argument")) {
            assertVerdict(cell + "-report", MiniCase.Verdict.AS_EXPECTED, 1);
            assertVerdict(cell + "-quiet", MiniCase.Verdict.AS_EXPECTED, 0);
            assertEngine(cell + "-report", 1);
            assertEngine(cell + "-quiet", 0);
        }
    }

    @Test
    @DisplayName("the ninth edition's cells are green on both halves")
    void theNinthEditionCellsAreGreen() {
        // R323: the slot cell joins them - it was the matrix's only
        // debt, and the tenth edition paid it.
        for (String cell : List.of("c476-r322-indirect-null",
                "c476-r322-indirect-global",
                "c476-r322-slot-non-null")) {
            assertVerdict(cell + "-report", MiniCase.Verdict.AS_EXPECTED, 1);
            assertVerdict(cell + "-quiet", MiniCase.Verdict.AS_EXPECTED, 0);
            assertEngine(cell + "-report", 1);
            assertEngine(cell + "-quiet", 0);
        }
    }

    @Test
    @DisplayName("the tenth edition's slot cells are green on both halves")
    void theTenthEditionCellsAreGreen() {
        for (String cell : List.of("c476-r323-slot-content",
                "c476-r323-slot-cross-file",
                "c476-r323-slot-chain")) {
            assertVerdict(cell + "-report", MiniCase.Verdict.AS_EXPECTED, 1);
            assertVerdict(cell + "-quiet", MiniCase.Verdict.AS_EXPECTED, 0);
            assertEngine(cell + "-report", 1);
            assertEngine(cell + "-quiet", 0);
        }
    }

    @Test
    @DisplayName("the eleventh edition's copy cells are green on both halves")
    void theEleventhEditionCellsAreGreen() {
        for (String cell : List.of("c78-r324-copy-loop",
                "c78-r324-copy-const",
                "c78-r324-copy-xfile")) {
            assertVerdict(cell + "-report", MiniCase.Verdict.AS_EXPECTED, 1);
            assertVerdict(cell + "-quiet", MiniCase.Verdict.AS_EXPECTED, 0);
            assertEngine(cell + "-report", 1);
            assertEngine(cell + "-quiet", 0);
        }
    }

    @Test
    @DisplayName("the eleventh edition's debts are written down as they are")
    void theEleventhEditionDebtsAreWrittenDown() {
        // The buffer the sink reads.  The reporting half hands the
        // dirty buffer to the sink; the quiet half overwrites it
        // first, so the program is correct - and the whole-array taint
        // has no element granularity, so the engine reports it anyway.
        assertVerdict("c78-r324-sink-buffer-report",
                MiniCase.Verdict.AS_EXPECTED, 1);
        assertEngine("c78-r324-sink-buffer-report", 1);
        assertVerdict("c78-r324-sink-buffer-quiet",
                MiniCase.Verdict.KNOWN_FALSE_POSITIVE, 1);
        assertEngine("c78-r324-sink-buffer-quiet", 1);
        // The copy one hop further down the chain: the caller's taint
        // is a fact about the WHOLE object, the middle unit's summary
        // names an ELEMENT of it, and the two do not meet.
        assertVerdict("c78-r324-three-units-report",
                MiniCase.Verdict.KNOWN_GAP, 0);
        assertEngine("c78-r324-three-units-report", 0);
        assertVerdict("c78-r324-three-units-quiet",
                MiniCase.Verdict.AS_EXPECTED, 0);
        assertEngine("c78-r324-three-units-quiet", 0);
    }

    @Test
    @DisplayName("the twelfth edition's merge cells are green on both halves")
    void theTwelfthEditionCellsAreGreen() {
        for (String cell : List.of("c78-r325-merge-switch",
                "c78-r325-merge-if-else",
                "c78-r325-merge-if-only",
                "c78-r325-merge-param",
                "c78-r325-merge-loop")) {
            assertVerdict(cell + "-report", MiniCase.Verdict.AS_EXPECTED, 1);
            assertVerdict(cell + "-quiet", MiniCase.Verdict.AS_EXPECTED, 0);
            assertEngine(cell + "-report", 1);
            assertEngine(cell + "-quiet", 0);
        }
    }

    @Test
    @DisplayName("the thirteenth edition's null-check cells are green on both halves")
    void theThirteenthEditionCellsAreGreen() {
        for (String cell : List.of("c476-r326-guard-null",
                "c476-r326-guard-zero",
                "c476-r326-guard-and",
                "c476-r326-rebind",
                "c476-r326-guard-copy")) {
            assertVerdict(cell + "-report", MiniCase.Verdict.AS_EXPECTED, 1);
            assertVerdict(cell + "-quiet", MiniCase.Verdict.AS_EXPECTED, 0);
            assertEngine(cell + "-report", 1);
            assertEngine(cell + "-quiet", 0);
        }
        // R327 PAYS this debt: the null pointer that goes into a call
        // which dereferences it is the shape the catalogue knows, so the
        // engine sees it now.
        assertVerdict("c476-r326-call-arg-report", MiniCase.Verdict.AS_EXPECTED, 1);
        assertVerdict("c476-r326-call-arg-quiet", MiniCase.Verdict.AS_EXPECTED, 0);
        assertEngine("c476-r326-call-arg-report", 1);
        assertEngine("c476-r326-call-arg-quiet", 0);
    }

    @Test
    @DisplayName("the fourteenth edition's call cells are green on both halves")
    void theFourteenthEditionCellsAreGreen() {
        for (String cell : List.of("c476-r327-call-strcpy",
                "c476-r327-call-memcpy-dst",
                "c476-r327-call-memcpy-src",
                "c476-r327-call-strlen",
                "c476-r327-call-free")) {
            assertVerdict(cell + "-report", MiniCase.Verdict.AS_EXPECTED, 1);
            assertVerdict(cell + "-quiet", MiniCase.Verdict.AS_EXPECTED, 0);
            assertEngine(cell + "-report", 1);
            assertEngine(cell + "-quiet", 0);
        }
        // R328 PAYS this debt: the call site reads the argument's
        // VALUE, so the null constant reaches it.
        assertVerdict("c476-r327-call-const-null-report",
                MiniCase.Verdict.AS_EXPECTED, 1);
        assertVerdict("c476-r327-call-const-null-quiet",
                MiniCase.Verdict.AS_EXPECTED, 0);
        assertEngine("c476-r327-call-const-null-report", 1);
        assertEngine("c476-r327-call-const-null-quiet", 0);
        // And this one: the caller's guard reaches the callee's
        // parameter, and the defect is reported ONCE - by the caller,
        // which owns the fact.
        assertVerdict("c476-r327-user-fn-double-report",
                MiniCase.Verdict.AS_EXPECTED, 1);
        assertVerdict("c476-r327-user-fn-double-quiet",
                MiniCase.Verdict.AS_EXPECTED, 0);
        assertEngine("c476-r327-user-fn-double-report", 1);
        assertEngine("c476-r327-user-fn-double-quiet", 0);
    }

    @Test
    @DisplayName("the fifteenth edition's boundary cells are green on both halves")
    void theFifteenthEditionCellsAreGreen() {
        for (String cell : List.of("c476-r328-const-null",
                "c476-r328-const-null-cast",
                "c476-r328-user-fn-null",
                "c476-r328-callee-guard",
                "c476-r328-two-callers",
                "c690-r328-null-return")) {
            assertVerdict(cell + "-report", MiniCase.Verdict.AS_EXPECTED, 1);
            assertVerdict(cell + "-quiet", MiniCase.Verdict.AS_EXPECTED, 0);
            assertEngine(cell + "-report", 1);
            assertEngine(cell + "-quiet", 0);
        }
    }

    @Test
    @DisplayName("the sixteenth edition's check cells are green on both halves")
    void theSixteenthEditionCellsAreGreen() {
        for (String cell : List.of("c476-r329-null-macro-guard",
                "c476-r329-bitwise-and",
                "c476-r329-null-macro-swapped",
                "c476-r329-null-zero-spelling")) {
            assertVerdict(cell + "-report", MiniCase.Verdict.AS_EXPECTED, 1);
            assertVerdict(cell + "-quiet", MiniCase.Verdict.AS_EXPECTED, 0);
            assertEngine(cell + "-report", 1);
            assertEngine(cell + "-quiet", 0);
        }
    }

    @Test
    @DisplayName("the seventeenth edition's sizeof cells are green on both halves")
    void theSeventeenthEditionCellsAreGreen() {
        for (String cell : List.of("c467-r330-sizeof-pointer-alloc",
                "c467-r330-calloc-sizeof-pointer",
                "c467-r330-copy-sizeof-pointer",
                "c467-r330-literal-alloc")) {
            assertVerdict(cell + "-report", MiniCase.Verdict.AS_EXPECTED, 1);
            assertVerdict(cell + "-quiet", MiniCase.Verdict.AS_EXPECTED, 0);
            assertEngine(cell + "-report", 1);
            assertEngine(cell + "-quiet", 0);
        }
    }

    @Test
    @DisplayName("the eighteenth edition's copy cells are green on both halves")
    void theEighteenthEditionCellsAreGreen() {
        for (String cell : List.of("c467-r331-copy-pointer",
                "c467-r331-copy-int-data",
                "c467-r331-memset-data",
                "c467-r331-alloc-data")) {
            assertVerdict(cell + "-report", MiniCase.Verdict.AS_EXPECTED, 1);
            assertVerdict(cell + "-quiet", MiniCase.Verdict.AS_EXPECTED, 0);
            assertEngine(cell + "-report", 1);
            assertEngine(cell + "-quiet", 0);
        }
    }

    @Test
    @DisplayName("the nineteenth edition's guard cells are green on both halves")
    void theNineteenthEditionCellsAreGreen() {
        for (String cell : List.of("c476-r332-null-side",
                "c476-r332-constant-left",
                "c476-r332-read-before-check",
                "c476-r332-other-pointer")) {
            assertVerdict(cell + "-report", MiniCase.Verdict.AS_EXPECTED, 1);
            assertVerdict(cell + "-quiet", MiniCase.Verdict.AS_EXPECTED, 0);
            assertEngine(cell + "-report", 1);
            assertEngine(cell + "-quiet", 0);
        }
    }

    @Test
    @DisplayName("the twentieth edition's place cells are green on both halves")
    void theTwentiethEditionCellsAreGreen() {
        // The count of the reporting half is the cell's own: an element
        // read is reported at the step AND at the load, so the count is
        // two there and one where the step is not an instruction of its
        // own.
        assertCellGreen("c476-r333-guarded-element", 2);
        assertCellGreen("c476-r333-guarded-offset", 1);
        assertCellGreen("c476-r333-element-of-object", 1);
        assertCellGreen("c476-r333-null-side-element", 2);
    }

    @Test
    @DisplayName("the twenty-first edition's wide cells are green on both halves")
    void theTwentyFirstEditionCellsAreGreen() {
        for (String cell : List.of("c476-r334-wide-guarded-element",
                "c476-r334-wide-guarded-malloc",
                "c476-r334-wide-null-side-element")) {
            assertCellGreen(cell, 1);
        }
        // R335 PAYS this debt: the wide checker now sees the pointer
        // arithmetic form - `*(data + 1)` lowers to a BinaryOp, and the
        // checker resolves the base of the address for both shapes.
        assertCellGreen("c476-r334-wide-arithmetic", 1);
    }

    @Test
    @DisplayName("the twenty-second edition's arithmetic cells are green on both halves")
    void theTwentySecondEditionCellsAreGreen() {
        for (String cell : List.of("c476-r335-wide-arithmetic",
                "c476-r335-wide-arithmetic-alloc",
                "c476-r335-wide-arithmetic-store")) {
            assertCellGreen(cell, 1);
        }
        // Both forms in one function are two dereferences.
        assertCellGreen("c476-r335-wide-mixed-forms", 2);
    }

    @Test
    @DisplayName("the twenty-third edition's copy cells are green on both halves")
    void theTwentyThirdEditionCellsAreGreen() {
        // The copy writes more than the destination can hold: the size
        // of the WHOLE object into a field of it, and more than the
        // allocation holds.
        for (String cell : List.of("c121-r336-copy-into-field",
                "c121-r336-copy-into-array",
                "c122-r336-copy-into-heap",
                "c122-r336-copy-into-heap-field")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the twenty-fourth edition's strcpy cells are green on both halves")
    void theTwentyFourthEditionCellsAreGreen() {
        // The copy writes more than the destination can hold: the
        // LENGTH of the source's string against the CAPACITY of the
        // destination.
        for (String cell : List.of("c122-r337-strcpy-longer-heap",
                "c121-r337-strcpy-longer-local",
                "c122-r337-strcpy-longer-heap-source",
                "c121-r337-strcpy-longer-field")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the twenty-sixth edition's offset-release cells are green on both halves")
    void theTwentySixthEditionCellsAreGreen() {
        // The released pointer is not at the start of the buffer: it
        // was advanced in a loop header, or the release takes the
        // offset expression itself.  Both are the same defect.
        for (String cell : List.of("c761-r339-loop-pointer-advance",
                "c761-r339-offset-argument")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the twenty-seventh edition's release-position cells are green on both halves")
    void theTwentySeventhEditionCellsAreGreen() {
        // The same pointer released twice - the C++ `delete` shape.
        // The second cell is one block under two names, released twice:
        // it needs the heap model, not the name.
        for (String cell : List.of("c415-r340-delete-same-pointer",
                "c415-r340-delete-copy-of-new")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the twenty-eighth edition's travelling-fact cells are green on both halves")
    void theTwentyEighthEditionCellsAreGreen() {
        // The pointer was advanced by the CALLER and handed to a helper
        // that frees it.  The second cell has two callers of one
        // helper, and only one of them advances the pointer - so the
        // finding has to sit on that one.
        for (String cell : List.of("c761-r341-advanced-pointer-hands-over",
                "c761-r341-advanced-pointer-one-caller-of-two")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the thirty-eighth edition's unknown-receiver cells are green on both halves")
    void theThirtyEighthEditionCellsAreGreen() {
        // The receiver's class is NOT known: it arrives as a
        // parameter, so the call can reach any override of the
        // method and the summary has to cover all of them.  The
        // first cell is the older member-call lowering; the second
        // is the same program with the translation units in the
        // other order, which pins that the verdict does not depend
        // on the order the program is walked; the third is the
        // R88A-1 one, which has the same gap.
        for (String cell : List.of("c78-r351-receiver-class-unknown",
                "c78-r351-receiver-class-unknown-order",
                "c78-r351-receiver-class-unknown-r88a1")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the thirty-ninth edition's net-offset cells are green on both halves")
    void theThirtyNinthEditionCellsAreGreen() {
        // CWE-761 asks whether the released pointer is at the START of
        // its buffer.  The first cell is the pointer that was advanced
        // and moved back: the release gives the buffer back at its
        // start, so it is legal.  The second cell is the advance inside
        // a loop - how far the pointer moved is not a number, so the
        // release stays a defect - and its twin walks the buffer with an
        // index, so the pointer never moves.  The third cell is the
        // advance on a COPY of the pointer: the copy carries the offset.
        for (String cell : List.of("c761-r352-net-offset",
                "c761-r352-net-offset-loop",
                "c761-r352-net-offset-copy")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the fortieth edition's reference-chain cells are green on both halves")
    void theFortiethEditionCellsAreGreen() {
        // The reference parameter is PASSED ON: the caller hands its
        // own reference parameter to a callee's reference parameter, so
        // the write has to travel that chain as well.  The first cell
        // is two hops, the second three - the fixed point has to
        // reach the caller.  The quiet twin of each hands a LOCAL on
        // instead, so the write stops and the caller's variable keeps
        // the value it had.
        for (String cell : List.of("c762-r353-reference-two-hops",
                "c762-r353-reference-three-hops")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the forty-first edition's reference-move cells are green on both halves")
    void theFortyFirstEditionCellsAreGreen() {
        // The pointer the CALLEE moved through a reference parameter: the
        // callee holds the caller's variable, so a movement of its
        // parameter is a movement of the caller's pointer, and the
        // caller's release is at an offset.  The quiet twin of the first
        // cell holds a COPY instead, and the quiet twin of the second
        // moves the pointer out and back again - the net movement is
        // what counts.
        for (String cell : List.of("c761-r354-reference-move",
                "c761-r354-reference-move-net")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the forty-second edition's reference-chain cells are green on both halves")
    void theFortySecondEditionCellsAreGreen() {
        // The MOVEMENT travels a chain of reference parameters: a middle
        // function that hands its own reference parameter on does not
        // move it itself, but the function it handed it to does - so the
        // movements form a fixed point, exactly like the allocation
        // kinds.  The quiet twin of each cell hands a LOCAL on instead,
        // so the movement stops and the caller's pointer stays where it
        // was.
        for (String cell : List.of("c761-r355-reference-chain-two-hops",
                "c761-r355-reference-chain-three-hops")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the forty-third edition's pointer-to-pointer cells are green on both halves")
    void theFortyThirdEditionCellsAreGreen() {
        // The MOVEMENT travels THROUGH a pointer-to-pointer: the caller
        // hands the ADDRESS of its pointer to a callee that writes
        // through it, so the caller's pointer is moved and its release
        // is at an offset.  The quiet twin of the first cell moves a
        // DIFFERENT pointer, so the caller's own pointer keeps the value
        // it had; the quiet twin of the second moves the pointer out and
        // back again - the net movement is what counts.
        for (String cell : List.of("c761-r356-address-move",
                "c761-r356-address-move-net")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the forty-fourth edition's alias-write cells are green on both halves")
    void theFortyFourthEditionCellsAreGreen() {
        // The taint travels THROUGH an alias: the caller binds a name to
        // the ADDRESS of its pointer and writes through it, and the sink
        // reads the object the alias names.  A store is not an assignment,
        // so the taint used to stop at the alias.  The quiet twin of each
        // cell binds the alias to ANOTHER object, so the sink's object
        // keeps the value it had.
        for (String cell : List.of("c78-r357-write-through-reference",
                "c78-r357-write-through-pointer")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the forty-fifth edition's alias-member cells are green on both halves")
    void theFortyFifthEditionCellsAreGreen() {
        // The taint travels THROUGH an alias into a MEMBER of an object:
        // the caller binds a name to the ADDRESS of its struct and writes
        // a member through it.  The reference shape has no write back at
        // all, so the rule has to follow the alias to the object; the
        // pointer shape writes the aggregate back, and only its FIELDS
        // come back - so the member that was not written stays clean.
        for (String cell : List.of("c78-r358-member-through-reference",
                "c78-r358-member-through-pointer",
                "c78-r358-member-other-field")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the forty-sixth edition's returned-struct cells are green on both halves")
    void theFortySixthEditionCellsAreGreen() {
        // The struct comes back from a callee that made the taint
        // ITSELF: the source is in the callee's body, not in the
        // caller's.  The gate that decides whether the function is
        // worth scanning used to look for a source in the function's
        // own body only, so it dropped the whole function.  The chain
        // it walks now continues through a member read, so it reaches
        // the call and the callee behind it.
        for (String cell : List.of("c78-r359-struct-returned-selfmade",
                "c78-r359-struct-returned-other-member")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the forty-seventh edition's class-member cells are green on both halves")
    void theFortySeventhEditionCellsAreGreen() {
        // The release of a class member happens in the DESTRUCTOR, and
        // the allocation happens in the CALLER.  The destructor knows
        // nothing about the allocation - the link that carries the
        // allocation kind across the two is the class field, which the
        // IR names the same way on both sides.  Without the link the
        // release was skipped before it could be judged, and the
        // Juliet CWE-761 flows 83 and 84 were silent.
        //
        // The first cell is the object on the stack, the second the one
        // on the heap - there the constructor is called by the `new`,
        // so the constructor's arguments have to reach it that way.
        // The twin of each cell releases the member at the START of the
        // buffer, which is legal and has to stay silent.
        for (String cell : List.of("c761-r360-ctor-dtor-member",
                "c761-r360-ctor-dtor-member-heap")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the forty-eighth edition's constructor-allocation cells are green on both halves")
    void theFortyEighthEditionCellsAreGreen() {
        // The constructor writes the member twice - the caller's
        // pointer first, its own allocation second - and the
        // DESTRUCTOR releases it.  Two things had to change: the
        // release is a place the IR looks for the class field, and
        // every version of the field in the constructor carries the
        // key.  Without them the destructor held the field and did
        // not know it, and the allocation kind could not reach the
        // release.
        //
        // The first cell releases a C heap buffer with `delete[]`, the
        // second releases an array with `delete`; the twin of each
        // releases the member the way its allocation asks for.
        for (String cell : List.of("c762-r361-ctor-alloc-member",
                "c762-r361-ctor-new-array-member")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the forty-ninth edition's explicit-write cells are green on both halves")
    void theFortyNinthEditionCellsAreGreen() {
        // The constructor writes the member in the EXPLICIT form
        // (`this->data = value`), which the front end lowers to an
        // insertvalue.  The field's NAME is in no variable name in that
        // form - it is the name the aggregate's type gives for the
        // index - so the constructor had no class-field key at all, and
        // the destructor was a function that held the field and did not
        // know it.
        //
        // The first cell releases a C heap buffer with `delete[]`, the
        // second releases an array with `delete`; the twin of each
        // releases the member the way its allocation asks for.
        for (String cell : List.of("c762-r362-explicit-member",
                "c762-r362-explicit-member-new-array")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the thirty-seventh edition's uncertain-receiver cells are green on both halves")
    void theThirtySeventhEditionCellsAreGreen() {
        // The receiver's class is not certain: the pointer is
        // assigned one of two classes in two branches, so the call
        // can reach either override and the summary has to cover
        // both.  The first cell is the older member-call lowering;
        // the second is the same shape with the branches swapped,
        // which pins that the verdict does not depend on which
        // class the analysis sees first; the third is the R88A-1
        // one, which has the same gap.
        for (String cell : List.of("c78-r350-receiver-class-uncertain",
                "c78-r350-receiver-class-uncertain-order",
                "c78-r350-receiver-class-uncertain-r88a1")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the thirty-sixth edition's receiver cells are green on both halves")
    void theThirtySixthEditionCellsAreGreen() {
        // The exposure summary has to follow the RECEIVER's class:
        // a virtual method with two overrides, one of them handing
        // its parameter to a sink and the other to a helper that is
        // not one.  The first cell is the older member-call lowering
        // with the caller in a translation unit of its own; the
        // second is the same shape with the caller in the override's
        // unit; the third is the R88A-1 one, which already pins the
        // receiver and has to keep its verdict.
        for (String cell : List.of("c78-r349-receiver-pins-summary",
                "c78-r349-receiver-pins-summary-same-file",
                "c78-r349-receiver-pins-summary-r88a1")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the thirty-fifth edition's member-call taint cells are green on both halves")
    void theThirtyFifthEditionCellsAreGreen() {
        // The taint chain across a C++ virtual dispatch boundary.
        // The first cell is the older member-call lowering - the one
        // the product's own entry point produces; the second is the
        // R88A-1 one, which has to keep its verdict; the third puts
        // the caller in a translation unit of its own.  Every quiet
        // half is the TWIN of its reporting half: the caller hands
        // over a LITERAL instead of the tainted buffer, so no taint
        // crosses the member call.
        for (String cell : List.of("c78-r348-member-call-taint-crosses",
                "c78-r348-member-call-taint-crosses-r88a1",
                "c78-r348-member-call-cross-file")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the thirty-fourth edition's member-call cells are green on both halves")
    void theThirtyFourthEditionCellsAreGreen() {
        // A member call the front end lowered through a member READ:
        // the method's name and the receiver are one step further back,
        // in the ExtractValue the call goes through.  The second cell
        // is the R88A-1 lowering, which has to keep its verdict, and
        // the third cell's caller sits in a translation unit of its
        // own.  The fourth cell is a different rule: the ALLOCATION
        // KIND of the argument has to cross the member call, because a
        // method that deletes a malloc block cannot know the kind
        // unless the call site hands it over.  Every quiet half is the
        // twin of its reporting half - the OTHER class, whose override
        // walks the buffer with an index, or the MATCHING allocation -
        // and it is also the guard against a dispatch that reaches every
        // override.
        for (String cell : List.of("c761-r347-member-call-default-lowering",
                "c761-r347-member-call-r88a1-lowering",
                "c761-r347-member-call-cross-file",
                "c762-r347-member-call-kind-crosses")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the thirty-third edition's file-scope pointer cells are green on both halves")
    void theThirtyThirdEditionCellsAreGreen() {
        // A pointer that travelled through a FILE-SCOPE variable: the
        // writer puts a heap block into it, the sink reads the pointer
        // out, advances it, and releases it - so the block is released
        // at an offset.  The second cell's quiet twin is the same, with
        // the writer in another translation unit, and the third cell's
        // quiet twin walks the buffer with an INDEX, so the pointer is
        // still at the start.
        for (String cell : List.of("c761-r346-global-pointer-advanced",
                "c761-r346-global-pointer-advanced-cross-file",
                "c761-r346-global-pointer-walked-with-an-index")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the thirty-second edition's offset-release cells are green on both halves")
    void theThirtySecondEditionCellsAreGreen() {
        // A callee that advances the pointer it read out of a parameter
        // and releases it: the block is released at an offset - CWE-761.
        // The second cell's quiet twin is the same, with the callee in
        // another translation unit; the third cell's quiet twin walks
        // the buffer with an INDEX instead of with the pointer; and the
        // fourth cell's quiet twin advances the pointer by a KNOWN zero,
        // which is not an advance at all.
        for (String cell : List.of("c761-r345-advanced-pointer-read-from-parameter",
                "c761-r345-advanced-pointer-cross-file",
                "c761-r345-advanced-pointer-in-a-loop",
                "c761-r345-advance-by-zero")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the thirty-first edition's implicit-assignment cells are green on both halves")
    void theThirtyFirstEditionCellsAreGreen() {
        // A class that declares no assignment operator: the assignment
        // shares the member, and the destructor releases it twice.  The
        // second cell's quiet twin assigns an object onto itself, the
        // third cell's quiet twin has a destructor that releases no
        // member - there is no block to release twice - and the fourth
        // cell's quiet twin declares its assignment operator OUT OF
        // LINE, where the front end leaves the enclosing class empty.
        for (String cell : List.of("c415-r344-implicit-assignment-operator",
                "c415-r344-self-assignment",
                "c415-r344-destructor-without-member-release",
                "c415-r344-out-of-line-assignment-operator")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the thirtieth edition's implicit-copy cells are green on both halves")
    void theThirtiethEditionCellsAreGreen() {
        // A class that declares no copy constructor: the copy shares
        // the member, and the destructor releases it twice.  The
        // second cell's quiet twin has a destructor that releases no
        // member - there is no block to release twice.
        for (String cell : List.of("c415-r343-implicit-copy-constructor",
                "c415-r343-destructor-without-member-release")) {
            assertCellGreen(cell, 1);
        }
    }

    @Test
    @DisplayName("the twenty-ninth edition's file-kind cells are green on both halves")
    void theTwentyNinthEditionCellsAreGreen() {
        // A descriptor closed with the stream closer, a stream closed
        // with the descriptor closer, and a Windows handle closed with
        // the descriptor closer.  The third cell is the guard for the
        // matcher: a prefix match read `creat` as a prefix of
        // `CreateFile` and turned the handles into descriptors, and
        // its quiet half went red.
        for (String cell : List.of("c404-r342-descriptor-closed-with-stream-close",
                "c404-r342-stream-closed-with-descriptor-close",
                "c404-r342-handle-closed-with-descriptor-close")) {
            assertCellGreen(cell, 3);
        }
    }

    @Test
    @DisplayName("the twenty-fifth edition's index-bound cells are green on both halves")
    void theTwentyFifthEditionCellsAreGreen() {
        // The index is provably inside the array: the path condition
        // bounds it from above, or its value is a constant that fits.
        // The read and the write rule emit TWO findings for one
        // access - the access itself and the path the reverse
        // validation walks - so their reporting halves pin two.
        for (String cell : List.of("c125-r338-guard-upper-bound",
                "c125-r338-constant-index",
                "c787-r338-guard-upper-bound")) {
            assertCellGreen(cell, 2);
        }
        assertCellGreen("c119-r338-guard-upper-bound", 1);
    }

    /** A cell whose reporting half has this many findings and whose
     *  quiet half has none. */
    private static void assertCellGreen(String cell, int reportCount) {
        assertVerdict(cell + "-report", MiniCase.Verdict.AS_EXPECTED, reportCount);
        assertVerdict(cell + "-quiet", MiniCase.Verdict.AS_EXPECTED, 0);
        assertEngine(cell + "-report", reportCount);
        assertEngine(cell + "-quiet", 0);
    }

    @Test
    @DisplayName("the matrix's debt is exactly the debt that is written down")
    void theDebtIsTheWrittenDownDebt() {
        Set<String> debt = new TreeSet<>();
        for (MiniCase c : matrixCases()) {
            if (c.verdict() != MiniCase.Verdict.AS_EXPECTED) {
                debt.add(c.id());
            }
        }
        // R320: the matrix carried no debt.  R322 wrote the first one
        // down - the content of a file-scope slot was not in the place
        // model yet - and R323 paid it: the slot's content is a fact
        // about the program, and the program-wide table has it.
        //
        // R324 writes two down again, both about the taint that rides
        // on an element of an object: the whole-array taint has no
        // element granularity, so a loop that overwrites the buffer
        // cannot clear it, and a caller's whole-object fact does not
        // reach the element the callee names.
        // R326 writes a third one down: a null pointer that goes into
        // a CALL which dereferences it - the shape the Juliet CWE-690
        // family is made of - and the engine does not see it.
        // R334 wrote a fourth one down - the WIDE checker did not
        // recognise the pointer arithmetic form as a use of the
        // pointer - and R335 PAID it: the checker resolves the base of
        // the address for both shapes now, so the silence is gone.
        Set<String> expected = new TreeSet<>(Set.of(
                "c78-r324-sink-buffer-quiet",
                "c78-r324-three-units-report"));
        assertEquals(expected, debt,
                "the matrix's list of gaps and false positives changed; a new one "
                        + "has to be written down on purpose");
    }

    /** Every case of every matrix round. */
    private static List<MiniCase> matrixCases() {
        List<MiniCase> out = new ArrayList<>();
        out.addAll(R301CapabilityMatrixCases.all());
        out.addAll(R302PointsToCases.all());
        out.addAll(R313MatrixCases.all());
        out.addAll(R314MatrixCases.all());
        out.addAll(R315MatrixCases.all());
        out.addAll(R316MatrixCases.all());
        out.addAll(R317MatrixCases.all());
        out.addAll(R318MatrixCases.all());
        out.addAll(R319MatrixCases.all());
        out.addAll(R320MatrixCases.all());
        out.addAll(R321MatrixCases.all());
        out.addAll(R322MatrixCases.all());
        out.addAll(R323MatrixCases.all());
        out.addAll(R324MatrixCases.all());
        out.addAll(R325MatrixCases.all());
        out.addAll(R326MatrixCases.all());
        out.addAll(R327MatrixCases.all());
        out.addAll(R328MatrixCases.all());
        out.addAll(R329MatrixCases.all());
        out.addAll(R330MatrixCases.all());
        out.addAll(R331MatrixCases.all());
        out.addAll(R332MatrixCases.all());
        out.addAll(R333MatrixCases.all());
        out.addAll(R334MatrixCases.all());
        out.addAll(R335MatrixCases.all());
        out.addAll(R336MatrixCases.all());
        out.addAll(R337MatrixCases.all());
        out.addAll(R338MatrixCases.all());
        out.addAll(R339MatrixCases.all());
        out.addAll(R340MatrixCases.all());
        out.addAll(R341MatrixCases.all());
        out.addAll(R342MatrixCases.all());
        out.addAll(R343MatrixCases.all());
        out.addAll(R344MatrixCases.all());
        out.addAll(R345MatrixCases.all());
        out.addAll(R346MatrixCases.all());
        out.addAll(R347MatrixCases.all());
        out.addAll(R348MatrixCases.all());
        out.addAll(R349MatrixCases.all());
        out.addAll(R350MatrixCases.all());
        out.addAll(R351MatrixCases.all());
        out.addAll(R352MatrixCases.all());
        out.addAll(R353MatrixCases.all());
        out.addAll(R354MatrixCases.all());
        out.addAll(R355MatrixCases.all());
        out.addAll(R356MatrixCases.all());
        out.addAll(R357MatrixCases.all());
        out.addAll(R358MatrixCases.all());
        out.addAll(R359MatrixCases.all());
        out.addAll(R360MatrixCases.all());
        out.addAll(R361MatrixCases.all());
        out.addAll(R362MatrixCases.all());
        out.addAll(R366MatrixCases.all());
        out.addAll(R367MatrixCases.all());
        out.addAll(R368MatrixCases.all());
        out.addAll(R369MatrixCases.all());
        out.addAll(R370MatrixCases.all());
        out.addAll(R371MatrixCases.all());
        out.addAll(R372MatrixCases.all());
        out.addAll(R373MatrixCases.all());
        out.addAll(R374MatrixCases.all());
        out.addAll(R375MatrixCases.all());
        out.addAll(R376MatrixCases.all());
        out.addAll(R377MatrixCases.all());
        out.addAll(R378MatrixCases.all());
        out.addAll(R379MatrixCases.all());
        out.addAll(R380MatrixCases.all());
        out.addAll(R381MatrixCases.all());
        out.addAll(R382MatrixCases.all());
        out.addAll(R383MatrixCases.all());
        out.addAll(R384MatrixCases.all());
        out.addAll(R385MatrixCases.all());
        out.addAll(R386MatrixCases.all());
        out.addAll(R388MatrixCases.all());
        out.addAll(R389MatrixCases.all());
        out.addAll(R390MatrixCases.all());
        out.addAll(R391MatrixCases.all());
        out.addAll(R392MatrixCases.all());
        out.addAll(R393MatrixCases.all());
        out.addAll(R394MatrixCases.all());
        out.addAll(R395MatrixCases.all());
        out.addAll(R396MatrixCases.all());
        out.addAll(R397MatrixCases.all());
        out.addAll(R398MatrixCases.all());
        out.addAll(R399MatrixCases.all());
        out.addAll(R400MatrixCases.all());
        out.addAll(R401MatrixCases.all());
        out.addAll(R402MatrixCases.all());
        out.addAll(R403MatrixCases.all());
        out.addAll(R404MatrixCases.all());
        out.addAll(R405MatrixCases.all());
        out.addAll(R406MatrixCases.all());
        out.addAll(R407MatrixCases.all());
        out.addAll(R408MatrixCases.all());
        out.addAll(R409MatrixCases.all());
        out.addAll(R410MatrixCases.all());
        out.addAll(R411MatrixCases.all());
        out.addAll(R412MatrixCases.all());
        out.addAll(R413MatrixCases.all());
        out.addAll(R414MatrixCases.all());
        out.addAll(R415MatrixCases.all());
        out.addAll(R416MatrixCases.all());
        out.addAll(R417MatrixCases.all());
        out.addAll(R418MatrixCases.all());
        out.addAll(R419MatrixCases.all());
        out.addAll(R420MatrixCases.all());
        out.addAll(R421MatrixCases.all());
        out.addAll(R422MatrixCases.all());
        out.addAll(R423MatrixCases.all());
        out.addAll(R424MatrixCases.all());
        out.addAll(R425MatrixCases.all());
        out.addAll(R426MatrixCases.all());
        out.addAll(R427MatrixCases.all());
        out.addAll(R428MatrixCases.all());
        out.addAll(R429MatrixCases.all());
        out.addAll(R430MatrixCases.all());
        out.addAll(R431MatrixCases.all());
        out.addAll(R432MatrixCases.all());
        out.addAll(R433MatrixCases.all());
        out.addAll(R434MatrixCases.all());
        out.addAll(R435MatrixCases.all());
        out.addAll(R436MatrixCases.all());
        out.addAll(R437MatrixCases.all());
        out.addAll(R438MatrixCases.all());
        out.addAll(R439MatrixCases.all());
        out.addAll(R440MatrixCases.all());
        out.addAll(R441MatrixCases.all());
        out.addAll(R442MatrixCases.all());
        out.addAll(R443MatrixCases.all());
        out.addAll(R444MatrixCases.all());
        out.addAll(R445MatrixCases.all());
        out.addAll(R446MatrixCases.all());
        out.addAll(R447MatrixCases.all());
        out.addAll(R448MatrixCases.all());
        out.addAll(R449MatrixCases.all());
        out.addAll(R450MatrixCases.all());
        out.addAll(R451MatrixCases.all());
        out.addAll(R452MatrixCases.all());
        out.addAll(R453MatrixCases.all());
        out.addAll(R454MatrixCases.all());
        out.addAll(R455MatrixCases.all());
        out.addAll(R456MatrixCases.all());
        return out;
    }

    /** The cell a case belongs to: its id without the half's suffix. */
    private static String cellId(String caseId) {
        if (caseId.endsWith("-report")) {
            return caseId.substring(0, caseId.length() - "-report".length());
        }
        if (caseId.endsWith("-quiet")) {
            return caseId.substring(0, caseId.length() - "-quiet".length());
        }
        return caseId;
    }

    /**
     * The case has to carry this verdict and this count.
     */
    private static void assertVerdict(String caseId, MiniCase.Verdict verdict, int count) {
        MiniCase found = caseById(caseId);
        assertNotNull(found, "the matrix has no case " + caseId);
        assertEquals(verdict, found.verdict(),
                "case " + caseId + " is pinned at " + verdict + " but the matrix "
                        + "says " + found.verdict());
        assertEquals(count, found.expectedFindings(),
                "case " + caseId + " is pinned at " + count + " finding(s) but the "
                        + "matrix says " + found.expectedFindings());
    }

    /**
     * The engine has to produce this many findings for the case.
     *
     * <p>The verdict above pins what the matrix <em>claims</em>; this one
     * pins what the engine <em>does</em>.  The two together are the
     * capability: a change that makes the engine wrong has to change a
     * claim, and a change that changes a claim has to be made on
     * purpose.</p>
     */
    private static void assertEngine(String caseId, int count) {
        MiniCase found = caseById(caseId);
        assertNotNull(found, "the matrix has no case " + caseId);
        List<Finding> findings = MiniCases.run(found);
        assertEquals(count, findings.size(),
                "case " + caseId + " produced " + findings.size()
                        + " finding(s) but is pinned at " + count + ": "
                        + messages(findings));
    }

    /** The matrix's case with this id. */
    private static MiniCase caseById(String caseId) {
        for (MiniCase c : matrixCases()) {
            if (c.id().equals(caseId)) {
                return c;
            }
        }
        return null;
    }

    /** The messages of the findings, for a failure message. */
    private static String messages(List<Finding> findings) {
        if (findings.isEmpty()) return "<none>";
        StringBuilder sb = new StringBuilder();
        for (Finding f : findings) {
            if (sb.length() > 0) sb.append(" | ");
            sb.append(f.function() == null ? "?" : f.function().name());
            sb.append(": ");
            sb.append(f.message());
        }
        return sb.toString();
    }
}
