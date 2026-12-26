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

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.context.AnalysisConfig;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * Runs the small cases.
 *
 * <p>One case is one parse and one engine run over one checker, so the
 * whole suite is seconds rather than hours. That is the whole point of
 * the suite: a rule's behaviour has to be checkable in a second, not
 * in a corpus run.</p>
 */
public final class MiniCases {

    private MiniCases() {}

    /** The cases of the suite: the per-rule ones and the dimension ones. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();
        out.addAll(RuleMiniCases.all());
        out.addAll(CrossProcMiniCases.all());
        out.addAll(CrossFileMiniCases.all());
        out.addAll(TaintMiniCases.all());
        out.addAll(MemorySafetyMiniCases.all());
        out.addAll(ComplexScenariosMiniCases.all());
        out.addAll(ReturnValueTaintMiniCases.all());
        out.addAll(LayeredMiniCases.all());
        out.addAll(PathTaintMiniCases.all());
        out.addAll(R276PathMiniCases.all());
        out.addAll(R277StorageMiniCases.all());
        out.addAll(R278PathRootMiniCases.all());
        out.addAll(R279GlobalScopeMiniCases.all());
        out.addAll(R280ParamPathMiniCases.all());
        out.addAll(R281ContainerMiniCases.all());
        out.addAll(R282ReferenceMiniCases.all());
        out.addAll(R283CrossTuGlobalMiniCases.all());
        out.addAll(R284UnionMiniCases.all());
        out.addAll(R285StructValueMiniCases.all());
        out.addAll(R286CtorDtorMiniCases.all());
        out.addAll(R288ClassFieldDerivedSinkCases.all());
        out.addAll(R289CreateFileSinkCases.all());
        out.addAll(R290ArgvArraySinkCases.all());
        out.addAll(R291AllocatorMismatchCases.all());
        out.addAll(R293ReturnValueAllocatorCases.all());
        out.addAll(R294IndirectCallReferenceCases.all());
        out.addAll(R295ContainerPathCases.all());
        out.addAll(R296GlobalVariableCases.all());
        out.addAll(R297ContainerElementCases.all());
        out.addAll(R299MemberDispatchCases.all());
        out.addAll(R300ArgvElementExposureCases.all());
        out.addAll(R301CapabilityMatrixCases.all());
        out.addAll(R302PointsToCases.all());
        out.addAll(R303DoubleFreeCases.all());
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
        // R445: the guard of the round - a shape that must stay SILENT.
        // It is not a cell (a cell has a reporting half), so it is not in
        // the matrix's own list.
        out.addAll(R444MatrixCases.guards());
        out.addAll(R445MatrixCases.all());
        // R445: the guard of the round - a shape that must stay SILENT.
        out.addAll(R445MatrixCases.guards());
        out.addAll(R446MatrixCases.all());
        // R446: the guards of the round - shapes that must stay SILENT.
        // They are not cells (a cell has a reporting half), so they are not
        // in the matrix's own list.
        out.addAll(R446MatrixCases.guards());
        out.addAll(R447MatrixCases.all());
        // R447: the guards of the round - shapes that must stay SILENT.
        // They are not cells (a cell has a reporting half), so they are not
        // in the matrix's own list.
        out.addAll(R447MatrixCases.guards());
        out.addAll(R448MatrixCases.all());
        // R448: the guards of the round - shapes that must stay SILENT.
        // They are not cells (a cell has a reporting half), so they are not
        // in the matrix's own list.
        out.addAll(R448MatrixCases.guards());
        out.addAll(R449MatrixCases.all());
        // R449: the guards of the round - shapes that must stay SILENT.
        // They are not cells (a cell has a reporting half), so they are not
        // in the matrix's own list.
        out.addAll(R449MatrixCases.guards());
        out.addAll(R450MatrixCases.all());
        // R450: the guards of the round - shapes that must stay SILENT.
        // They are not cells (a cell has a reporting half), so they are not
        // in the matrix's own list.
        out.addAll(R450MatrixCases.guards());
        out.addAll(R451MatrixCases.all());
        // R451: the guards of the round - shapes that must stay SILENT.
        // They are not cells (a cell has a reporting half), so they are not
        // in the matrix's own list.
        out.addAll(R451MatrixCases.guards());
        out.addAll(R452MatrixCases.all());
        // R452: the guards of the round - shapes whose verdict the fix must
        // not change.  They are not cells (a cell has a reporting half), so
        // they are not in the matrix's own list.
        out.addAll(R452MatrixCases.guards());
        out.addAll(R453MatrixCases.all());
        // R453: the guards of the round - shapes whose verdict the mechanism
        // must not change.  They are not cells (a cell has a reporting half),
        // so they are not in the matrix's own list.
        out.addAll(R453MatrixCases.guards());
        out.addAll(R454MatrixCases.all());
        // R454: the guards of the round - shapes whose verdict the mechanism
        // must not change.  They are not cells (a cell has a reporting half),
        // so they are not in the matrix's own list.
        out.addAll(R454MatrixCases.guards());
        out.addAll(R455MatrixCases.all());
        // R455: the guards of the round - shapes whose verdict the mechanism
        // must not change.  They are not cells (a cell has a reporting half),
        // so they are not in the matrix's own list.
        out.addAll(R455MatrixCases.guards());
        // R456: the C++ `new` is an allocation too - but only the ones
        // whose elements are uninitialised storage.  The guards are the
        // shapes whose verdict the mechanism must not change.
        out.addAll(R456MatrixCases.all());
        out.addAll(R456MatrixCases.guards());
        return out;
    }

    /**
     * The matrix's own cases - the cells, two halves each.
     *
     * <p>R340: the matrix is the instrument that says which shape the
     * engine can judge.  The regression test reads it through a loop
     * that stops at the first red cell, so it cannot say how many
     * cells moved; a measurement has to read one cell at a time, on
     * both sides of a change.</p>
     */
    public static List<MiniCase> matrixCases() {
        List<MiniCase> out = new ArrayList<>();
        out.addAll(R301CapabilityMatrixCases.all());
        out.addAll(R302PointsToCases.all());
        out.addAll(R303DoubleFreeCases.all());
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

    /** Run one case with the configuration the case carries. */
    public static List<Finding> run(MiniCase c) {
        return run(c, c.config());
    }

    /** Run one case with an explicit configuration. */
    public static List<Finding> run(MiniCase c, AnalysisConfig cfg) {
        GlobalTACStore store = new InMemoryGlobalTACStore();
        // Every translation unit of the case goes into the same store:
        // a cross-file case is only a cross-file case if both files are
        // there.
        for (MiniFile f : c.files()) {
            // R281: the member-call name is a per-build flag, so it has
            // to be set before EVERY unit of the case - a case with two
            // units would otherwise have its second unit lowered the
            // other way.
            if (c.memberCallName()) {
                TacBuilder.setPreserveMemberCallNameForTU(null);
            }
            TacProgram prog = new TacBuilder().build(TacDemo.parse(f.source()));
            store.register(prog, f.name());
        }
        CheckerRegistry registry = DefaultCheckerRegistry.of(c.checker());
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store, registry, reporter,
                new SymbolicInterpreter(), cfg, null);
        engine.run();
        return reporter.findings();
    }

    /** The findings of a case whose message carries {@code needle}. */
    public static List<Finding> matching(List<Finding> findings, String needle) {
        List<Finding> out = new ArrayList<>();
        for (Finding f : findings) {
            String msg = f.message() == null ? "" : f.message();
            if (msg.contains(needle)) out.add(f);
        }
        return out;
    }
}
