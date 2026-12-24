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
/**
 * The generic interprocedural dataflow framework.
 *
 * <p>The framework itself is domain-free. It is the triple</p>
 *
 * <ul>
 *   <li>a <b>lattice</b> of facts ({@link io.github.maijunsec.fathom.dfa.analyze.dataflow.DataFlowLattice}
 *       and its implementations),</li>
 *   <li>a <b>transfer function</b> that maps a lattice to its successor
 *       ({@link io.github.maijunsec.fathom.dfa.analyze.dataflow.TransferFunction},
 *       {@link io.github.maijunsec.fathom.dfa.analyze.dataflow.RefinedTransfer}),</li>
 *   <li>a <b>function summary</b> that carries facts across a call
 *       ({@link io.github.maijunsec.fathom.dfa.analyze.dataflow.FunctionSummary},
 *       {@link io.github.maijunsec.fathom.dfa.analyze.dataflow.SummaryComputer},
 *       {@link io.github.maijunsec.fathom.dfa.analyze.dataflow.SummaryApplicator}).</li>
 * </ul>
 *
 * <p>{@link io.github.maijunsec.fathom.dfa.analyze.dataflow.DataFlowEngine} runs the
 * intra-procedural fixpoint and
 * {@link io.github.maijunsec.fathom.dfa.analyze.dataflow.TaintCrossFunctionAnalyzer} drives
 * the interprocedural one.</p>
 *
 * <p>Each domain instantiates the framework with its own lattice and
 * transfer function:</p>
 *
 * <ul>
 *   <li><b>constants</b> - {@link io.github.maijunsec.fathom.dfa.analyze.dataflow.ConstValue},
 *       {@link io.github.maijunsec.fathom.dfa.analyze.dataflow.ConstTransfer},
 *       {@link io.github.maijunsec.fathom.dfa.analyze.dataflow.ConstOverflowTransfer}</li>
 *   <li><b>taint</b> - {@link io.github.maijunsec.fathom.dfa.analyze.dataflow.TaintValue},
 *       {@link io.github.maijunsec.fathom.dfa.analyze.dataflow.TaintFlowTransfer},
 *       {@link io.github.maijunsec.fathom.dfa.analyze.dataflow.PathConditionTaintTransfer}</li>
 *   <li><b>points-to</b> - {@link io.github.maijunsec.fathom.dfa.analyze.dataflow.PointsToSet},
 *       {@link io.github.maijunsec.fathom.dfa.analyze.dataflow.PointsToTransfer}</li>
 *   <li><b>buffer size</b> -
 *       {@link io.github.maijunsec.fathom.dfa.analyze.dataflow.BufferSizeSummary},
 *       {@link io.github.maijunsec.fathom.dfa.analyze.dataflow.BufferSizeComputer}</li>
 * </ul>
 *
 * <p>This package sits above {@link io.github.maijunsec.fathom.dfa.analyze}: it uses the
 * framework's locations, conditions and constant facts, and the rules in
 * {@link io.github.maijunsec.fathom.dfa.checkers} sit above this one.</p>
 */
package io.github.maijunsec.fathom.dfa.analyze.dataflow;
