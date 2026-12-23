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
 * The analysis framework the rules are written against.
 *
 * <p>Three layers live here, from the bottom up:</p>
 *
 * <ol>
 *   <li><b>The SPI</b> - {@link org.fathom.dfa.analyze.Checker},
 *       {@link org.fathom.dfa.analyze.CheckerRegistry},
 *       {@link org.fathom.dfa.analyze.CheckerContext},
 *       {@link org.fathom.dfa.analyze.DfaChecker} and the state they read
 *       ({@link org.fathom.dfa.analyze.DfaState},
 *       {@link org.fathom.dfa.analyze.DfaFunctionState}).</li>
 *   <li><b>The driver</b> - {@link org.fathom.dfa.analyze.AnalysisEngine}
 *       runs one function through the registered checkers.</li>
 *   <li><b>The shared vocabulary and primitives</b> that individual rules
 *       build on: the fact lattice
 *       ({@link org.fathom.dfa.analyze.FactKind},
 *       {@link org.fathom.dfa.analyze.Fact},
 *       {@link org.fathom.dfa.analyze.DataflowFact},
 *       {@link org.fathom.dfa.analyze.FactJoin},
 *       {@link org.fathom.dfa.analyze.CommonKinds}), the path vocabulary
 *       ({@link org.fathom.dfa.analyze.ParamPath},
 *       {@link org.fathom.dfa.analyze.Condition},
 *       {@link org.fathom.dfa.analyze.SuspiciousPath}), and the shared
 *       readers ({@link org.fathom.dfa.analyze.MemberCalls},
 *       {@link org.fathom.dfa.analyze.CalleeTargets},
 *       {@link org.fathom.dfa.analyze.SinkFamilyRegistry},
 *       {@link org.fathom.dfa.analyze.NullSourceDetector},
 *       {@link org.fathom.dfa.analyze.SafeVarAnalysis},
 *       {@link org.fathom.dfa.analyze.StringBoundTracker}).</li>
 * </ol>
 *
 * <p>Two sub-packages specialise the primitives:</p>
 *
 * <ul>
 *   <li>{@link org.fathom.dfa.analyze.pointer} - where a value lives:
 *       locations, heap, cells, scopes, null places</li>
 *   <li>{@link org.fathom.dfa.analyze.constant} - what a value is: constant
 *       propagation, local and cross-function</li>
 * </ul>
 *
 * <p>{@link org.fathom.dfa.analyze.dataflow} sits above this package and
 * provides the generic interprocedural engine; it is used by the rules, not
 * by the framework.</p>
 *
 * <p>This package must not depend on
 * {@link org.fathom.dfa.checkers}: the framework is below the rules.</p>
 */
package org.fathom.dfa.analyze;
