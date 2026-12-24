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
 * What a value is.
 *
 * <p>Constant propagation, local and across calls.</p>
 *
 * <ul>
 *   <li>{@link io.github.maijunsec.fathom.dfa.analyze.constant.ConstantFacts} - the facts a
 *       function establishes about its own variables</li>
 *   <li>{@link io.github.maijunsec.fathom.dfa.analyze.constant.ConstantLattice} - the
 *       lattice those facts form</li>
 *   <li>{@link io.github.maijunsec.fathom.dfa.analyze.constant.ConstantPropagation} and
 *       {@link io.github.maijunsec.fathom.dfa.analyze.constant.SparseConstantPropagation} -
 *       the intra-procedural fixpoint</li>
 *   <li>{@link io.github.maijunsec.fathom.dfa.analyze.constant.CrossFunctionConstantPropagation}
 *       - the interprocedural one</li>
 * </ul>
 */
package io.github.maijunsec.fathom.dfa.analyze.constant;
