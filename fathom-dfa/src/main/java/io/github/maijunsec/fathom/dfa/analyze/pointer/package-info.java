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
 * Where a value lives.
 *
 * <p>The pointer analysis: which memory a value may point at, and where
 * a value is stored.</p>
 *
 * <ul>
 *   <li>{@link io.github.maijunsec.fathom.dfa.analyze.pointer.AbstractLoc} and
 *       {@link io.github.maijunsec.fathom.dfa.analyze.pointer.AddressCells} - the address
 *       vocabulary</li>
 *   <li>{@link io.github.maijunsec.fathom.dfa.analyze.pointer.HeapModel} and
 *       {@link io.github.maijunsec.fathom.dfa.analyze.pointer.PointsToEngine} - the heap
 *       model and the solver</li>
 *   <li>{@link io.github.maijunsec.fathom.dfa.analyze.pointer.StorageScopes} and
 *       {@link io.github.maijunsec.fathom.dfa.analyze.pointer.GlobalVarScopes} - which object
 *       a name denotes, across translation units</li>
 *   <li>{@link io.github.maijunsec.fathom.dfa.analyze.pointer.NullPlaces} - the places that
 *       can hold a null, and the rule that a load of such a place is null</li>
 *   <li>{@link io.github.maijunsec.fathom.dfa.analyze.pointer.AddressOfResolver} - reads the
 *       address of an operand</li>
 * </ul>
 */
package io.github.maijunsec.fathom.dfa.analyze.pointer;
