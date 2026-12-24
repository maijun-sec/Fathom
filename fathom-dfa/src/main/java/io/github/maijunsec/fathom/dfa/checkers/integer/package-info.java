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
 * Integer arithmetic.
 *
 * <p>Rules that fire when an arithmetic result is not what the source
 * suggests: overflow, underflow, division by zero.</p>
 *
 * <ul>
 *   <li>{@link io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowChecker} - the
 *       sink-side detector with path-condition suppression</li>
 *   <li>{@link io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowNarrowChecker},
 *       {@link io.github.maijunsec.fathom.dfa.checkers.integer.IntegerUnderflowNarrowChecker}
 *       - the narrow whitelists</li>
 *   <li>{@link io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowProductionChecker}
 *       and its shadow
 *       {@link io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowShadowChecker}
 *       - the path-sensitive pair</li>
 *   <li>{@link io.github.maijunsec.fathom.dfa.checkers.integer.DivideByZeroChecker}</li>
 * </ul>
 */
package io.github.maijunsec.fathom.dfa.checkers.integer;
