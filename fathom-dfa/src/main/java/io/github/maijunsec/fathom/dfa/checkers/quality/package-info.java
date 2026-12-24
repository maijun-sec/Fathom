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
 * Code quality and correctness.
 *
 * <p>Nothing here is a memory-safety bug: the code still works, but it
 * does not say what it means, or it says something the reader cannot
 * follow.</p>
 *
 * <ul>
 *   <li>Unreachable work - {@link io.github.maijunsec.fathom.dfa.checkers.quality.DeadCodeChecker},
 *       {@link io.github.maijunsec.fathom.dfa.checkers.quality.UnreachableChecker},
 *       {@link io.github.maijunsec.fathom.dfa.checkers.quality.NoEffectChecker},
 *       {@link io.github.maijunsec.fathom.dfa.checkers.quality.UnusedValueChecker},
 *       {@link io.github.maijunsec.fathom.dfa.checkers.quality.UselessCallChecker}</li>
 *   <li>Misleading expressions -
 *       {@link io.github.maijunsec.fathom.dfa.checkers.quality.AssigningInsteadOfComparingChecker},
 *       {@link io.github.maijunsec.fathom.dfa.checkers.quality.BadEqChecker},
 *       {@link io.github.maijunsec.fathom.dfa.checkers.quality.MixedEnumsChecker}</li>
 *   <li>Unbounded work - {@link io.github.maijunsec.fathom.dfa.checkers.quality.InfiniteLoopChecker},
 *       {@link io.github.maijunsec.fathom.dfa.checkers.quality.UnboundedRecursionChecker}</li>
 *   <li>Uninitialised reads -
 *       {@link io.github.maijunsec.fathom.dfa.checkers.quality.UninitializedReadChecker}</li>
 * </ul>
 */
package io.github.maijunsec.fathom.dfa.checkers.quality;
