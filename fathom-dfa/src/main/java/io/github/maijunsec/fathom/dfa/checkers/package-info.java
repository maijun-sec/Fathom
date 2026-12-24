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
 * Built-in rule implementations, one sub-package per capability domain.
 *
 * <p>The rule set is split by what the rule detects, not by where the rule
 * came from:</p>
 *
 * <ul>
 *   <li>{@link io.github.maijunsec.fathom.dfa.checkers.memory} - buffer bounds, out-of-bounds
 *       access, use-after-free, double free, memory leak, null dereference</li>
 *   <li>{@link io.github.maijunsec.fathom.dfa.checkers.integer} - overflow, underflow, divide
 *       by zero</li>
 *   <li>{@link io.github.maijunsec.fathom.dfa.checkers.taint} - tainted data reaching a
 *       dangerous sink, format strings</li>
 *   <li>{@link io.github.maijunsec.fathom.dfa.checkers.resource} - lock lifetime, unchecked
 *       return values</li>
 *   <li>{@link io.github.maijunsec.fathom.dfa.checkers.quality} - dead code, unreachable
 *       code, unused values, uninitialised reads</li>
 *   <li>{@link io.github.maijunsec.fathom.dfa.checkers.crypto} - weak crypto, hardcoded
 *       credentials</li>
 *   <li>{@link io.github.maijunsec.fathom.dfa.checkers.platform} - platform API hazards</li>
 * </ul>
 *
 * <p>Everything here depends on {@link io.github.maijunsec.fathom.dfa.analyze} and
 * {@link io.github.maijunsec.fathom.dfa.analyze.dataflow}; nothing in those packages depends
 * on this one.</p>
 */
package io.github.maijunsec.fathom.dfa.checkers;
