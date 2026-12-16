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
 * Memory safety and object lifetime.
 *
 * <p>The rules in this package answer one of two questions: <em>may this
 * access go past the end of the buffer?</em> and <em>is this object still
 * alive?</em></p>
 *
 * <ul>
 *   <li><b>Bounds</b> - {@link org.fathom.dfa.checkers.memory.OutOfBoundsChecker}
 *       and its narrow variants, {@link org.fathom.dfa.checkers.memory.BufferBoundsNarrowChecker},
 *       {@link org.fathom.dfa.checkers.memory.OutOfBoundsReadNarrowChecker},
 *       {@link org.fathom.dfa.checkers.memory.OutOfBoundsWriteNarrowChecker},
 *       {@link org.fathom.dfa.checkers.memory.BufferSizeCalculationNarrowChecker},
 *       {@link org.fathom.dfa.checkers.memory.LoopBoundArrayAccessChecker},
 *       {@link org.fathom.dfa.checkers.memory.SizeofMismatchChecker},
 *       {@link org.fathom.dfa.checkers.memory.BadAllocStrlenChecker}</li>
 *   <li><b>Lifetime</b> - {@link org.fathom.dfa.checkers.memory.UseAfterFreeChecker},
 *       {@link org.fathom.dfa.checkers.memory.UseAfterFreeNarrowChecker},
 *       {@link org.fathom.dfa.checkers.memory.DoubleFreeChecker},
 *       {@link org.fathom.dfa.checkers.memory.DoubleFreeNarrowChecker},
 *       {@link org.fathom.dfa.checkers.memory.FreeNonHeapChecker},
 *       {@link org.fathom.dfa.checkers.memory.MemoryLeakChecker},
 *       {@link org.fathom.dfa.checkers.memory.MemoryLeakNarrowChecker},
 *       {@link org.fathom.dfa.checkers.memory.ReturnStackAddressChecker}</li>
 *   <li><b>Null</b> - {@link org.fathom.dfa.checkers.memory.NullPtrDereferenceChecker},
 *       {@link org.fathom.dfa.checkers.memory.NullPointerDereferenceNarrowChecker}</li>
 * </ul>
 *
 * <p>The two shadow/production pairs
 * ({@link org.fathom.dfa.checkers.memory.OobShadowChecker} against
 * {@link org.fathom.dfa.checkers.memory.OobProductionChecker}) are kept on
 * purpose: the shadow one is the experiment, the production one is what the
 * engine runs.</p>
 *
 * <p>{@link org.fathom.dfa.checkers.memory.BufferSizeResolver} and
 * {@link org.fathom.dfa.checkers.memory.StringBoundTracker} are the shared
 * size readers of this package; they are package-private on purpose.</p>
 */
package org.fathom.dfa.checkers.memory;
