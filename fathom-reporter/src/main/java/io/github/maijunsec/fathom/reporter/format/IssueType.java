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
package io.github.maijunsec.fathom.reporter.format;

/**
 * Discriminator for the issue type in the custom report format.
 * Helps downstream tools bucket issues by category.
 *
 * <p>Mapping to internal checkers:</p>
 * <ul>
 *   <li>{@link #VULNERABILITY} -- emitted by data-flow rules
 *       such as {@code NullPtrDereferenceChecker},
 *       {@code UseAfterFreeChecker},
 *       {@code DoubleFreeChecker},
 *       {@code FreeNonHeapChecker}.</li>
 *   <li>{@link #BUG} -- a hard error that always means a bug,
 *       such as an out-of-bounds array write or an integer
 *       overflow sink.</li>
 *   <li>{@link #CODE_SMELL} -- a style / maintainability
 *       issue that does not affect correctness (naming,
 *       formatting).</li>
 *   <li>{@link #SECURITY} -- a security pattern that warrants
 *       review (e.g. weak crypto, hard-coded credentials).
 *       Renamed from the generic "SECURITY_HOTSPOT" to drop
 *       tool-specific terminology.</li>
 * </ul>
 */
public enum IssueType {
    BUG,
    VULNERABILITY,
    CODE_SMELL,
    SECURITY
}
