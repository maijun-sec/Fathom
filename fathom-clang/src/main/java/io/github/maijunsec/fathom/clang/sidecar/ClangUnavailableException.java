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
package io.github.maijunsec.fathom.clang.sidecar;

/**
 * Raised when the Clang sidecar cannot be started at all — no Python
 * interpreter, no {@code clang.cindex} module, or a worker script that
 * fails to launch.
 *
 * <p>The Clang backend deliberately does <em>not</em> fall back to the
 * Eclipse CDT backend: a silently different AST would make every
 * downstream number unfalsifiable.  The message therefore spells out
 * what to install.</p>
 */
public class ClangUnavailableException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public ClangUnavailableException(String message) {
        super(message);
    }

    public ClangUnavailableException(String message, Throwable cause) {
        super(message, cause);
    }
}
