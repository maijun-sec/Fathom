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
package io.github.maijunsec.fathom.dfa.analyze;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R428: the program-level answer to "how long is the string that this
 * file-scope pointer's content is?".
 *
 * <p>A string length is a fact about a <em>buffer</em>, and a buffer that
 * lives behind a file-scope pointer was filled in <em>another</em>
 * function:</p>
 *
 * <pre>
 *   void fill(void)  { char *b = alloca(100); memset(b, 'A', 99);
 *                      global = b; }        // the length is established HERE
 *   void sink(void)  { char *d = global;    // and read HERE
 *                      memcpy(dest, d, strlen(d)); }
 * </pre>
 *
 * <p>The per-function reader of that fact is {@link StringBoundTracker},
 * and it can only answer about the values its own function defines - so
 * the length did not travel, and the copy was measured against nothing.</p>
 *
 * <p>This is the contract a program-level table fulfils.  The table is
 * asked about a variable only when the variable <em>is</em> a file-scope
 * one - the implementation decides that, because it is the side that owns
 * the scope keys - so the caller never has to know how a file-scope
 * variable is spelled.</p>
 *
 * <p>The answer is a bound in the same vocabulary as the tracker's: a
 * count of narrow characters or of wide characters, and
 * {@link StringBoundTracker#UNKNOWN_BOUND} when the program does not say.
 * "Not known" is a value of its own here, never a guess.</p>
 */
public interface GlobalLengthSource {

    /**
     * The tightest bound on the length of the string the file-scope
     * variable's content holds.
     *
     * @param fn   the function the use is in
     * @param var  the variable the use is of
     * @param wide true for the wide length (wide characters), false for
     *             the narrow one
     * @return the bound, or {@link StringBoundTracker#UNKNOWN_BOUND} when
     *         the variable is not a file-scope one or the program does not
     *         say how long its content is
     */
    long boundOf(TacFunction fn, TacOperand.TacVar var, boolean wide);
}
