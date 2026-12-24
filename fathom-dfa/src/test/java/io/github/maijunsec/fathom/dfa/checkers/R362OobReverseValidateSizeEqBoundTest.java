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
package io.github.maijunsec.fathom.dfa.checkers;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.memory.OobReverseValidate;

/**
 * R362: regression test for the
 * {@link OobReverseValidate#isProvablyInBounds(String)} shape
 * split. The pre-R362 single-regex
 * {@code (?:const|index|offset|size|strlen)(?:<=|<|=)(\d+).*?(?:base-size|bound)=(\d+)}
 * collapsed all four source-name shapes into one bucket and
 * used {@code n < b} for all of them. That under-dropped the
 * CWE-121/CWE-122 {@code wchar_t_type_overrun_} goodSink
 * pattern, where the memcpy byte-size argument equals the
 * buffer bound (a byte-exact copy is well-defined). R362
 * splits the shape recognition:
 *
 * <ul>
 *   <li>{@code size=N bound=M} → drop when {@code N <= M}</li>
 *   <li>{@code strlen=N bound=M} → drop when {@code N < M}</li>
 *   <li>{@code const=N base-size=M} → drop when {@code N < M}</li>
 * </ul>
 */
class R362OobReverseValidateSizeEqBoundTest {

    @Test
    void sizeEqualsBoundDropsAsInBounds() {
        // The headline fix: CWE-121 wchar_t_type_overrun
        // goodSink emits `memmove-size=64 bound=64` (sizeof
        // a wchar_t[16] field). A 64-byte copy into a
        // 64-byte buffer is well-defined → drop.
        assertTrue(OobReverseValidate.isProvablyInBounds(
                "memmove-size=64 bound=64"));
    }

    @Test
    void sizeLessThanBoundDrops() {
        // Sanity: the pre-R362 strict `<` also dropped this;
        // the new `<=` keeps the drop.
        assertTrue(OobReverseValidate.isProvablyInBounds(
                "memcpy-size=50 bound=100"));
    }

    @Test
    void sizeGreaterThanBoundKeeps() {
        // OOB: 80 bytes into a 64-byte buffer → keep the
        // finding.
        assertFalse(OobReverseValidate.isProvablyInBounds(
                "memmove-size=80 bound=64"));
    }

    @Test
    void strlenEqualsBoundKeeps() {
        // strcpy writes N+1 bytes (N chars + NUL). A buffer
        // of M=N bytes overflows by one → keep the finding.
        // This is the asymmetry that justifies the shape
        // split: memcpy `size=N bound=M` and strcpy
        // `strlen=N bound=M` are NOT equivalent.
        assertFalse(OobReverseValidate.isProvablyInBounds(
                "strcpy-strlen=10 bound=10"));
    }

    @Test
    void strlenLessThanBoundDrops() {
        // strcpy with source length 9 into a 10-byte buffer
        // fits (9 chars + NUL = 10) → drop.
        assertTrue(OobReverseValidate.isProvablyInBounds(
                "strcpy-strlen=9 bound=10"));
    }

    @Test
    void constIndexEqualsBoundKeeps() {
        // Element index N on a buffer with M elements
        // (0-based) is OOB at N==M → keep. (The element
        // index shape keeps strict `<`.)
        assertFalse(OobReverseValidate.isProvablyInBounds(
                "pointer-arith-const=10 base-size=10"));
    }

    @Test
    void constIndexLessThanBoundDrops() {
        // Element index 9 on a 10-element buffer is in-bounds
        // → drop.
        assertTrue(OobReverseValidate.isProvablyInBounds(
                "pointer-arith-const=9 base-size=10"));
    }

    @Test
    void nonMatchingSourceNameKeeps() {
        // The forward OOB checker also emits
        // `array-index (symbolic, no Z3)` and
        // `string-copy-no-bound=<callee>` source names that
        // carry no numeric shape. R362 keeps the conservative
        // policy: unparseable → keep.
        assertFalse(OobReverseValidate.isProvablyInBounds(
                "array-index (symbolic, no Z3)"));
        assertFalse(OobReverseValidate.isProvablyInBounds(
                "string-copy-no-bound=strcpy"));
    }

    @Test
    void nullSourceNameKeeps() {
        // Defensive: a null source name is malformed input;
        // never drop on null.
        assertFalse(OobReverseValidate.isProvablyInBounds(null));
    }
}
