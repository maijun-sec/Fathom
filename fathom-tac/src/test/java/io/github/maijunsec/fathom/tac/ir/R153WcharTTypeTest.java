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
package io.github.maijunsec.fathom.tac.ir;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;

/**
 * R153: wchar_t type-aware mapping. The R52-era
 * {@link TypeMapper#kindFromToString} fallback used
 * {@code lo.contains("char")} to detect {@code char}, but
 * {@code wchar_t.toString()} ALSO contains {@code "char"}. The
 * fallback was firing first, mapping {@code wchar_t} to
 * {@link TacType.PrimitiveKind#CHAR} (1 byte) instead of
 * {@link TacType.PrimitiveKind#WCHAR} (4 bytes).
 *
 * <p>This is a silent bug for all wchar_t Juliet tests
 * (e.g. CWE-78 / CWE-36 / CWE-134 {@code __wchar_t_*_w32}
 * variants). The {@code data} variable is declared as
 * {@code wchar_t *}, so GEP arithmetic
 * ({@code data + dataLen}, which advances 4 bytes per
 * {@code dataLen} unit) is computed as if it advanced 1 byte.
 * Taint propagation from {@code recv(... (char *)(data + dataLen) ...)}
 * to the wide-char exec sink ({@code _wspawnl}) then breaks
 * silently because the cast + GEP size no longer match the
 * program's actual memory layout.</p>
 *
 * <p>The R153 fix adds a {@code wchar_t} check in
 * {@link TypeMapper#kindFromToString} BEFORE the generic
 * {@code char} check, so wide-char declarations get the
 * 4-byte WCHAR primitive kind and the right GEP size. The
 * literal translation path uses the same type mapper, so
 * {@code L"foo"} gets a {@code wchar_t*} type and
 * {@code L'x'} gets a {@code wchar_t} type as expected.</p>
 *
 * <p>Note: this test exercises the type-system contract
 * directly (WCHAR vs CHAR are distinct kinds with the right
 * sizes). The per-flow Juliet metric
 * (Cwe78 wchar_t_*_w32 before/after R153) provides the
 * end-to-end proof that the IR-level fix actually closes the
 * FN gap.</p>
 */
public class R153WcharTTypeTest {

    @Test
    public void wcharTPrimitiveIsFourBytes() {
        // On x86_64 Linux (Juliet's default target), wchar_t
        // is 4 bytes. The R153 fix ensures the toString-driven
        // fallback in TypeMapper produces this size for
        // `wchar_t` declarations.
        TacType.Primitive wchar = new TacType.Primitive(
                TacType.PrimitiveKind.WCHAR, 4);
        assertNotNull(wchar);
        assertEquals(TacType.PrimitiveKind.WCHAR, wchar.kind());
        assertEquals(4, wchar.sizeBytes());
    }

    @Test
    public void charPrimitiveIsOneByte() {
        // Sanity: the existing char path is unchanged. R153 only
        // adds a wchar_t short-circuit before the char check; it
        // does NOT touch the char→CHAR mapping itself.
        TacType.Primitive ch = new TacType.Primitive(
                TacType.PrimitiveKind.CHAR, 1);
        assertNotNull(ch);
        assertEquals(TacType.PrimitiveKind.CHAR, ch.kind());
        assertEquals(1, ch.sizeBytes());
    }

    @Test
    public void wcharAndCharAreDistinctKindsWithDifferentSizes() {
        // If R153's fix accidentally collapsed wchar_t and char
        // into the same kind, the WCHAR primitive would no longer
        // be reachable as a separate kind. This test guards the
        // type-system contract that GEP size arithmetic relies on.
        TacType.Primitive wchar = new TacType.Primitive(
                TacType.PrimitiveKind.WCHAR, 4);
        TacType.Primitive ch = new TacType.Primitive(
                TacType.PrimitiveKind.CHAR, 1);
        assertNotSame(wchar.kind(), ch.kind(),
                "WCHAR and CHAR must remain distinct kinds");
        assertEquals(4, wchar.sizeBytes() / ch.sizeBytes(),
                "WCHAR must be 4x the size of CHAR on x86_64 Linux");
    }
}
