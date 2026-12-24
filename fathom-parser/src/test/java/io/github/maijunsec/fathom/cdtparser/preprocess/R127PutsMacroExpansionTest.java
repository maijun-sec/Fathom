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
package io.github.maijunsec.fathom.cdtparser.preprocess;

import java.util.Map;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * R127: verify MacroTextualExpander expands the Juliet
 * {@code PUTS / REMOVE / RENAME} {@code _WIN32} conditional macros
 * AND preserves wide-string literal prefixes ({@code L"..."},
 * {@code u"..."}, {@code U"..."}, {@code u8"..."}).
 *
 * <p>The Juliet wchar_t_ family does:
 * <pre>
 * #ifdef _WIN32
 * #define PUTS _putws
 * #else
 * #define PUTS puts
 * #endif
 *
 * PUTS(L"string");
 * </pre>
 *
 * <p>On Linux (no _WIN32), the textual expander must produce
 * {@code puts(L"string")} (not {@code puts(L "string")} — that
 * space-split was the R127 bug). The L prefix is consumed as
 * part of the wide-string literal token, so the reconstruct
 * step does not insert a space between {@code L} and the
 * opening {@code "}.
 *
 * <p>The Windows branch ({@code _WIN32} defined) is not strictly
 * required for the Juliet corpus, but the same fix preserves
 * the second {@code #define} ({@code puts}) and is documented
 * as a known limitation: the expander does not evaluate
 * {@code #ifdef} conditionals, so the {@code #else} branch's
 * {@code #define} wins when both are present. For the Juliet
 * Linux build this is exactly the desired behaviour.
 */
public class R127PutsMacroExpansionTest {

    @Test
    void expandsPutsMacroOnLinux() {
        String src = ""
                + "#ifdef _WIN32\n"
                + "#define PUTS _putws\n"
                + "#else\n"
                + "#define PUTS puts\n"
                + "#endif\n"
                + "\n"
                + "void bad() { PUTS(L\"string\"); }\n";
        MacroTextualExpander expander = new MacroTextualExpander();
        MacroTextualExpander.Result res = expander.expand(src, Map.of());
        assertTrue(res.source().contains("puts(L\"string\")"),
                "PUTS should expand to puts on Linux. Got: " + res.source());
    }

    @Test
    void preservesWideStringLiteralPrefix() {
        // Direct wide-string-literal tokenization, not via a macro.
        // Before R127 the reconstruct step glued L and "string"
        // with a space, turning L"abc" into L "abc". After R127
        // the L prefix is consumed as part of the same token.
        String src = "void good() { foo(L\"abc\"); }\n";
        MacroTextualExpander expander = new MacroTextualExpander();
        MacroTextualExpander.Result res = expander.expand(src, Map.of());
        assertTrue(res.source().contains("foo(L\"abc\")"),
                "L prefix should NOT be split from the string. "
                        + "Got: " + res.source());
    }

    @Test
    void preservesUtfStringPrefixes() {
        // C++11 / C11 introduced u8 / u / U prefixes for
        // UTF-encoded string literals. Same fix as L.
        String src = "void good() { foo(u8\"a\"); foo(u\"b\"); foo(U\"c\"); }\n";
        MacroTextualExpander expander = new MacroTextualExpander();
        MacroTextualExpander.Result res = expander.expand(src, Map.of());
        assertTrue(res.source().contains("foo(u8\"a\")"),
                "u8 prefix should be preserved. Got: " + res.source());
        assertTrue(res.source().contains("foo(u\"b\")"),
                "u prefix should be preserved. Got: " + res.source());
        assertTrue(res.source().contains("foo(U\"c\")"),
                "U prefix should be preserved. Got: " + res.source());
    }

    @Test
    void expandsRemoveMacro() {
        String src = ""
                + "#ifdef _WIN32\n"
                + "#define REMOVE _wremove\n"
                + "#else\n"
                + "#define REMOVE remove\n"
                + "#endif\n"
                + "\n"
                + "void bad() { REMOVE(L\"file.txt\"); }\n";
        MacroTextualExpander expander = new MacroTextualExpander();
        MacroTextualExpander.Result res = expander.expand(src, Map.of());
        assertTrue(res.source().contains("remove(L\"file.txt\")"),
                "REMOVE should expand. Got: " + res.source());
    }

    @Test
    void doesNotSplitBareLIdentifier() {
        // L used as a normal identifier (e.g. function name) must
        // NOT be treated as a wide-string prefix. The next char
        // is not `"`, so the wide-string literal shortcut is
        // skipped and L stands on its own.
        String src = "int L = 5; int x = L;\n";
        MacroTextualExpander expander = new MacroTextualExpander();
        MacroTextualExpander.Result res = expander.expand(src, Map.of());
        assertTrue(res.source().contains("int L"),
                "L as identifier should be preserved. Got: " + res.source());
    }
}
