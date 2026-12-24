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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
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
 * R429: verify the textual expander keeps a WIDE CHARACTER literal in one
 * token.
 *
 * <p>R127 fixed the wide STRING prefix ({@code L"..."}); the wide CHARACTER
 * prefix ({@code L'x'}) was left alone, so the tokenizer produced the
 * identifier {@code L} and the character literal {@code 'x'} as two tokens,
 * and the reconstruct step put a space between them:</p>
 *
 * <pre>
 *   wmemset(data, L'A', 99);   -&gt;   wmemset(data, L 'A', 99);
 * </pre>
 *
 * <p>That is a syntactic split: CDT sees an unknown identifier followed by a
 * stray character literal, the enclosing statement becomes a
 * {@code CPPASTProblemStatement}, and the statement is <em>dropped from the
 * IR</em>.  The fill that establishes the length of a wide string was
 * therefore invisible to the engine, and a program that fits was measured
 * against the CAPACITY of its buffer.</p>
 */
public class R429WideCharLiteralTest {

    @Test
    void preservesWideCharLiteralPrefix() {
        // The macro is what sends the source through the tokenizer - a
        // source without one is returned verbatim.
        String src = "#define FOO 1\nvoid good() { foo(L'abc'); }\n";
        MacroTextualExpander expander = new MacroTextualExpander();
        MacroTextualExpander.Result res = expander.expand(src, Map.of());
        assertTrue(res.source().contains("foo(L'abc')"),
                "the L prefix should NOT be split from the character literal. "
                        + "Got: " + res.source());
    }

    @Test
    void preservesWideCharLiteralWithEscape() {
        // The terminator of a wide string is written L'\0'.
        String src = "#define FOO 1\nvoid good() { data[9] = L'\\0'; }\n";
        MacroTextualExpander expander = new MacroTextualExpander();
        MacroTextualExpander.Result res = expander.expand(src, Map.of());
        assertTrue(res.source().contains("L'\\0'"),
                "the wide terminator should survive as one token. "
                        + "Got: " + res.source());
    }

    @Test
    void preservesWideCharLiteralInAFileWithAMacro() {
        // The shape the Juliet wchar_t family has: a file that defines a
        // macro goes through the expander, and the wide fill it uses is
        // the statement that was dropped.
        //
        // The expanded source is RE-SPACED by the reconstruct step, so
        // the assertion is about the literal itself and not about the
        // whitespace around it: the literal has to be in one piece, and
        // the split form must not be there.
        String src = ""
                + "#define SNPRINTF snprintf\n"
                + "void fill(void) {\n"
                + "  wchar_t *data = (wchar_t *)alloca(400);\n"
                + "  wmemset(data, L'A', 99);\n"
                + "  data[99] = L'\\0';\n"
                + "}\n";
        MacroTextualExpander expander = new MacroTextualExpander();
        MacroTextualExpander.Result res = expander.expand(src, Map.of());
        assertTrue(res.source().contains("L'A'"),
                "the wide fill should keep its literal in one piece. "
                        + "Got: " + res.source());
        assertFalse(res.source().contains("L 'A'"),
                "the L prefix must not be split from the character literal. "
                        + "Got: " + res.source());
        assertTrue(res.source().contains("L'\\0'"),
                "the wide terminator should keep its literal in one piece. "
                        + "Got: " + res.source());
        assertFalse(res.source().contains("L '\\0'"),
                "the L prefix must not be split from the terminator. "
                        + "Got: " + res.source());
    }

    @Test
    void preservesUtfCharPrefixes() {
        // C11 introduced the u / U character prefixes.
        String src = "#define FOO 1\nvoid good() { foo(u'a'); foo(U'b'); }\n";
        MacroTextualExpander expander = new MacroTextualExpander();
        MacroTextualExpander.Result res = expander.expand(src, Map.of());
        assertTrue(res.source().contains("foo(u'a')"),
                "u prefix should be preserved. Got: " + res.source());
        assertTrue(res.source().contains("foo(U'b')"),
                "U prefix should be preserved. Got: " + res.source());
    }

    @Test
    void doesNotSplitBareLIdentifier() {
        // L used as a normal identifier must NOT be treated as a wide
        // character prefix: the next char is not a quote.
        String src = "int L = 5; int x = L;\n";
        MacroTextualExpander expander = new MacroTextualExpander();
        MacroTextualExpander.Result res = expander.expand(src, Map.of());
        assertTrue(res.source().contains("int L"),
                "L as identifier should be preserved. Got: " + res.source());
    }

    @Test
    void doesNotSplitNarrowCharLiteral() {
        // The narrow literal was never split - and it must stay that way.
        String src = "void good() { foo('a'); }\n";
        MacroTextualExpander expander = new MacroTextualExpander();
        MacroTextualExpander.Result res = expander.expand(src, Map.of());
        assertTrue(res.source().contains("foo('a')"),
                "the narrow literal should keep its shape. Got: " + res.source());
    }
}
