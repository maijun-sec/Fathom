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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** R112 unit tests: lock in the ++ / -- multi-char
 *  operator fix in MacroTextualExpander. Pre-R112 the
 *  expander's tokenizer left i++ as two adjacent `+`
 *  tokens, which the reconstruct step glued back as
 *  `i + +` — syntactically invalid C. CDT then
 *  produced a CPPASTProblemStatement, dropping the
 *  enclosing for-loop from the IR. This was the
 *  dominant cause of 1044 / 7,871 CWE-190/191/369
 *  Juliet parse problems. */
public class R112IncDecTokenTest {

    private static String expand(String src) {
        return new MacroTextualExpander().expand(src).source();
    }

    @Test
    void preservesPostInc() {
        String src = "void f() { for (i = 0; i < 1; i++) { } }";
        String out = expand(src);
        assertTrue(out.contains("i++)"),
                "R112 must keep i++ as a single token, got: " + out);
        assertEquals(-1, out.indexOf("i + +"),
                "R112 must NOT split i++ into 'i + +'");
    }

    @Test
    void preservesPreInc() {
        String src = "void f() { ++i; }";
        String out = expand(src);
        assertTrue(out.contains("++i"),
                "R112 must keep ++i as a single token, got: " + out);
        assertEquals(-1, out.indexOf("+ +i"),
                "R112 must NOT split ++i into '+ +i'");
    }

    @Test
    void preservesPostDec() {
        String src = "void f() { for (i = 10; i > 0; i--) { } }";
        String out = expand(src);
        assertTrue(out.contains("i--)"),
                "R112 must keep i-- as a single token, got: " + out);
        assertEquals(-1, out.indexOf("i - -"),
                "R112 must NOT split i-- into 'i - -'");
    }

    @Test
    void preservesPreDec() {
        String src = "void f() { --i; }";
        String out = expand(src);
        assertTrue(out.contains("--i"),
                "R112 must keep --i as a single token, got: " + out);
    }

    @Test
    void preservesCompoundAssign() {
        // Sanity: the pre-existing += and -= handling must
        // still work after R112 widened the condition.
        String src = "void f() { x += 1; y -= 2; }";
        String out = expand(src);
        assertTrue(out.contains("+="));
        assertTrue(out.contains("-="));
    }

    @Test
    void preservesShifts() {
        // Sanity: the pre-existing << / >> handling must
        // still work (R86 already fixed this).
        String src = "void f() { x = 1 << 4; y = 16 >> 2; }";
        String out = expand(src);
        assertTrue(out.contains("<<"));
        assertTrue(out.contains(">>"));
    }
}
