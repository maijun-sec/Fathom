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
package io.github.maijunsec.fathom.tac.preprocess;

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.cdtparser.preprocess.FunctionLikeMacro;
import io.github.maijunsec.fathom.cdtparser.preprocess.MacroExpander;

/**
 * R28 macro parser tests: object-like / function-like / line continuation /
 * complex macros / nesting / error handling.
 */
class MacroExpanderTest {

    @Test
    void parseSimpleObjectLike() {
        MacroExpander ex = new MacroExpander();
        String src = "#define FOO 42\n"
                   + "#define BAR \"hello\"\n"
                   + "#define BAZ 0xDEADBEEF\n";
        List<MacroExpander.ObjectLike> r = ex.parseObjectLike(src);
        assertEquals(3, r.size());
        assertEquals("FOO", r.get(0).name());
        assertEquals("42", r.get(0).body());
        assertEquals("BAR", r.get(1).name());
        assertEquals("\"hello\"", r.get(1).body());
        assertEquals("BAZ", r.get(2).name());
        assertEquals("0xDEADBEEF", r.get(2).body());
    }

    @Test
    void parseObjectLikeWithLineContinuation() {
        MacroExpander ex = new MacroExpander();
        String src = "#define LONG_MACRO this is a \\\n"
                   + "multi line \\\n"
                   + "value\n";
        List<MacroExpander.ObjectLike> r = ex.parseObjectLike(src);
        assertEquals(1, r.size());
        assertEquals("LONG_MACRO", r.get(0).name());
        assertTrue(r.get(0).body().contains("this is a"));
        assertTrue(r.get(0).body().contains("multi line"));
        assertTrue(r.get(0).body().contains("value"));
    }

    @Test
    void parseIgnoresFunctionLikeInObjectLikePass() {
        MacroExpander ex = new MacroExpander();
        String src = "#define MIN(a, b) ((a) < (b) ? (a) : (b))\n"
                   + "#define X 1\n";
        List<MacroExpander.ObjectLike> r = ex.parseObjectLike(src);
        assertEquals(1, r.size());
        assertEquals("X", r.get(0).name());
    }

    @Test
    void parseFunctionLikeSimple() {
        MacroExpander ex = new MacroExpander();
        String src = "#define MIN(a, b) ((a) < (b) ? (a) : (b))\n";
        List<FunctionLikeMacro> r = ex.parseFunctionLike(src);
        assertEquals(1, r.size());
        FunctionLikeMacro m = r.get(0);
        assertEquals("MIN", m.name());
        assertEquals(List.of("a", "b"), m.parameters());
        assertEquals("((a) < (b) ? (a) : (b))", m.body());
        assertFalse(m.isVariadic());
        assertFalse(m.isComplex());
    }

    @Test
    void parseFunctionLikeNoArgs() {
        MacroExpander ex = new MacroExpander();
        String src = "#define NOOP() do { } while (0)\n";
        List<FunctionLikeMacro> r = ex.parseFunctionLike(src);
        assertEquals(1, r.size());
        assertEquals("NOOP", r.get(0).name());
        assertTrue(r.get(0).parameters().isEmpty());
    }

    @Test
    void parseFunctionLikeVariadic() {
        MacroExpander ex = new MacroExpander();
        String src = "#define LOG(fmt, ...) printf(fmt, __VA_ARGS__)\n";
        List<FunctionLikeMacro> r = ex.parseFunctionLike(src);
        assertEquals(1, r.size());
        FunctionLikeMacro m = r.get(0);
        assertTrue(m.isVariadic());
        assertEquals(List.of("fmt"), m.parameters());
        assertEquals("printf(fmt, __VA_ARGS__)", m.body());
    }

    @Test
    void parseFunctionLikeMarkedComplexForStringification() {
        MacroExpander ex = new MacroExpander();
        String src = "#define STR(x) #x\n";
        List<FunctionLikeMacro> r = ex.parseFunctionLike(src);
        assertEquals(1, r.size());
        assertTrue(r.get(0).isComplex());
    }

    @Test
    void parseFunctionLikeMarkedComplexForTokenPasting() {
        MacroExpander ex = new MacroExpander();
        String src = "#define JOIN(a, b) a ## b\n";
        List<FunctionLikeMacro> r = ex.parseFunctionLike(src);
        assertEquals(1, r.size());
        assertTrue(r.get(0).isComplex());
    }

    @Test
    void parseFunctionLikeMultilineBody() {
        MacroExpander ex = new MacroExpander();
        String src = "#define SWAP(a, b) do { \\\n"
                   + "  typeof(a) tmp = (a); \\\n"
                   + "  (a) = (b); \\\n"
                   + "  (b) = tmp; \\\n"
                   + "} while (0)\n";
        List<FunctionLikeMacro> r = ex.parseFunctionLike(src);
        assertEquals(1, r.size());
        FunctionLikeMacro m = r.get(0);
        assertEquals("SWAP", m.name());
        assertTrue(m.body().contains("tmp"));
        assertTrue(m.body().contains("(b) = tmp"));
    }

    @Test
    void toScannerInfoEntryFormatsCorrectly() {
        FunctionLikeMacro m1 = new FunctionLikeMacro(
                "MIN", List.of("a", "b"), "((a)<(b)?(a):(b))", false, false);
        assertEquals("MIN(a, b)=((a)<(b)?(a):(b))", m1.toScannerInfoEntry());
        FunctionLikeMacro m2 = new FunctionLikeMacro(
                "LOG", List.of("fmt"), "printf(fmt, __VA_ARGS__)", true, false);
        assertEquals("LOG(fmt, ...)=printf(fmt, __VA_ARGS__)", m2.toScannerInfoEntry());
    }

    @Test
    void toScannerInfoMergesAll() {
        MacroExpander ex = new MacroExpander();
        String src = "#define X 1\n"
                   + "#define MIN(a, b) ((a) < (b))\n"
                   + "#define Y 2\n";
        Map<String, String> base = Map.of("Z", "0");
        Map<String, String> r = ex.toScannerInfo(src, base, true);
        assertEquals("0", r.get("Z"));
        assertEquals("1", r.get("X"));
        assertEquals("2", r.get("Y"));
        // function-like macro key format: NAME(p1, p2); value is the body
        assertEquals("((a) < (b))", r.get("MIN(a, b)"));
    }

    @Test
    void toScannerInfoSkipsComplexMacros() {
        MacroExpander ex = new MacroExpander();
        String src = "#define STR(x) #x\n"   // complex -> skipped
                   + "#define NORMAL(x) (x)\n";
        Map<String, String> r = ex.toScannerInfo(src, Map.of(), true);
        assertFalse(r.containsKey("STR(x)"));
        assertTrue(r.containsKey("NORMAL(x)"));
        assertEquals("(x)", r.get("NORMAL(x)"));
    }

    @Test
    void handlesJulietStyleMacros() {
        // Real Juliet CWE-78 baseline form
        MacroExpander ex = new MacroExpander();
        String src = "#define COMMAND_ARG1 data\n"
                   + "#define COMMAND_ARG3 data\n"
                   + "#define COMMAND_ARG2 \"ls\"\n";
        Map<String, String> r = ex.toScannerInfo(src, Map.of(), true);
        assertEquals("data", r.get("COMMAND_ARG1"));
        assertEquals("data", r.get("COMMAND_ARG3"));
        assertEquals("\"ls\"", r.get("COMMAND_ARG2"));
    }

    @Test
    void emptyOrNullSourceReturnsEmpty() {
        MacroExpander ex = new MacroExpander();
        assertTrue(ex.parseObjectLike(null).isEmpty());
        assertTrue(ex.parseObjectLike("").isEmpty());
        assertTrue(ex.parseFunctionLike(null).isEmpty());
        assertTrue(ex.parseFunctionLike("").isEmpty());
    }
}
