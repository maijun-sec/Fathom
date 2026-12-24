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
package io.github.maijunsec.fathom.cdtparser.project;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * R87C: verify the textual include expander resolves both project
 * headers (relative to {@code projectRoot}) and path-listed
 * headers. Top-level {@code #include} only; nested-in-conditional
 * lines are left intact.
 */
class HeaderInclusionExpanderTest {

    @Test
    void expandsQuotedIncludeFromProjectRoot(@TempDir Path tmp) throws Exception {
        Path header = tmp.resolve("myheader.h");
        Files.writeString(header, "int project_helper(int x);\n");

        String src = "#include \"myheader.h\"\n"
                   + "int use() { return project_helper(1); }\n";
        HeaderInclusionExpander ex = new HeaderInclusionExpander(java.util.List.of(), null);
        String expanded = ex.expand(src, tmp);
        assertTrue(expanded.contains("int project_helper(int x);"),
                "header content must be inlined; got: " + expanded);
        assertTrue(expanded.contains("int use()"),
                "original source must be preserved after the inlined header");
    }

    @Test
    void expandsIncludeFromIncludePath(@TempDir Path tmp) throws Exception {
        Path inc = tmp.resolve("inc");
        Files.createDirectory(inc);
        Path header = inc.resolve("foo.h");
        Files.writeString(header, "double pi(void);\n");

        String src = "#include <foo.h>\nint main() { return 0; }\n";
        HeaderInclusionExpander ex = new HeaderInclusionExpander(
                java.util.List.of(inc.toString()), null);
        String expanded = ex.expand(src, null);
        assertTrue(expanded.contains("double pi(void);"),
                "header content must be inlined; got: " + expanded);
    }

    @Test
    void leavesIncludeInsideConditionalUntouched() throws Exception {
        String src = "#ifndef MY_GUARD\n"
                   + "#include \"other.h\"\n"
                   + "#endif\n"
                   + "int main() { return 0; }\n";
        HeaderInclusionExpander ex = new HeaderInclusionExpander(java.util.List.of(), null);
        String expanded = ex.expand(src, null);
        // The #include inside #ifndef must be preserved verbatim
        // because we don't evaluate preprocessor conditions.
        assertTrue(expanded.contains("#include \"other.h\""),
                "include inside conditional must be left intact; got: " + expanded);
    }

    @Test
    void leavesIncludeAloneWhenUnresolved(@TempDir Path tmp) throws Exception {
        // No project root, no include path, no fallback.
        String src = "#include \"nope.h\"\nint main() { return 0; }\n";
        HeaderInclusionExpander ex = new HeaderInclusionExpander(java.util.List.of(), null);
        String expanded = ex.expand(src, tmp);
        assertTrue(expanded.contains("#include \"nope.h\""),
                "unresolved include must be left intact; got: " + expanded);
    }

    @Test
    void usesSystemHeadersFallbackForAngleIncludes() throws Exception {
        String src = "#include <stdio.h>\nint main() { return 0; }\n";
        String stub = "/* stdio stub */\ntypedef struct _IO_FILE FILE;\n";
        HeaderInclusionExpander ex = new HeaderInclusionExpander(
                java.util.List.of(), stub);
        String expanded = ex.expand(src, null);
        assertTrue(expanded.contains("typedef struct _IO_FILE FILE;"),
                "angle include should fall back to SystemHeadersModel stub; got: " + expanded);
    }
}
