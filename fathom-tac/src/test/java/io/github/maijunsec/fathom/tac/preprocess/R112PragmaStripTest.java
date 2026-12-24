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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** R112 unit tests: lock in the #pragma comment
 *  stripping behaviour that recovers 252 / 7,871
 *  CWE-190/191/369 Juliet files from CPPASTProblemStatement. */
public class R112PragmaStripTest {

    @Test
    void stripsMsvcCommentPragma() {
        String src = "#include <winsock2.h>\n"
                + "#pragma comment(lib, \"ws2_32\")\n"
                + "int main() { return 0; }\n";
        String out = MacroAugmentedParser.stripUnsupportedPragmas(src);
        assertFalse(out.contains("#pragma comment"),
                "R112 should strip the MSVC #pragma comment directive");
        assertTrue(out.contains("#include <winsock2.h>"),
                "R112 must keep the include");
        assertTrue(out.contains("int main()"),
                "R112 must keep the function");
    }

    @Test
    void keepsC99StdcPragma() {
        String src = "#pragma STDC FP_CONTRACT ON\n"
                + "int main() { return 0; }\n";
        String out = MacroAugmentedParser.stripUnsupportedPragmas(src);
        assertTrue(out.contains("#pragma STDC FP_CONTRACT ON"),
                "R112 must keep C99 #pragma STDC");
    }

    @Test
    void keepsGccPragma() {
        String src = "#pragma GCC optimize (\"O3\")\n"
                + "int main() { return 0; }\n";
        String out = MacroAugmentedParser.stripUnsupportedPragmas(src);
        assertTrue(out.contains("#pragma GCC optimize"),
                "R112 must keep #pragma GCC");
    }

    @Test
    void keepsClangPragma() {
        String src = "#pragma clang diagnostic push\n"
                + "int main() { return 0; }\n"
                + "#pragma clang diagnostic pop\n";
        String out = MacroAugmentedParser.stripUnsupportedPragmas(src);
        assertTrue(out.contains("#pragma clang diagnostic push"));
        assertTrue(out.contains("#pragma clang diagnostic pop"));
    }

    @Test
    void keepsOmpPragma() {
        String src = "#pragma omp parallel\n"
                + "int main() { return 0; }\n";
        String out = MacroAugmentedParser.stripUnsupportedPragmas(src);
        assertTrue(out.contains("#pragma omp parallel"),
                "R112 must keep OpenMP pragmas");
    }

    @Test
    void stripsUnknownPragma() {
        // Conservative: anything not in the allow-list is
        // stripped, matching the GCC "unknown pragma is a
        // warning, not an error" semantic.
        String src = "#pragma acme_optimizer unleash_the_kraken\n"
                + "int main() { return 0; }\n";
        String out = MacroAugmentedParser.stripUnsupportedPragmas(src);
        assertFalse(out.contains("acme_optimizer"),
                "R112 strips unknown vendor pragmas");
    }

    @Test
    void noPragmaNoChange() {
        String src = "int main() { return 0; }\n";
        String out = MacroAugmentedParser.stripUnsupportedPragmas(src);
        assertEquals(src, out, "source without any #pragma must be unchanged");
    }

    @Test
    void handlesLeadingWhitespace() {
        String src = "    #pragma comment(lib, \"ws2_32\")\n"
                + "int main() { return 0; }\n";
        String out = MacroAugmentedParser.stripUnsupportedPragmas(src);
        assertFalse(out.contains("#pragma comment"));
    }
}
