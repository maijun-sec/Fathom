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
package io.github.maijunsec.fathom.style.ast;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.junit.jupiter.api.Test;

/**
 * R310: the parser must not die on an include path.
 *
 * <p>The saved-files include provider needs an Eclipse workspace, and a
 * standalone JVM has none: the provider throws "Workspace is already closed
 * or not ready yet". Before this round that made every scan that named an
 * include path fail to parse at all - the standalone entry point reported
 * "1 parse failure" and the main scan's AST track had nothing to run on.</p>
 *
 * <p>The fallback answers an include with an empty file, which is enough
 * for a syntactic rule set: an unresolved include does not change what the
 * file itself says. The CDT frontend works the same way - it puts the
 * modelled system headers into the text rather than resolving them.</p>
 */
class AstParserIncludeFallbackTest {

    @Test
    void anIncludePathDoesNotKillTheParse() {
        String source = """
                #include "some_header.h"
                int value = 1;
                """;
        IASTTranslationUnit tu = AstParser.parse(source, true,
                List.of("definitely-not-a-real-directory"), "case.cpp");
        assertNotNull(tu, "the parse must produce a translation unit");
        assertTrue(tu.getAllPreprocessorStatements().length >= 1,
                "the include directive must survive the parse");
    }
}
