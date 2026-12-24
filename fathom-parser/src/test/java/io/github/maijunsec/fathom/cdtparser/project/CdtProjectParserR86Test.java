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

import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * R86: verify {@link CdtProjectParser} pre-expands function-like
 * macros (the documented limitation of raw CDT calls is fixed by R86).
 */
class CdtProjectParserR86Test {

    private static boolean hasFunctionCall(IASTTranslationUnit tu) {
        for (IASTDeclaration d : tu.getDeclarations()) {
            if (!(d instanceof IASTSimpleDeclaration sd)) continue;
            for (IASTDeclarator dec : sd.getDeclarators()) {
                IASTInitializer init = dec.getInitializer();
                if (init instanceof IASTEqualsInitializer ei) {
                    IASTInitializerClause clause = ei.getInitializerClause();
                    if (clause instanceof IASTFunctionCallExpression) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    @Test
    void parseFolderExpandsFunctionLikeFromSource(@TempDir Path tmp) throws Exception {
        Path srcFile = tmp.resolve("test.c");
        Files.writeString(srcFile,
                "#define SQR(x) ((x) * (x))\n"
              + "int a = SQR(5);\n");
        ProjectSummary summary = CdtProjectParser.parseFolder(tmp, ParseOptions.defaults());
        // Find the parse result for our source file
        for (ParseResult pr : summary.results) {
            if (pr.sourceFile.equals(srcFile)) {
                assertEquals(ParseResult.Status.OK, pr.status,
                        "R86: parseFolder should produce OK status, got " + pr.status);
                assertNotNull(pr.translationUnit,
                        "R86: parseFolder should produce a translation unit");
                assertFalse(hasFunctionCall(pr.translationUnit),
                        "R86: parseFolder should pre-expand SQR(5) so it is NOT a function call");
                return;
            }
        }
        fail("R86: parse result for " + srcFile + " not found");
    }

    @Test
    void parseFolderExpandsObjectLikeFromSource(@TempDir Path tmp) throws Exception {
        Path srcFile = tmp.resolve("test.c");
        Files.writeString(srcFile,
                "#define FLAG 42\n"
              + "int x = FLAG;\n");
        ProjectSummary summary = CdtProjectParser.parseFolder(tmp, ParseOptions.defaults());
        for (ParseResult pr : summary.results) {
            if (pr.sourceFile.equals(srcFile)) {
                assertEquals(ParseResult.Status.OK, pr.status);
                IASTTranslationUnit tu = pr.translationUnit;
                assertNotNull(tu);
                // Verify the macro was expanded by looking at the raw TU
                // signature. R86: FLAG should have been replaced with 42.
                // The raw signature is the entire TU text including
                // the force-included modeled system headers; the user's
                // `int x = FLAG;` ends up at the very end of the
                // signature (system headers are prepended to the source
                // by {@code maybePrependModeledHeaders}). The trailing
                // newline comes from CDT's text rendering.
                String full = tu.getRawSignature();
                assertTrue(full.endsWith("int x = 42 ;\n") || full.endsWith("int x = 42 ;"),
                        "R86: parseFolder should expand FLAG to 42; got tail: '"
                                + (full.length() > 50 ? "..." + full.substring(full.length() - 50) : full) + "'");
                return;
            }
        }
        fail("R86: parse result for " + srcFile + " not found");
    }
}
