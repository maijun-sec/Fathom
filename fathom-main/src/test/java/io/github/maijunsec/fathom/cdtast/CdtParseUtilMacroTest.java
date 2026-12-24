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
package io.github.maijunsec.fathom.cdtast;

import static org.junit.jupiter.api.Assertions.*;

import java.util.HashMap;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.junit.jupiter.api.Test;

/**
 * R86: verify {@link CdtParseUtil} pre-expands function-like macros
 * (the documented limitation of raw CDT calls is fixed by R86).
 */
class CdtParseUtilMacroTest {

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
    void parseExpandsFunctionLikeFromSource() throws Exception {
        String src = "#define SQR(x) ((x) * (x))\nint a = SQR(5);";
        IASTTranslationUnit tu = CdtParseUtil.parse(src);
        assertFalse(hasFunctionCall(tu),
                "CdtParseUtil should pre-expand SQR(5) so it is NOT a function call");
    }

    @Test
    void parseExpandsFunctionLikeFromScannerInfo() throws Exception {
        String src = "int a = SQUARE(5);";
        Map<String, String> macros = new HashMap<>();
        macros.put("SQUARE(x)", "((x) * (x))");
        IASTTranslationUnit tu = CdtParseUtil.parse(src, macros);
        assertFalse(hasFunctionCall(tu),
                "CdtParseUtil should pre-expand SQUARE(5) from ScannerInfo map");
    }

    @Test
    void parseExpandsObjectLikeFromSource() throws Exception {
        String src = "#define FLAG 42\nint x = FLAG;";
        IASTTranslationUnit tu = CdtParseUtil.parse(src);
        boolean found42 = false;
        for (IASTDeclaration d : tu.getDeclarations()) {
            if (!(d instanceof IASTSimpleDeclaration sd)) continue;
            for (IASTDeclarator dec : sd.getDeclarators()) {
                IASTInitializer init = dec.getInitializer();
                if (init instanceof IASTEqualsInitializer ei) {
                    IASTInitializerClause clause = ei.getInitializerClause();
                    if (clause instanceof org.eclipse.cdt.core.dom.ast.IASTLiteralExpression lit) {
                        if ("42".equals(new String(lit.getValue()))) {
                            found42 = true;
                        }
                    }
                }
            }
        }
        assertTrue(found42, "CdtParseUtil should expand FLAG to 42");
    }

    @Test
    void parseExpandsNestedMacros() throws Exception {
        String src = "#define A 1\n#define B (A + 1)\nint x = B;";
        IASTTranslationUnit tu = CdtParseUtil.parse(src);
        // After R86, B expands to (A+1) and then A to 1 → (1 + 1)
        String raw = tu.getDeclarations()[0].getRawSignature();
        assertTrue(raw.contains("1"),
                "CdtParseUtil should expand nested macros; got: " + raw);
    }

    @Test
    void parseCExpandsFunctionLikeFromSource() throws Exception {
        String src = "#define DOUBLE(x) ((x) + (x))\nint a = DOUBLE(3);";
        IASTTranslationUnit tu = CdtParseUtil.parseC(src);
        assertFalse(hasFunctionCall(tu),
                "CdtParseUtil.parseC should pre-expand DOUBLE(3) so it is NOT a function call");
    }
}
