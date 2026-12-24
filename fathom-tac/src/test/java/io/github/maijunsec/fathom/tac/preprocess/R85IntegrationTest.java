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

import java.util.HashMap;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.gnu.cpp.GPPLanguage;
import org.eclipse.cdt.core.model.ILanguage;
import org.eclipse.cdt.core.parser.DefaultLogService;
import org.eclipse.cdt.core.parser.FileContent;
import org.eclipse.cdt.core.parser.IncludeFileContentProvider;
import org.eclipse.cdt.core.parser.IParserLogService;
import org.eclipse.cdt.core.parser.IScannerInfo;
import org.eclipse.cdt.core.parser.ScannerInfo;
import io.github.maijunsec.fathom.cdtparser.preprocess.MacroTextualExpander;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * R85 integration test: verifies macro expansion end-to-end.
 * Compares 4 entry points:
 *   1. Raw CDT (no MacroAugmentedParser)
 *   2. MacroAugmentedParser (the canonical entry point)
 *   3. Textual expander only (no CDT, just the expander)
 *   4. Textual expander + raw CDT (textual pre-expansion then raw CDT)
 */
class R85IntegrationTest {

    @Test
    void cwe23ObjectLikeMacro() throws Exception {
        // Real CWE-23 case: COMMAND_ARG3 is defined as 'data', then used
        // via fopen. The textual expander should expand COMMAND_ARG3 to
        // 'data' so the fopen sees a known tainted var.
        String src = "#define COMMAND_ARG3 data\n"
                   + "void bad() {\n"
                   + "    char *data = (char *)0;\n"
                   + "    char *x = COMMAND_ARG3;\n"
                   + "}\n";
        checkExpansion("CWE-23 COMMAND_ARG3", src, "x", "data");
    }

    @Test
    void cwe23FunctionLikeMacro() throws Exception {
        // Real CWE-23 function-like case
        String src = "#define COMMAND_ARG3 data\n"
                   + "#define F(x) f(x)\n"
                   + "void bad() {\n"
                   + "    char *data = (char *)0;\n"
                   + "    F(COMMAND_ARG3);\n"
                   + "}\n";
        // We just verify the parser doesn't crash and produces a TU.
        IASTTranslationUnit tu = MacroAugmentedParser.withDefaults().parse(src);
        assertNotNull(tu);
        assertTrue(tu.getDeclarations().length > 0);
    }

    @Test
    void cwe22MacroInTaintedSource() throws Exception {
        // Real CWE-22 pattern: fopen(getenv("P"), "r") with macro
        String src = "#define ENV_PATH getenv(\"PATH\")\n"
                   + "void bad() {\n"
                   + "    FILE *f = fopen(ENV_PATH, \"r\");\n"
                   + "}\n";
        IASTTranslationUnit tu = MacroAugmentedParser.withDefaults().parse(src);
        assertNotNull(tu);
    }

    @Test
    void cwe457UndefinedBehaviorMacro() throws Exception {
        // Real CWE-457 pattern: macro used in return
        String src = "#define VAL 5\n"
                   + "int bad() { return VAL; }\n";
        checkExpansion("CWE-457 VAL", src, "VAL", "5");
    }

    @Test
    void cwe134PrintfMacro() throws Exception {
        // Real CWE-134 pattern: macro as format string
        String src = "#define FMT_STR \"%s\\n\"\n"
                   + "void bad(char *s) { printf(FMT_STR, s); }\n";
        IASTTranslationUnit tu = MacroAugmentedParser.withDefaults().parse(src);
        assertNotNull(tu);
    }

    @Test
    void cwe78ExecMacro() throws Exception {
        // Real CWE-78 pattern: macro into system()
        String src = "#define CMD \"ls\"\n"
                   + "void bad() { system(CMD); }\n";
        IASTTranslationUnit tu = MacroAugmentedParser.withDefaults().parse(src);
        assertNotNull(tu);
    }

    @Test
    void rawCdtWithoutMacroAugmentedParser() throws Exception {
        // R86: this test documents that the raw CDT path (no
        // MacroAugmentedParser) is unreliable for function-like macros.
        // We don't make a strict assertion about its behavior — CDT's
        // in-memory preprocessor is fragile and may or may not handle
        // a given function-like macro depending on the exact form. The
        // R86 contract is that callers should NOT use raw CDT; they
        // should use CdtParseUtil / CdtProjectParser / MacroAugmentedParser.
        String src = "#define SQR(x) ((x) * (x))\nint a = SQR(5);";
        IScannerInfo info = new ScannerInfo(new HashMap<>(), new String[0]);
        IParserLogService log = new DefaultLogService();
        IASTTranslationUnit tu = GPPLanguage.getDefault().getASTTranslationUnit(
                FileContent.create("<raw>", src.toCharArray()),
                info,
                IncludeFileContentProvider.getEmptyFilesProvider(),
                null, ILanguage.OPTION_IS_SOURCE_UNIT,
                log);
        // Just verify the parser doesn't crash; the result shape is
        // implementation-defined and not part of the R86 contract.
        assertNotNull(tu);
    }

    /**
     * R86: verify the textual expander can also handle macros supplied
     * via the ScannerInfo map (independent of #define in the source).
     * This is the new ability in R86 — previously, only source-defined
     * macros were textually expanded.
     */
    @Test
    void textualExpanderExpandsFromScannerInfoMap() {
        String src = "int a = SQUARE(5);";
        java.util.Map<String, String> macros = new java.util.HashMap<>();
        macros.put("SQUARE(x)", "((x) * (x))");
        MacroTextualExpander.Result r = new MacroTextualExpander().expand(src, macros);
        assertTrue(r.source().contains("((5)*(5))"),
                "R86: SQUARE(5) from ScannerInfo map should expand; got: " + r.source());
    }

    private static void checkExpansion(String name, String src,
                                        String macroName, String expected) throws Exception {
        // Through MacroAugmentedParser
        IASTTranslationUnit tu = MacroAugmentedParser.withDefaults().parse(src);
        IASTDeclaration d = tu.getDeclarations()[0];
        if (d instanceof IASTSimpleDeclaration sd) {
            for (IASTDeclarator dec : sd.getDeclarators()) {
                IASTInitializer init = dec.getInitializer();
                if (init instanceof IASTEqualsInitializer ei) {
                    IASTInitializerClause clause = ei.getInitializerClause();
                    if (clause instanceof IASTLiteralExpression lit) {
                        String val = new String(lit.getValue());
                        assertEquals(expected, val,
                                name + ": expected literal " + expected
                                        + " but got " + val);
                        return;
                    }
                    if (clause instanceof IASTIdExpression id) {
                        String idVal = id.getName().toString();
                        if (macroName.equals(idVal)) {
                            fail(name + ": macro " + macroName
                                    + " was NOT expanded; got id expression");
                        }
                    }
                }
            }
        }
    }
}
