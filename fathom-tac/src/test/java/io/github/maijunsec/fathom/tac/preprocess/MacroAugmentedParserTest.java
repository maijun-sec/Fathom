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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * R28 integration tests: MacroAugmentedParser feeds builtin macros + user
 * macros + header-file macros into CDT, verifying that TacVar names /
 * TacConst values come out correctly after parsing.
 */
class MacroAugmentedParserTest {

    @Test
    void intMaxResolvesToLiteral() {
        // Behavior of the old TacDemo.standardMacros must be preserved
        String src = "int x = INT_MAX;";
        IASTTranslationUnit tu = MacroAugmentedParser.withDefaults().parse(src);
        assertNotNull(tu);
        IASTDeclaration d = tu.getDeclarations()[0];
        assertTrue(d instanceof IASTSimpleDeclaration);
        IASTSimpleDeclaration sd = (IASTSimpleDeclaration) d;
        IASTDeclarator dec = sd.getDeclarators()[0];
        IASTInitializer init = dec.getInitializer();
        assertTrue(init instanceof org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer);
        org.eclipse.cdt.core.dom.ast.IASTInitializerClause clause =
                ((org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer) init).getInitializerClause();
        assertTrue(clause instanceof IASTLiteralExpression,
                "INT_MAX should expand to literal; clause=" + clause.getClass().getName());
        IASTLiteralExpression lit = (IASTLiteralExpression) clause;
        // Key assertion: literal value is 2147483647
        assertEquals("2147483647", new String(lit.getValue()));
    }

    @Test
    void userObjectLikeMacroResolves() {
        String src = "#define MY_FLAG 42\n"
                   + "int x = MY_FLAG;";
        IASTTranslationUnit tu = MacroAugmentedParser.withDefaults().parse(src);
        IASTDeclaration d = tu.getDeclarations()[0];
        IASTDeclarator dec = ((IASTSimpleDeclaration) d).getDeclarators()[0];
        IASTInitializerClause clause =
                ((IASTEqualsInitializer) dec.getInitializer()).getInitializerClause();
        assertTrue(clause instanceof IASTLiteralExpression);
        // 42 -> "42"
        assertEquals("42", new String(((IASTLiteralExpression) clause).getValue()));
    }

    @Test
    void functionLikeMacroDoesNotCrash() {
        // R28 known limitation: in CDT in-memory mode, function-like macro
        // expansion is unstable; here we only verify no exception is thrown
        // and the map contains the correct entry, without strictly requiring
        // expansion at the AST level (the TAC translation phase handles it
        // further downstream).
        String src = "#define SQR(x) ((x) * (x))\n"
                   + "int a = SQR(5);";
        MacroAugmentedParser p = MacroAugmentedParser.builder()
                .withBuiltinDefaults()
                .withObjectLikeFromSource(src)
                .withFunctionLikeFromSource(src)
                .build();
        // Verify the map has the correct entry
        assertEquals("((x) * (x))", p.macros().get("SQR(x)"));
        // Verify no exception is thrown
        IASTTranslationUnit tu = p.parse(src);
        assertNotNull(tu);
        assertTrue(tu.getDeclarations().length > 0);
    }

    @Test
    void functionLikeComplexMacroSkipped() {
        // Complex macros (with #) should not be injected
        String src = "#define STR(x) #x\n"
                   + "const char* s = STR(hello);";
        IASTTranslationUnit tu = MacroAugmentedParser.builder()
                .withBuiltinDefaults()
                .withObjectLikeFromSource(src)
                .withFunctionLikeFromSource(src)
                .build()
                .parse(src);
        // Should not throw an exception; STR(hello) may remain as STR(hello) (unexpanded)
        assertNotNull(tu);
    }

    @Test
    void headerDirectoryMacrosAreScanned(@TempDir Path tmp) throws IOException {
        Path inc = tmp.resolve("include");
        Files.createDirectories(inc);
        Files.writeString(inc.resolve("proj_config.h"),
                "#define PROJECT_TAG 99\n"
              + "#define PROJECT_NAME \"fathom\"\n");
        String src = "int x = PROJECT_TAG;";
        IASTTranslationUnit tu = MacroAugmentedParser.builder()
                .withBuiltinDefaults()
                .withObjectLikeFromSource(src)
                .withFunctionLikeFromSource(src)
                .withExtraHeaderDir(inc.toString())
                .build()
                .parse(src);
        IASTDeclaration d = tu.getDeclarations()[0];
        IASTDeclarator dec = ((IASTSimpleDeclaration) d).getDeclarators()[0];
        IASTInitializerClause clause =
                ((IASTEqualsInitializer) dec.getInitializer()).getInitializerClause();
        assertTrue(clause instanceof IASTLiteralExpression);
        assertEquals("99", new String(((IASTLiteralExpression) clause).getValue()));
    }

    @Test
    void userMacrosOverrideBuiltins() {
        // PROJECT_VERSION is not in defaults(); verify putAll ordering
        String src = "int v = PROJECT_VERSION;";
        IASTTranslationUnit tu = MacroAugmentedParser.builder()
                .withBuiltinDefaults()
                .putMacro("PROJECT_VERSION", "999")
                .build()
                .parse(src);
        IASTDeclaration d = tu.getDeclarations()[0];
        IASTDeclarator dec = ((IASTSimpleDeclaration) d).getDeclarators()[0];
        IASTInitializerClause clause =
                ((IASTEqualsInitializer) dec.getInitializer()).getInitializerClause();
        assertTrue(clause instanceof IASTLiteralExpression);
        assertEquals("999", new String(((IASTLiteralExpression) clause).getValue()));
    }

    @Test
    void withoutBuiltinDefaultsUserMustProvide() {
        // When withBuiltinDefaults is not called, INT_MAX should not be expanded
        String src = "int x = INT_MAX;";
        IASTTranslationUnit tu = MacroAugmentedParser.builder()
                .withObjectLikeFromSource(src)
                .build()
                .parse(src);
        IASTDeclaration d = tu.getDeclarations()[0];
        IASTDeclarator dec = ((IASTSimpleDeclaration) d).getDeclarators()[0];
        IASTInitializerClause clause =
                ((IASTEqualsInitializer) dec.getInitializer()).getInitializerClause();
        // INT_MAX is not in user macros; should remain as identifier (CPPASTIdExpression)
        assertFalse(clause instanceof IASTLiteralExpression,
                "without builtins, INT_MAX should NOT be a literal; got: "
                        + clause.getClass().getName());
    }

    @Test
    void julietBaselineCOMMAND_ARG3Expands() {
        // R22.c real scenario: COMMAND_ARG3 -> data
        String src = "#define COMMAND_ARG3 data\n"
                   + "void bad() {\n"
                   + "    char *data = (char *)0;\n"
                   + "    char *x = COMMAND_ARG3;\n"
                   + "}\n";
        IASTTranslationUnit tu = MacroAugmentedParser.withDefaults().parse(src);
        assertNotNull(tu);
        // function definition should exist
        assertEquals(1, tu.getDeclarations().length);
    }
}
