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

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

import io.github.maijunsec.fathom.cdtparser.preprocess.MacroExpander;
import io.github.maijunsec.fathom.cdtparser.preprocess.MacroTextualExpander;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.printer.TacPrinter;

class R85MacroDebugTest {

    /** R85: textual expander should expand function-like macro. */
    @Test
    void textualExpanderExpandsFunctionLike() {
        String src = "#define SQR(x) ((x) * (x))\nint a = SQR(5);";
        MacroTextualExpander ex = new MacroTextualExpander();
        MacroTextualExpander.Result r = ex.expand(src);
        System.out.println("=== Expanded ===\n" + r.source());
        // Reconstructed without spaces around *.
        assertTrue(r.source().contains("((5)*(5))"),
                "should expand SQR(5) to ((5)*(5)); got: " + r.source());
    }

    /** R85: object-like macro expansion. */
    @Test
    void textualExpanderExpandsObjectLike() {
        String src = "#define FLAG 42\nint x = FLAG;";
        MacroTextualExpander ex = new MacroTextualExpander();
        MacroTextualExpander.Result r = ex.expand(src);
        System.out.println("Expanded:\n" + r.source());
        assertTrue(r.source().contains("42"),
                "should expand FLAG to 42; got: " + r.source());
    }

    /** R85: nested macro expansion. */
    @Test
    void textualExpanderExpandsNested() {
        String src = "#define A 1\n#define B (A + 1)\nint x = B;";
        // First check what MacroExpander sees.
        MacroExpander me = new MacroExpander();
        var objects = me.parseObjectLike(src);
        System.out.println("=== Objects found ===");
        for (var o : objects) {
            System.out.println("  " + o.name() + " = " + o.body());
        }
        MacroTextualExpander ex = new MacroTextualExpander();
        MacroTextualExpander.Result r = ex.expand(src);
        System.out.println("=== Nested ===\n" + r.source());
        // B should expand to (A + 1), then A should expand to 1.
        assertTrue(r.source().contains("(1+1)") || r.source().contains("(1 + 1)"),
                "should expand B to (1+1); got: " + r.source());
    }

    /** R85: variadic macro. */
    @Test
    void textualExpanderExpandsVariadic() {
        String src = "#define LOG(msg, ...) printf(msg, __VA_ARGS__)\n"
                   + "void f() { LOG(\"%d %d\\n\", 1, 2); }";
        MacroTextualExpander ex = new MacroTextualExpander();
        MacroTextualExpander.Result r = ex.expand(src);
        System.out.println("Expanded:\n" + r.source());
        assertTrue(r.source().contains("printf"),
                "should expand LOG to printf; got: " + r.source());
        // The expander joins variadic args with ", " but
        // reconstruct doesn't add spaces around commas. So
        // "1, 2" becomes "1,2" in the output.
        assertTrue(r.source().contains("1,2")
                        || r.source().contains("1, 2"),
                "should keep args; got: " + r.source());
    }

    /** R85: end-to-end through CDT (parse after textual
     *  expansion). SQR(5) should appear as a multiplication
     *  expression, not a function call. */
    @Test
    void integratedCDTParsesExpandedSQR() {
        String src = "#define SQR(x) ((x) * (x))\nint a = SQR(5);";
        IASTTranslationUnit tu = MacroAugmentedParser.builder()
                .withBuiltinDefaults()
                .build()
                .parse(src);
        // The SQR(5) should be expanded at the AST level.
        // The initializer is no longer a function call.
        IASTDeclaration[] decls = tu.getDeclarations();
        boolean foundNonFunctionCall = false;
        for (IASTDeclaration d : decls) {
            if (!(d instanceof IASTSimpleDeclaration)) continue;
            IASTSimpleDeclaration sd = (IASTSimpleDeclaration) d;
            for (IASTDeclarator dec : sd.getDeclarators()) {
                if (dec.getInitializer() instanceof IASTEqualsInitializer) {
                    IASTEqualsInitializer init = (IASTEqualsInitializer) dec.getInitializer();
                    IASTInitializerClause clause = init.getInitializerClause();
                    if (!(clause instanceof IASTFunctionCallExpression)) {
                        foundNonFunctionCall = true;
                    }
                }
            }
        }
        assertTrue(foundNonFunctionCall,
                "After expansion, SQR(5) should not be a function call");
    }
}
