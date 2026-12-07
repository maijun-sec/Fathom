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
        package org.fathom.style.checks;

        import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.fathom.reporter.FindingReporter;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;

        /**
         * Content-derived rule id: "bare-zero-literal".
         *
         * <p>Detects: bare 0 literal where the value 0 was probably intended (e.g. null pointer).</p>
         *
         * <p>This is a stub implementation that emits a
         * finding for every AST node of the relevant kind.
         * Production rules should narrow the check by
         * inspecting node-specific properties (e.g. an
         * octal-constant rule would only flag integer
         * literals whose raw signature starts with
         * "0" and is not followed by "x").</p>
         */
        public final class BareZeroLiteralChecker extends org.fathom.style.AbstractStyleCheck {

            public BareZeroLiteralChecker() {
                super("bare-zero-literal", "bare 0 literal where the value 0 was probably intended (e.g. null pointer)");
            }

            @Override
            protected void checkImpl(IASTTranslationUnit tu,
                                     FindingReporter reporter) {
                tu.accept(new ASTVisitor() {
                    {
                        shouldVisitStatements = false;
                        shouldVisitDeclarations = false;
                        shouldVisitExpressions = true;
                        shouldVisitNamespaces = false;
                        shouldVisitDeclSpecifiers = false;
                    }
                    @Override
                    public int visit(IASTExpression node) {
                        if (!(node instanceof IASTLiteralExpression)) {
    return org.eclipse.cdt.core.dom.ast.ASTVisitor.PROCESS_CONTINUE;
}
IASTLiteralExpression lit = (IASTLiteralExpression) node;
// TODO: tighten the condition for the specific rule.
flag(reporter, lit, "bare 0 literal where the value 0 was probably intended (e.g. null pointer)");
return org.eclipse.cdt.core.dom.ast.ASTVisitor.PROCESS_CONTINUE;
    }
                });
            }
        }
