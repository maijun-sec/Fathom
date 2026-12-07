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
package org.fathom.style;

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;

/**
 * CWE-477: use of an obsolete / banned function.
 *
 * <p>Walks the AST looking for calls to functions in
 * {@link FunctionNames#OBSOLETE} (e.g. {@code bcopy},
 * {@code bzero}). These have been removed or deprecated
 * from modern C / POSIX; the replacement is universally
 * available and at least as fast.</p>
 *
 * <p>Re-uses the AST-walk / source-location helpers from
 * {@link DangerousFunctionChecker} so the two rule sets
 * stay in lockstep on detection semantics.</p>
 */
public final class ObsoleteFunctionChecker extends StyleChecker {

    public ObsoleteFunctionChecker() {
        super("fathom:CWE-477", "Use of obsolete function");
    }

    @Override
    public void check(IASTTranslationUnit tu, FindingReporter reporter) {
        tu.accept(new ASTVisitor() {
            {
                shouldVisitExpressions = true;
            }
            @Override
            public int visit(IASTExpression expr) {
                if (!(expr instanceof org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression call)) {
                    return super.visit(expr);
                }
                String name = DangerousFunctionChecker.extractCallName(
                        call.getFunctionNameExpression());
                if (name == null) return super.visit(call);
                if (!FunctionNames.OBSOLETE.contains(name)) return super.visit(call);
                String replacement = switch (name) {
                    case "bcopy" -> "memcpy / memmove";
                    case "bzero" -> "memset";
                    default       -> "a modern equivalent";
                };
                reporter.report(new Finding(
                        Finding.Kind.OBSOLETE_FUNCTION,
                        Finding.Severity.MEDIUM,
                        "Call to obsolete function '" + name
                                + "' (CWE-477). Replace with "
                                + replacement + ".",
                        /* function */ null,
                        /* atInstruction */ null,
                        DangerousFunctionChecker.locationOf(call),
                        /* counterexample */ null));
                return super.visit(call);
            }
        });
    }
}
