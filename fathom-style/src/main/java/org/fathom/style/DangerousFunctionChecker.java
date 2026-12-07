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
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;
import org.fathom.tac.ir.SourceLocation;

/**
 * CWE-676: use of a potentially dangerous function.
 *
 * <p>Walks the AST looking for {@code IASTFunctionCallExpression}
 * whose callee name is in {@link FunctionNames#DANGEROUS} and
 * emits one finding per call. No data-flow analysis is
 * required — a dangerous function is dangerous regardless of
 * its inputs or surrounding context.</p>
 */
public final class DangerousFunctionChecker extends StyleChecker {

    public DangerousFunctionChecker() {
        super("fathom:CWE-676", "Use of potentially dangerous function");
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
                String name = extractCallName(call.getFunctionNameExpression());
                if (name == null) return super.visit(call);
                if (!FunctionNames.DANGEROUS.contains(name)) return super.visit(call);
                reporter.report(new Finding(
                        Finding.Kind.DANGEROUS_FUNCTION,
                        Finding.Severity.HIGH,
                        "Call to dangerous function '" + name
                                + "' (CWE-676). Replace with a safe "
                                + "alternative (e.g. fgets, strncpy, snprintf).",
                        /* function */ null,
                        /* atInstruction */ null,
                        locationOf(call),
                        /* counterexample */ null));
                return super.visit(call);
            }
        });
    }

    /** Best-effort extraction of the callee name from a
     *  function-call function-name expression. Returns
     *  {@code null} for complex callees (e.g. function
     *  pointers). */
    static String extractCallName(IASTExpression fnExpr) {
        if (fnExpr instanceof IASTIdExpression id) {
            IASTName n = id.getName();
            return n == null ? null : n.getRawSignature();
        }
        return null;
    }

    /** Build a {@link SourceLocation} from an {@link IASTNode}'s
     *  file location, or {@code null} if no source range is
     *  available. */
    static SourceLocation locationOf(IASTNode node) {
        if (node == null) return null;
        IASTFileLocation loc = node.getFileLocation();
        if (loc == null) return null;
        int sl = loc.getStartingLineNumber();
        int el = loc.getEndingLineNumber();
        if (sl < 1) return null;
        if (el < sl) el = sl;
        String file = loc.getFileName();
        if (file == null) file = "<unknown>";
        return new SourceLocation.Builder(file, sl, 1)
                .end(el, 2)
                .build();
    }
}
