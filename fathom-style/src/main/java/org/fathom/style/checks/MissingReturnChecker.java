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
import org.eclipse.cdt.core.dom.ast.IASTBreakStatement;
import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTContinueStatement;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTDoStatement;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCatchHandler;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTTryBlockStatement;

import org.fathom.reporter.FindingReporter;
import org.fathom.style.AbstractStyleCheck;

/**
 * MISRA C++:2023 Rule 9.6.5 (Required) — Non-void function
 * shall return a value on all paths.
 *
 * <h2>Algorithm</h2>
 *
 * <p>For every function whose return type is not {@code void},
 * we walk the body and answer the question "does every
 * execution path through this statement end at a
 * {@code return} that supplies a value?".</p>
 *
 * <p>The analysis is a simple structural check:</p>
 *
 * <ul>
 *   <li>A {@code return X;} statement always satisfies
 *       the "all paths return" predicate for the
 *       sub-statement it's part of.</li>
 *   <li>A {@code throw}, {@code break}, or {@code continue}
 *       terminates the current path (does not return).</li>
 *   <li>An {@code if (c) S1 else S2} satisfies the
 *       predicate if both S1 and S2 satisfy it (or one
 *       side is missing and the other satisfies it).</li>
 *   <li>A loop ({@code while}, {@code for}, {@code do})
 *       never satisfies the predicate on its own — the
 *       loop might execute zero times and fall through.</li>
 *   <li>A {@code switch} satisfies the predicate if every
 *       {@code case} (including {@code default}) satisfies
 *       it, AND the switch is exhaustive OR there is a
 *       {@code default}.</li>
 *   <li>A compound statement satisfies the predicate if
 *       its last statement (recursively) satisfies it.</li>
 *   <li>Any other statement (expression, declaration, ...)
 *       does not return.</li>
 * </ul>
 *
 * <p>If the function body does not satisfy the predicate,
 * a finding is emitted on the function name.</p>
 */
public final class MissingReturnChecker extends AbstractStyleCheck {

    public MissingReturnChecker() {
        super("missing-return",
                "non-void function does not return a value on every path");
    }

    @Override
    protected void checkImpl(IASTTranslationUnit tu, FindingReporter reporter) {
        tu.accept(new ASTVisitor() {
            {
                shouldVisitDeclarations = true;
            }
            @Override
            public int visit(IASTDeclaration decl) {
                if (decl instanceof IASTFunctionDefinition fn) {
                    checkFunction(fn, reporter);
                }
                return super.visit(decl);
            }
        });
    }

    private void checkFunction(IASTFunctionDefinition fn,
                                FindingReporter reporter) {
        if (isVoidReturn(fn)) return;
        IASTStatement bodyStmt = fn.getBody();
        if (!(bodyStmt instanceof IASTCompoundStatement)) return;
        IASTCompoundStatement body = (IASTCompoundStatement) bodyStmt;
        if (!allPathsReturn(body)) {
            // Flag the function name (or the body if the
            // name is unavailable).
            org.eclipse.cdt.core.dom.ast.IASTNode anchor =
                    fn.getDeclarator() != null
                            ? fn.getDeclarator().getName() : null;
            if (anchor == null) anchor = body;
            flag(reporter, anchor,
                    "non-void function '"
                            + functionName(fn)
                            + "' may exit without returning a value");
        }
    }

    private static boolean isVoidReturn(IASTFunctionDefinition fn) {
        var declSpec = fn.getDeclSpecifier();
        if (declSpec == null) return true;
        String s = declSpec.getRawSignature();
        if (s == null) return true;
        return s.trim().equals("void");
    }

    private static String functionName(IASTFunctionDefinition fn) {
        IASTDeclarator d = fn.getDeclarator();
        if (d instanceof IASTFunctionDeclarator fd) {
            IASTName n = fd.getName();
            if (n != null) return n.getRawSignature();
        }
        if (d != null) {
            IASTName n = d.getName();
            if (n != null) return n.getRawSignature();
        }
        return "<anonymous>";
    }

    /** Recursive: does every path through {@code stmt}
     *  end in a value-returning {@code return}? */
    private static boolean allPathsReturn(IASTStatement stmt) {
        if (stmt == null) return false;
        if (stmt instanceof IASTReturnStatement) {
            return ((IASTReturnStatement) stmt).getReturnValue() != null;
        }
        if (stmt instanceof IASTUnaryExpression) {
            if (((IASTUnaryExpression) stmt).getOperator() == IASTUnaryExpression.op_throw) {
                return false;
            }
        }
        if (stmt instanceof IASTBreakStatement) return false;
        if (stmt instanceof IASTContinueStatement) return false;
        if (stmt instanceof IASTIfStatement) {
            IASTIfStatement ifs = (IASTIfStatement) stmt;
            IASTStatement thenS = ifs.getThenClause();
            IASTStatement elseS = ifs.getElseClause();
            if (elseS == null) {
                // No else: the false branch falls through.
                return false;
            }
            return allPathsReturn(thenS) && allPathsReturn(elseS);
        }
        if (stmt instanceof IASTCompoundStatement) {
            IASTCompoundStatement cs = (IASTCompoundStatement) stmt;
            IASTStatement[] body = cs.getStatements();
            if (body.length == 0) return false;
            return allPathsReturn(body[body.length - 1]);
        }
        if (stmt instanceof IASTSwitchStatement) {
            IASTSwitchStatement sw = (IASTSwitchStatement) stmt;
            IASTStatement swBody = sw.getBody();
            if (!(swBody instanceof IASTCompoundStatement)) return false;
            IASTStatement[] cases = ((IASTCompoundStatement) swBody).getStatements();
            boolean hasDefault = false;
            boolean allCasesReturn = true;
            int idx = 0;
            while (idx < cases.length) {
                IASTStatement s = cases[idx];
                if (s instanceof org.eclipse.cdt.core.dom.ast.IASTCaseStatement) {
                    java.util.List<IASTStatement> caseBody = new java.util.ArrayList<>();
                    int j = idx + 1;
                    while (j < cases.length
                            && !(cases[j]
                                instanceof org.eclipse.cdt.core.dom.ast.IASTCaseStatement)
                            && !(cases[j] instanceof org.eclipse.cdt.core.dom.ast.IASTDefaultStatement)) {
                        caseBody.add(cases[j]);
                        j++;
                    }
                    boolean caseReturns = caseBody.stream()
                            .anyMatch(MissingReturnChecker::allPathsReturn);
                    if (!caseReturns) allCasesReturn = false;
                    idx = j;
                } else if (s instanceof org.eclipse.cdt.core.dom.ast.IASTDefaultStatement) {
                    hasDefault = true;
                    java.util.List<IASTStatement> defaultBody = new java.util.ArrayList<>();
                    int j = idx + 1;
                    while (j < cases.length
                            && !(cases[j]
                                instanceof org.eclipse.cdt.core.dom.ast.IASTCaseStatement)
                            && !(cases[j] instanceof org.eclipse.cdt.core.dom.ast.IASTDefaultStatement)) {
                        defaultBody.add(cases[j]);
                        j++;
                    }
                    boolean defaultReturns = defaultBody.stream()
                            .anyMatch(MissingReturnChecker::allPathsReturn);
                    if (!defaultReturns) allCasesReturn = false;
                    idx = j;
                } else {
                    idx++;
                }
            }
            return hasDefault && allCasesReturn;
        }
        if (stmt instanceof IASTWhileStatement
                || stmt instanceof IASTForStatement
                || stmt instanceof IASTDoStatement) {
            return false;
        }
        if (stmt instanceof ICPPASTTryBlockStatement) {
            ICPPASTTryBlockStatement tryStmt =
                    (ICPPASTTryBlockStatement) stmt;
            IASTStatement tryBody = tryStmt.getTryBody();
            ICPPASTCatchHandler[] handlers = tryStmt.getCatchHandlers();
            if (!allPathsReturn(tryBody)) return false;
            if (handlers == null) return false;
            for (var h : handlers) {
                if (!allPathsReturn(h.getCatchBody())) return false;
            }
            return true;
        }
        return false;
    }
}
