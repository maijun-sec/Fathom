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

import java.util.IdentityHashMap;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFieldReference;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;
import org.fathom.style.AbstractStyleCheck;
import org.fathom.tac.ir.SourceLocation;

/**
 * CWE-676: C++ unbounded {@code cin >> buffer} extraction.
 *
 * <p>The {@code operator>>} on {@code std::cin} reads whitespace-
 * delimited input into a buffer with no length cap, so
 * {@code char buf[N]; cin >> buf;} is a buffer overflow waiting
 * to happen. The portable fix is
 * {@code cin.width(N); cin >> buf;}, which sets the field
 * width to {@code N} characters on the next extraction.</p>
 *
 * <p>This check walks every compound statement. For each
 * compound statement that contains a {@code cin >> x} (or
 * {@code std::cin >> x} after {@code using namespace std;})
 * we look for a {@code cin.width(N)} call in the SAME
 * compound statement. If absent, we fire one finding per
 * unbounded extraction. Cross-block width settings are
 * deliberately ignored: the field width resets to 0 at the
 * end of each full expression, so a width set in a previous
 * block does not apply to a later extraction.</p>
 */
public final class CinUnboundedChecker extends AbstractStyleCheck {

    public CinUnboundedChecker() {
        super("fathom:CWE-676-cin", "unbounded cin >> buffer extraction");
    }

    @Override
    protected void checkImpl(IASTTranslationUnit tu,
                             FindingReporter reporter) {
        // Per-compound-statement: did we see a cin.width call?
        Set<IASTCompoundStatement> widthSet = java.util.Collections.newSetFromMap(
                new IdentityHashMap<>());
        // First pass: collect every compound statement that
        // contains a cin.width(N) call.
        tu.accept(new ASTVisitor() {
            { shouldVisitStatements = true; }
            @Override
            public int visit(IASTStatement stmt) {
                if (stmt instanceof IASTCompoundStatement cs) {
                    cs.accept(new ASTVisitor() {
                        { shouldVisitExpressions = true; }
                        @Override
                        public int visit(IASTExpression e) {
                            if (isCinMemberCall(e, "width")) {
                                widthSet.add(cs);
                                return ASTVisitor.PROCESS_ABORT;
                            }
                            return super.visit(e);
                        }
                    });
                    return super.visit(stmt);
                }
                return super.visit(stmt);
            }
        });

        // Second pass: every cin >> x in a compound that has
        // NO width call is a finding.
        tu.accept(new ASTVisitor() {
            { shouldVisitExpressions = true; }
            @Override
            public int visit(IASTExpression expr) {
                if (isCinExtract(expr)) {
                    IASTNode parent = expr.getParent();
                    IASTCompoundStatement scope = enclosingCompound(parent);
                    if (scope == null || !widthSet.contains(scope)) {
                        flag(reporter, expr,
                                "Unbounded cin >> extraction: call "
                                        + "cin.width(N) first to cap the field width.");
                        return ASTVisitor.PROCESS_SKIP;
                    }
                }
                return super.visit(expr);
            }
        });
    }

    /**
     * Returns true if {@code e} is a call of the form
     * {@code cin.member(...)} where {@code member} matches
     * {@code name}. Both the qualified and unqualified
     * {@code std::cin} forms are accepted; the visitor only
     * sees raw signatures, so we check the trailing segment
     * of the callee name. Handles both {@code cin.width(N)}
     * (an {@link IASTFieldReference} on {@code cin}) and
     * {@code std::cin.width(N)} (qualified, in case the source
     * doesn't have a {@code using namespace std;}).
     */
    private static boolean isCinMemberCall(IASTExpression e, String name) {
        if (!(e instanceof IASTFunctionCallExpression call)) return false;
        IASTExpression fn = call.getFunctionNameExpression();
        if (fn == null) return false;
        String sig = null;
        if (fn instanceof IASTIdExpression id && id.getName() != null) {
            sig = id.getName().getRawSignature();
        } else if (fn instanceof IASTFieldReference fr) {
            sig = fr.getRawSignature();
        }
        if (sig == null) return false;
        int dot = sig.lastIndexOf('.');
        String member = (dot >= 0 ? sig.substring(dot + 1) : sig);
        return name.equals(member) && sig.contains("cin");
    }

    /** True for {@code cin >> x}, {@code std::cin >> x}. The
     *  C++ parser represents the shift expression as either
     *  an {@link IASTBinaryExpression} with operator {@code >>}
     *  (the common case) or as an {@link IASTFunctionCallExpression}
     *  for the explicit {@code operator>>} call. We accept both
     *  shapes. */
    private static boolean isCinExtract(IASTExpression e) {
        if (e instanceof IASTBinaryExpression be
                && be.getOperator() == IASTBinaryExpression.op_shiftRight) {
            String raw = be.getRawSignature();
            return raw != null && raw.contains("cin");
        }
        if (e instanceof IASTFunctionCallExpression call) {
            IASTExpression fn = call.getFunctionNameExpression();
            if (fn == null) return false;
            String sig = null;
            if (fn instanceof IASTIdExpression id && id.getName() != null) {
                sig = id.getName().getRawSignature();
            }
            if (sig == null) return false;
            return "operator>>".equals(sig) && sig.contains("cin");
        }
        return false;
    }

    /** Walk up the parent chain to the nearest enclosing
     *  {@link IASTCompoundStatement}, or null if none. */
    private static IASTCompoundStatement enclosingCompound(IASTNode n) {
        while (n != null) {
            if (n instanceof IASTCompoundStatement cs) return cs;
            n = n.getParent();
        }
        return null;
    }
}
