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
import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarationStatement;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpressionStatement;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import java.util.HashSet;
import java.util.Set;

import org.fathom.reporter.FindingReporter;
import org.fathom.style.AbstractStyleCheck;

/**
 * MISRA C++:2023 Rule 28.6.3 (Required) — Object shall not
 * be used while in a potentially moved-from state.
 *
 * <p>Detects use of a local variable after a
 * {@code std::move(x)} call. The use may be a
 * standalone read, a write, or a member access.
 * Functions are conservatively treated as not
 * re-initialising the moved-from object (which would
 * be the only way to "safely" use it after a move).</p>
 *
 * <h2>Algorithm</h2>
 *
 * <p>For every function body, walk the statements in
 * source order. Track the set of variables that have
 * been moved-from (i.e. the argument of a recent
 * {@code std::move} call). When any of those variables
 * is later referenced (read, written, or taken as a
 * member), emit a finding on the reference site.</p>
 *
 * <p>The check is structural and name-based. A
 * moved-from variable that is passed to another
 * function (other than {@code std::move} itself) is
 * flagged too — there's no way to know if the callee
 * reads the moved-from state without tracking the
 * callee.</p>
 */
public final class MovedFromStateChecker extends AbstractStyleCheck {

    /** Function names that "move from" an object. */
    private static final Set<String> MOVE_FUNCTIONS = Set.of(
            "move", "std::move");

    public MovedFromStateChecker() {
        super("moved-from-state",
                "object used while in a potentially moved-from state");
    }

    @Override
    protected void checkImpl(IASTTranslationUnit tu, FindingReporter reporter) {
        tu.accept(new ASTVisitor() {
            {
                shouldVisitDeclarations = true;
            }
            @Override
            public int visit(IASTDeclaration decl) {
                if (decl instanceof org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition fn) {
                    checkFunction(fn, reporter);
                }
                return super.visit(decl);
            }
        });
    }

    private void checkFunction(org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition fn,
                                FindingReporter reporter) {
        IASTStatement body = fn.getBody();
        if (!(body instanceof org.eclipse.cdt.core.dom.ast.IASTCompoundStatement)) {
            return;
        }
        IASTStatement[] stmts = ((org.eclipse.cdt.core.dom.ast.IASTCompoundStatement) body)
                .getStatements();
        // Set of variables currently in a moved-from
        // state. Cleared when a variable is reassigned
        // (a new value "resurrects" it from the moved-from
                // state — the standard library guarantees
                // this for assignment, although for our
                // purposes "reset" is a fine approximation).
        Set<String> movedFrom = new HashSet<>();
        for (IASTStatement s : stmts) {
            // 1. Statement-form move: std::move(x);
            String moved = moveSource(s);
            if (moved != null) {
                movedFrom.add(moved);
                continue;
            }
            // 2. Declaration with move in initializer:
            //    T other = std::move(x);
            String movedFromDecl = moveSourceFromDecl(s);
            if (movedFromDecl != null) {
                movedFrom.add(movedFromDecl);
                continue;
            }
            // 3. Reassignment removes the moved-from flag.
            String reassigned = simpleAssignmentTarget(s);
            if (reassigned == null) {
                reassigned = declAssignmentTarget(s);
            }
            if (reassigned != null) {
                movedFrom.remove(reassigned);
            }
            // 4. Any other use of a moved-from variable
            //    is a violation.
            Set<String> refs = collectReferences(s);
            for (String r : refs) {
                if (movedFrom.contains(r) && !r.equals(reassigned)) {
                    flag(reporter, findFirstReference(s, r),
                            "use of '" + r
                                    + "' after std::move");
                }
            }
        }
    }

    /** If {@code stmt} is {@code std::move(x);} (a
     *  statement-form move), returns {@code x}.
     *  Otherwise null. */
    private static String moveSource(IASTStatement stmt) {
        if (!(stmt instanceof IASTExpressionStatement es)) return null;
        IASTExpression e = es.getExpression();
        if (!(e instanceof IASTFunctionCallExpression call)) return null;
        IASTExpression fn = call.getFunctionNameExpression();
        if (!(fn instanceof IASTIdExpression id)) return null;
        IASTName n = id.getName();
        if (n == null) return null;
        String name = n.getRawSignature();
        // Strip std:: prefix.
        if (name.startsWith("std::")) name = name.substring(5);
        if (!"move".equals(name)) return null;
        // getArguments() returns IASTInitializerClause[];
        // each arg is typically an IASTExpression.
        org.eclipse.cdt.core.dom.ast.IASTInitializerClause[] args =
                call.getArguments();
        if (args == null || args.length == 0) return null;
        if (args[0] instanceof IASTExpression arg0) {
            if (arg0 instanceof IASTIdExpression aid) {
                IASTName an = aid.getName();
                if (an != null) return an.getRawSignature();
            }
        }
        return null;
    }

    /** If {@code stmt} is a declaration with an
     *  initializer that calls {@code std::move(x)},
     *  returns the source variable name {@code x}.
     *  Otherwise null. */
    private static String moveSourceFromDecl(IASTStatement stmt) {
        IASTSimpleDeclaration sd = unwrapDecl(stmt);
        if (sd == null) return null;
        IASTDeclarator[] ds = sd.getDeclarators();
        if (ds == null || ds.length == 0) return null;
        IASTDeclarator d = ds[0];
        if (d == null) return null;
        IASTInitializer init = d.getInitializer();
        if (!(init instanceof IASTEqualsInitializer ei)) return null;
        org.eclipse.cdt.core.dom.ast.IASTInitializerClause clause =
                ei.getInitializerClause();
        if (!(clause instanceof IASTFunctionCallExpression call)) {
            return null;
        }
        IASTExpression fn = call.getFunctionNameExpression();
        if (!(fn instanceof IASTIdExpression id)) return null;
        IASTName n = id.getName();
        if (n == null) return null;
        String name = n.getRawSignature();
        if (name.startsWith("std::")) name = name.substring(5);
        if (!"move".equals(name)) return null;
        org.eclipse.cdt.core.dom.ast.IASTInitializerClause[] args =
                call.getArguments();
        if (args == null || args.length == 0) return null;
        if (args[0] instanceof IASTExpression arg0
                && arg0 instanceof IASTIdExpression aid) {
            IASTName an = aid.getName();
            if (an != null) return an.getRawSignature();
        }
        return null;
    }

    /** If {@code stmt} is a local declaration with an
     *  initializer (e.g. {@code int32_t x = a;}), returns
     *  the LHS variable name. The declaration is
     *  treated as a re-assignment of the LHS, which
     *  clears any moved-from state. */
    private static String declAssignmentTarget(IASTStatement stmt) {
        IASTSimpleDeclaration sd = unwrapDecl(stmt);
        if (sd == null) return null;
        IASTDeclarator[] ds = sd.getDeclarators();
        if (ds == null || ds.length == 0) return null;
        IASTDeclarator d = ds[0];
        if (d == null) return null;
        IASTName n = d.getName();
        if (n == null) return null;
        return n.getRawSignature();
    }

    /** Unwrap a {@link IASTStatement} to the
     *  {@link IASTSimpleDeclaration} it represents
     *  (handling the C++ {@code CPPASTDeclarationStatement}
     *  wrapper). Returns null if the statement is not
     *  a local declaration. */
    private static IASTSimpleDeclaration unwrapDecl(IASTStatement stmt) {
        if (stmt instanceof IASTSimpleDeclaration sd) return sd;
        if (stmt instanceof IASTDeclarationStatement ds) {
            IASTDeclaration d = ds.getDeclaration();
            if (d instanceof IASTSimpleDeclaration sd) return sd;
        }
        return null;
    }

    /** Returns the LHS name if {@code stmt} is a simple
     *  assignment, or null. */
    private static String simpleAssignmentTarget(IASTStatement stmt) {
        if (!(stmt instanceof IASTExpressionStatement es)) return null;
        IASTExpression e = es.getExpression();
        if (!(e instanceof IASTBinaryExpression be)) return null;
        if (be.getOperator() != IASTBinaryExpression.op_assign) return null;
        IASTExpression lhs = be.getOperand1();
        if (lhs instanceof IASTIdExpression lid) {
            IASTName n = lid.getName();
            if (n != null) return n.getRawSignature();
        }
        return null;
    }

    private static Set<String> collectReferences(IASTStatement stmt) {
        Set<String> refs = new HashSet<>();
        stmt.accept(new ASTVisitor() {
            {
                shouldVisitExpressions = true;
            }
            @Override
            public int visit(IASTExpression e) {
                if (e instanceof IASTIdExpression) {
                    IASTName n = ((IASTIdExpression) e).getName();
                    if (n != null) refs.add(n.getRawSignature());
                }
                if (e instanceof IASTBinaryExpression be
                        && be.getOperator() == IASTBinaryExpression.op_assign) {
                    IASTExpression rhs = be.getOperand2();
                    if (rhs != null) rhs.accept(this);
                    return PROCESS_SKIP;
                }
                if (e instanceof IASTUnaryExpression) {
                    IASTExpression op =
                            ((IASTUnaryExpression) e).getOperand();
                    if (op != null) op.accept(this);
                    return PROCESS_SKIP;
                }
                return super.visit(e);
            }
        });
        return refs;
    }

    private static IASTNode findFirstReference(IASTStatement stmt, String name) {
        final IASTNode[] found = { null };
        stmt.accept(new ASTVisitor() {
            {
                shouldVisitExpressions = true;
            }
            @Override
            public int visit(IASTExpression e) {
                if (found[0] != null) return PROCESS_SKIP;
                if (e instanceof IASTIdExpression) {
                    IASTName n = ((IASTIdExpression) e).getName();
                    if (n != null && name.equals(n.getRawSignature())) {
                        found[0] = e;
                    }
                }
                return super.visit(e);
            }
        });
        return found[0] != null ? found[0] : stmt;
    }
}
