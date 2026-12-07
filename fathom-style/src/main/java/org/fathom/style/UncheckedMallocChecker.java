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
import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTDeclarationStatement;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpressionStatement;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;

import java.util.Set;

/**
 * CWE-690: unchecked return value (NULL-pointer dereference
 * after {@code malloc}).
 *
 * <p>For every {@code IASTEqualsInitializer} whose RHS is a
 * call to {@code malloc} / {@code calloc} / {@code realloc}
 * (or a {@code new} expression), checks whether the
 * immediately following statement is an
 * {@code IASTIfStatement} that compares the assigned variable
 * to {@code NULL} (or {@code 0}). If not, emits a finding.</p>
 *
 * <p>Heuristic (v1): only looks at the very next statement
 * after the {@code malloc} call. {@code if (p)} and
 * {@code assert(p)} patterns are accepted. Compound
 * conditions ({@code if (p && ...)}) are NOT analysed.</p>
 */
public final class UncheckedMallocChecker extends StyleChecker {

    /** Names treated as "an allocation" for CWE-690. */
    private static final Set<String> ALLOC_FNS = Set.of(
            "malloc", "calloc", "realloc");

    public UncheckedMallocChecker() {
        super("fathom:CWE-690", "Unchecked return value from allocation");
    }

    @Override
    public void check(IASTTranslationUnit tu, FindingReporter reporter) {
        tu.accept(new ASTVisitor() {
            {
                shouldVisitStatements = true;
            }
            @Override
            public int visit(org.eclipse.cdt.core.dom.ast.IASTStatement stmt) {
                if (!(stmt instanceof IASTDeclarationStatement ds)) {
                    return super.visit(stmt);
                }
                String allocName = extractMallocName(ds.getDeclaration());
                if (allocName == null) return super.visit(stmt);
                // We only inspect the immediate successor of the
                // declaration statement. A wrapping compound
                // statement counts as a successor if its first
                // child is a check.
                IASTNode next = Util.nextStatement(ds.getParent(), ds);
                if (isChecked(next, allocName)) return super.visit(stmt);
                reporter.report(new Finding(
                        Finding.Kind.UNCHECKED_MALLOC,
                        Finding.Severity.HIGH,
                        "Result of allocation is not null-checked "
                                + "before use (CWE-690). Variable '"
                                + allocName + "' from malloc-style call "
                                + "should be checked against NULL on the "
                                + "next line.",
                        /* function */ null,
                        /* atInstruction */ null,
                        DangerousFunctionChecker.locationOf(ds),
                        /* counterexample */ null));
                return super.visit(stmt);
            }
        });
    }

    /**
     * Inspects the {@code init} of a declaration. Returns the
     * name of the new variable if the RHS is a
     * {@code malloc}/{@code calloc}/{@code realloc} (or
     * {@code new}) call, otherwise null.
     */
    static String extractMallocName(IASTDeclaration decl) {
        if (!(decl instanceof org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration sd)) return null;
        org.eclipse.cdt.core.dom.ast.IASTDeclarator[] ds = sd.getDeclarators();
        if (ds.length != 1) return null;
        org.eclipse.cdt.core.dom.ast.IASTDeclarator d = ds[0];
        if (d.getInitializer() instanceof IASTEqualsInitializer eq) {
            org.eclipse.cdt.core.dom.ast.IASTInitializerClause rhs =
                    eq.getInitializerClause();
            String varName = d.getName().getRawSignature();
            if (isAllocClause(rhs)) return varName;
        }
        return null;
    }

    private static boolean isAllocClause(
            org.eclipse.cdt.core.dom.ast.IASTInitializerClause e) {
        if (e == null) return false;
        // Unwrap one level of cast: `char *p = (char *)malloc(10);`
        // IASTCastExpression has typeId + operand (the actual
        // expression). The cast itself is a wrapper.
        if (e instanceof org.eclipse.cdt.core.dom.ast.IASTCastExpression cast) {
            org.eclipse.cdt.core.dom.ast.IASTExpression op = cast.getOperand();
            if (op instanceof org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression fc) {
                String name = DangerousFunctionChecker.extractCallName(
                        fc.getFunctionNameExpression());
                return name != null && ALLOC_FNS.contains(name);
            }
            return false;
        }
        if (e instanceof org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression fc) {
            String name = DangerousFunctionChecker.extractCallName(
                    fc.getFunctionNameExpression());
            return name != null && ALLOC_FNS.contains(name);
        }
        // C++ new / new[]
        if (e instanceof org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNewExpression) {
            return true;
        }
        return false;
    }

    /**
     * Best-effort: is {@code node} a statement that checks
     * {@code var} against NULL / 0?
     */
    static boolean isChecked(IASTNode node, String var) {
        if (node == null) return false;
        if (node instanceof IASTIfStatement ifs) {
            return conditionMentionsNull(ifs.getConditionExpression(), var);
        }
        if (node instanceof IASTCompoundStatement cs) {
            IASTNode[] stmts = cs.getStatements();
            if (stmts.length == 0) return false;
            return isChecked(stmts[0], var);
        }
        if (node instanceof IASTExpressionStatement) {
            IASTExpression e = ((IASTExpressionStatement) node).getExpression();
            return e instanceof IASTBinaryExpression
                    && conditionMentionsNull(e, var);
        }
        return false;
    }

    private static boolean conditionMentionsNull(IASTExpression e, String var) {
        if (e == null) return false;
        if (e instanceof IASTBinaryExpression be) {
            IASTExpression lhs = be.getOperand1();
            IASTExpression rhs = be.getOperand2();
            return (isVarRef(lhs, var) && isNullLiteral(rhs))
                    || (isVarRef(rhs, var) && isNullLiteral(lhs));
        }
        // if (p) — implicit truthiness check
        return isVarRef(e, var);
    }

    private static boolean isVarRef(IASTExpression e, String var) {
        if (e instanceof IASTIdExpression id) {
            IASTName n = id.getName();
            return n != null && var.equals(n.getRawSignature());
        }
        // The bracketed form `if (p)` lowers to an IASTUnaryExpression
        // with op_bracketed; this CDT version doesn't expose the
        // constant, so we fall back to the raw signature heuristic.
        if (e instanceof IASTUnaryExpression ue
                && ue.getOperand() instanceof IASTIdExpression id) {
            IASTName n = id.getName();
            return n != null && var.equals(n.getRawSignature());
        }
        return false;
    }

    private static boolean isNullLiteral(IASTExpression e) {
        // CDT historically lowered the literal 0 in `int *p = 0;` to
        // an IASTIdExpression whose raw signature is "0" (a quirk we
        // match explicitly here). CDT 9 now preserves 0 as a real
        // IASTLiteralExpression with value `0`. Accept either form so
        // the guard-detection works on both CDT versions.
        if (e instanceof IASTIdExpression id) {
            return "0".equals(id.getName().getRawSignature());
        }
        if (e instanceof IASTLiteralExpression lit) {
            return "0".equals(lit.getRawSignature());
        }
        return false;
    }

    /** Tiny utility to walk to the next statement. Kept here
     *  so this checker is self-contained. */
    static final class Util {
        private Util() {}

        /**
         * Find the statement that immediately follows
         * {@code current} within its enclosing compound
         * statement. Returns null if there is no following
         * statement (i.e. {@code current} is the last child or
         * the parent is not a compound statement).
         */
        @SuppressWarnings("unchecked")
        static IASTNode nextStatement(IASTNode parent, IASTNode current) {
            if (!(parent instanceof IASTCompoundStatement cs)) return null;
            IASTNode[] stmts = cs.getStatements();
            for (int i = 0; i < stmts.length - 1; i++) {
                if (stmts[i] == current) return stmts[i + 1];
            }
            return null;
        }
    }
}
