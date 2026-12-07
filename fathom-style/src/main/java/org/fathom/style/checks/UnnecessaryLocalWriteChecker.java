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
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.fathom.reporter.FindingReporter;
import org.fathom.style.AbstractStyleCheck;

/**
 * MISRA C++:2023 Rule 0.1.1 (Advisory) — A value should not
 * be unnecessarily written to a local object.
 *
 * <p>Detects a write to a local variable that is then
 * unconditionally overwritten before any read of the
 * first value. For example:</p>
 *
 * <pre>
 *   int x = 1;     // value written
 *   x = 2;         // Non-compliant: first write unused
 *   use(x);
 * </pre>
 *
 * <h2>Algorithm</h2>
 *
 * <p>For every function body, we walk the statements in
 * source order. For every simple-name write to a local
 * variable, we mark the variable as "last-written at this
 * statement". If the next write to the same variable
 * happens before any read of the intervening value, the
 * first write is "unnecessary" and we emit a finding on
 * the first assignment.</p>
 *
 * <p>This is a simple, conservative structural check —
 * enough to catch the most common pattern (sequential
 * overwrites at the top of a function). It does not track
 * through control flow, pointers, or aliasing.</p>
 */
public final class UnnecessaryLocalWriteChecker extends AbstractStyleCheck {

    public UnnecessaryLocalWriteChecker() {
        super("unnecessary-local-write",
                "value is written to a local but overwritten before any use");
    }

    @Override
    protected void checkImpl(IASTTranslationUnit tu, FindingReporter reporter) {
        tu.accept(new ASTVisitor() {
            {
                shouldVisitDeclarations = true;
            }
            @Override
            public int visit(IASTDeclaration decl) {
                // Top-level function definitions only;
                // nested functions are illegal in C++ but
                // member functions are handled via the
                // function-body visit below.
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
        // Maps a local var name -> the statement that
        // last wrote to it (and the assignment node).
        Map<String, AssignmentSite> lastWrite = new HashMap<>();
        // For each variable, track if the most recent
        // write has been read. If we see another write
        // before a read, the previous one was unused.
        for (int i = 0; i < stmts.length; i++) {
            IASTStatement s = stmts[i];
            // 0. If this statement is a local variable
            //    declaration with an initializer
            //    (e.g. `int x = a;`), treat the
            //    initializer as a write to x. The
            //    initial value is consumed by the
            //    declaration itself, so we don't flag
            //    the declaration — but subsequent
            //    overwrites will be flagged against
            //    this initial write.
            String declTarget = extractDeclInitTarget(s);
            if (declTarget != null) {
                // The initial value is set by the
                // declaration itself, but it's not
                // "used" (read) in any code path. Mark
                // wasRead=false so a subsequent write
                // before a read can be flagged.
                lastWrite.put(declTarget,
                        new AssignmentSite(s, findDeclInitNode(s), false));
            }
            // 1. Detect writes in this statement.
            //    The simplest form: a binary expression
            //    with op_assign whose LHS is a local
            //    name. Compound assignments (+=, -=, ...)
            //    are reads-then-writes, so they don't
            //    contribute to "unnecessary write".
            String written = extractSimpleAssignTarget(s);
            boolean isCompound = isCompoundAssign(s);
            if (written != null) {
                AssignmentSite prev = lastWrite.get(written);
                if (prev != null && !prev.wasRead) {
                    // The previous write to `written`
                    // (in statement prev.stmt) was never
                    // read before being overwritten.
                    flag(reporter, prev.assignNode,
                            "value written to '" + written
                                    + "' is overwritten before any use");
                }
                lastWrite.put(written,
                        new AssignmentSite(s, findAssignNode(s), false));
            }
            // 2. If this statement reads the variable,
            //    mark the previous write as read.
            if (written == null) {
                Set<String> readVars = collectReads(s);
                for (String r : readVars) {
                    AssignmentSite prev = lastWrite.get(r);
                    if (prev != null) {
                        prev.wasRead = true;
                    }
                }
            } else if (isCompound) {
                // Compound assignment: written was also
                // read (e.g. `x += 1` reads x).
                AssignmentSite prev = lastWrite.get(written);
                if (prev != null) prev.wasRead = true;
            }
        }
    }

    /** Returns true if {@code stmt} is a compound
     *  assignment (e.g. {@code x += 1}, {@code y *= 2}).
     *  Compound assignments are read-modify-write — the
     *  LHS is read first, then written — so they count
     *  as a "use" of any prior value. */
    private static boolean isCompoundAssign(IASTStatement stmt) {
        if (!(stmt instanceof IASTExpressionStatement es)) return false;
        IASTExpression e = es.getExpression();
        if (!(e instanceof IASTBinaryExpression be)) return false;
        int op = be.getOperator();
        return op == IASTBinaryExpression.op_plusAssign
                || op == IASTBinaryExpression.op_minusAssign
                || op == IASTBinaryExpression.op_multiplyAssign
                || op == IASTBinaryExpression.op_divideAssign
                || op == IASTBinaryExpression.op_moduloAssign
                || op == IASTBinaryExpression.op_shiftLeftAssign
                || op == IASTBinaryExpression.op_shiftRightAssign
                || op == IASTBinaryExpression.op_binaryAndAssign
                || op == IASTBinaryExpression.op_binaryOrAssign
                || op == IASTBinaryExpression.op_binaryXorAssign;
    }

    /** Returns the LHS name if {@code stmt} is a simple
     *  assignment {@code x = ...} (not a compound
     *  assignment). Returns {@code null} otherwise. */
    private static String extractSimpleAssignTarget(IASTStatement stmt) {
        if (!(stmt instanceof IASTExpressionStatement es)) {
            return null;
        }
        IASTExpression e = es.getExpression();
        if (!(e instanceof IASTBinaryExpression be)) {
            return null;
        }
        if (be.getOperator() != IASTBinaryExpression.op_assign) {
            return null;
        }
        IASTExpression lhs = be.getOperand1();
        return extractSimpleName(lhs);
    }

    /** Returns the IASTBinaryExpression if {@code stmt}
     *  is a simple assignment expression. */
    private static IASTBinaryExpression findAssignNode(IASTStatement stmt) {
        if (!(stmt instanceof IASTExpressionStatement es)) return null;
        IASTExpression e = es.getExpression();
        if (e instanceof IASTBinaryExpression be
                && be.getOperator() == IASTBinaryExpression.op_assign) {
            return be;
        }
        return null;
    }

    /** Returns the LHS name if {@code stmt} is a local
     *  variable declaration with an initializer
     *  (e.g. {@code int32_t x = a;}), or null. Only
     *  considers declarations with a single declarator
     *  — multi-declarator statements like
     *  {@code int x = 1, y = 2;} are ignored. */
    private static String extractDeclInitTarget(IASTStatement stmt) {
        IASTSimpleDeclaration sd = unwrapDecl(stmt);
        if (sd == null) return null;
        IASTDeclarator[] ds = sd.getDeclarators();
        if (ds == null || ds.length != 1) return null;
        IASTDeclarator d = ds[0];
        if (d == null) return null;
        IASTInitializer init = d.getInitializer();
        if (!(init instanceof IASTEqualsInitializer ei)) return null;
        IASTName n = d.getName();
        if (n == null) return null;
        return n.getRawSignature();
    }

    /** Returns an anchor AST node for a declaration
     *  statement: the declarator's name (or the
     *  declaration itself as a fallback). */
    private static IASTNode findDeclInitNode(IASTStatement stmt) {
        IASTSimpleDeclaration sd = unwrapDecl(stmt);
        if (sd == null) return null;
        IASTDeclarator[] ds = sd.getDeclarators();
        if (ds == null || ds.length == 0) return sd;
        IASTDeclarator d = ds[0];
        IASTName n = d != null ? d.getName() : null;
        if (n != null) return n;
        return sd;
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

    private static String extractSimpleName(IASTExpression e) {
        if (e instanceof IASTIdExpression id) {
            IASTName n = id.getName();
            if (n != null) return n.getRawSignature();
        }
        return null;
    }

    /** Collect every simple-name read in {@code stmt}. */
    private static Set<String> collectReads(IASTStatement stmt) {
        Set<String> reads = new HashSet<>();
        stmt.accept(new ASTVisitor() {
            {
                shouldVisitExpressions = true;
            }
            @Override
            public int visit(IASTExpression e) {
                // A standalone read of a name: skip the
                // top-level assignment (we don't count
                // the LHS of an assignment as a read).
                if (e instanceof IASTIdExpression) {
                    IASTIdExpression id = (IASTIdExpression) e;
                    IASTName n = id.getName();
                    if (n != null) reads.add(n.getRawSignature());
                }
                if (e instanceof IASTBinaryExpression be
                        && be.getOperator() == IASTBinaryExpression.op_assign) {
                    // Don't recurse into the LHS of a
                    // top-level assignment (it's a write,
                    // not a read). For nested assignments
                    // (e.g. y = (x = 1)), recurse normally.
                    IASTExpression lhs = be.getOperand1();
                    if (lhs instanceof IASTIdExpression) {
                        // top-level: skip
                    } else {
                        lhs.accept(this);
                    }
                    be.getOperand2().accept(this);
                    return PROCESS_SKIP;
                }
                if (e instanceof IASTUnaryExpression) {
                    // Pre/post increment/decrement are
                    // reads-then-writes; both sides are
                    // valid reads.
                    IASTExpression op = ((IASTUnaryExpression) e).getOperand();
                    if (op != null) op.accept(this);
                    return PROCESS_SKIP;
                }
                return super.visit(e);
            }
        });
        return reads;
    }

    private static final class AssignmentSite {
        final IASTStatement stmt;
        final IASTNode assignNode;
        boolean wasRead;
        AssignmentSite(IASTStatement stmt, IASTNode assignNode, boolean wasRead) {
            this.stmt = stmt;
            this.assignNode = assignNode;
            this.wasRead = wasRead;
        }
    }

    @SuppressWarnings("unused")
    private static List<AssignmentSite> unused() { return List.of(); }
}
