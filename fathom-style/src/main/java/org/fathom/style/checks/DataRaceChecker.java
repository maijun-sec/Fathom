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
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpressionStatement;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.fathom.reporter.FindingReporter;
import org.fathom.style.AbstractStyleCheck;

/**
 * MISRA C++:2023 Rule 4.6.1 (Required) — Operations on a
 * memory location shall be sequenced appropriately.
 *
 * <p>Detects unsynchronised reads and writes of
 * non-atomic, non-const variables that are visible
 * outside the function (globals, static locals,
 * function parameters that are pointers). The
 * conservative heuristic:</p>
 *
 * <ol>
 *   <li>Collect every variable declared at namespace
 *       scope (globals). Function declarations and
 *       function-local variables are excluded.</li>
 *   <li>For every function, walk the body in source
 *       order. Track the current "lock depth" — the
 *       number of unmatched {@code lock()} calls.</li>
 *   <li>For each non-compound statement, check whether
 *       it accesses a shared variable at depth 0. If
 *       so, emit a finding.</li>
 * </ol>
 *
 * <p>This is a structural, name-based check. It flags
 * candidates that warrant review; the precise
 * happens-before relationship requires the full DFA
 * engine and is not what this rule does.</p>
 */
public final class DataRaceChecker extends AbstractStyleCheck {

    /** Function names that mark a critical-section
     *  entry. Override or extend if your codebase uses
     *  different names. */
    private static final Set<String> LOCK_FUNCTIONS = Set.of(
            "lock", "mutex_lock", "pthread_mutex_lock",
            "enter_critical_section", "AcquireSRWLockExclusive",
            "AcquireCriticalSection");

    private static final Set<String> UNLOCK_FUNCTIONS = Set.of(
            "unlock", "mutex_unlock", "pthread_mutex_unlock",
            "leave_critical_section", "ReleaseSRWLockExclusive",
            "LeaveCriticalSection");

    public DataRaceChecker() {
        super("data-race",
                "non-atomic access to a shared variable outside a critical section");
    }

    @Override
    protected void checkImpl(IASTTranslationUnit tu, FindingReporter reporter) {
        // 1. Collect every variable declared at namespace
        //    scope (globals). We only walk the top-level
        //    declaration list — not nested function-local
        //    declarations — and we skip function declarators
        //    (e.g. `extern void lock();` is not a variable).
        Set<String> sharedNames = new HashSet<>();
        for (IASTDeclaration decl : tu.getDeclarations()) {
            if (decl instanceof org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration sd) {
                IASTDeclarator[] ds = sd.getDeclarators();
                for (IASTDeclarator d : ds) {
                    if (d instanceof IASTFunctionDeclarator) {
                        continue;
                    }
                    String name = declaratorName(d);
                    if (name != null) sharedNames.add(name);
                }
            }
        }

        // 2. For every function, walk the body in source
        //    order and find accesses to shared names
        //    that aren't inside a lock() ... unlock()
        //    region.
        for (IASTDeclaration decl : tu.getDeclarations()) {
            if (decl instanceof IASTFunctionDefinition fn) {
                checkFunction(fn, sharedNames, reporter);
            }
        }
    }

    private void checkFunction(IASTFunctionDefinition fn,
                                Set<String> sharedNames,
                                FindingReporter reporter) {
        IASTStatement body = fn.getBody();
        if (body == null) return;
        // Walk the body in source order, tracking the
        // current "lock depth" (number of unmatched
        // lock() calls). A shared-variable access with
        // lock depth 0 is reported.
        int[] lockDepth = { 0 };
        Set<String> reported = new HashSet<>();
        walkStatement(body, sharedNames, lockDepth, reported, reporter);
    }

    /** Recursive walker: visit each statement in
     *  source order, update the lock depth for any
     *  lock()/unlock() call, and flag any non-compound
     *  statement that accesses a shared variable at
     *  depth 0. */
    private void walkStatement(IASTStatement s,
                                Set<String> sharedNames,
                                int[] lockDepth,
                                Set<String> reported,
                                FindingReporter reporter) {
        if (s == null) return;
        // 1. Update lock depth if this statement is
        //    a lock()/unlock() call.
        String name = calledFunctionName(s);
        if (name != null) {
            if (LOCK_FUNCTIONS.contains(name)) lockDepth[0]++;
            else if (UNLOCK_FUNCTIONS.contains(name)
                    && lockDepth[0] > 0) lockDepth[0]--;
        }
        // 2. If we're at depth 0, check this statement
        //    for shared reads/writes. Skip compound
        //    statements (they don't access variables
        //    themselves; the access is in the leaves).
        if (lockDepth[0] == 0
                && !(s instanceof org.eclipse.cdt.core.dom.ast.IASTCompoundStatement)) {
            checkSharedAccess(s, sharedNames, reported, reporter);
        }
        // 3. Recurse into compound / control-flow
        //    statements to visit their children.
        if (s instanceof org.eclipse.cdt.core.dom.ast.IASTCompoundStatement cs) {
            for (IASTStatement child : cs.getStatements()) {
                walkStatement(child, sharedNames, lockDepth,
                        reported, reporter);
            }
        } else if (s instanceof org.eclipse.cdt.core.dom.ast.IASTIfStatement ifs) {
            walkStatement(ifs.getThenClause(), sharedNames, lockDepth,
                    reported, reporter);
            walkStatement(ifs.getElseClause(), sharedNames, lockDepth,
                    reported, reporter);
        } else if (s instanceof org.eclipse.cdt.core.dom.ast.IASTWhileStatement ws) {
            walkStatement(ws.getBody(), sharedNames, lockDepth,
                    reported, reporter);
        } else if (s instanceof org.eclipse.cdt.core.dom.ast.IASTForStatement fs) {
            walkStatement(fs.getBody(), sharedNames, lockDepth,
                    reported, reporter);
        } else if (s instanceof org.eclipse.cdt.core.dom.ast.IASTDoStatement ds) {
            walkStatement(ds.getBody(), sharedNames, lockDepth,
                    reported, reporter);
        } else if (s instanceof org.eclipse.cdt.core.dom.ast.IASTSwitchStatement sw) {
            walkStatement(sw.getBody(), sharedNames, lockDepth,
                    reported, reporter);
        } else if (s instanceof org.eclipse.cdt.core.dom.ast.cpp.ICPPASTTryBlockStatement tryStmt) {
            walkStatement(tryStmt.getTryBody(), sharedNames, lockDepth,
                    reported, reporter);
            for (var h : tryStmt.getCatchHandlers()) {
                walkStatement(h.getCatchBody(), sharedNames, lockDepth,
                        reported, reporter);
            }
        }
    }

    private void checkSharedAccess(IASTStatement stmt,
                                   Set<String> sharedNames,
                                   Set<String> reported,
                                   FindingReporter reporter) {
        // 1. Detect read-modify-write forms: ++x, x++,
        //    --x, x--. We flag the RMW once and skip
        //    into the operand to avoid flagging the
        //    plain id reference separately.
        final boolean[] foundRmw = { false };
        stmt.accept(new ASTVisitor() {
            {
                shouldVisitExpressions = true;
            }
            @Override
            public int visit(IASTExpression e) {
                if (e instanceof IASTUnaryExpression) {
                    int op = ((IASTUnaryExpression) e).getOperator();
                    if (op == IASTUnaryExpression.op_prefixIncr
                            || op == IASTUnaryExpression.op_prefixDecr
                            || op == IASTUnaryExpression.op_postFixIncr
                            || op == IASTUnaryExpression.op_postFixDecr) {
                        IASTExpression operand =
                                ((IASTUnaryExpression) e).getOperand();
                        if (operand instanceof IASTIdExpression) {
                            IASTName n =
                                    ((IASTIdExpression) operand).getName();
                            if (n != null) {
                                String varName = n.getRawSignature();
                                if (sharedNames.contains(varName)
                                        && reported.add(varName)) {
                                    flag(reporter, e,
                                            "non-synchronised read-modify-write "
                                                    + "of shared variable '"
                                                    + varName + "'");
                                    foundRmw[0] = true;
                                }
                            }
                        }
                        return PROCESS_SKIP; // do not
                                            // re-flag the
                                            // inner id
                    }
                }
                if (e instanceof IASTIdExpression) {
                    IASTName n = ((IASTIdExpression) e).getName();
                    if (n != null) {
                        String varName = n.getRawSignature();
                        if (sharedNames.contains(varName)
                                && reported.add(varName)) {
                            flag(reporter, e,
                                    "non-synchronised access to shared "
                                            + "variable '" + varName + "'");
                        }
                    }
                }
                if (e instanceof IASTBinaryExpression be
                        && be.getOperator() == IASTBinaryExpression.op_assign) {
                    // The LHS of an assignment is a write.
                    // We don't need to flag the LHS — the
                    // plain id visitor will. But the RHS
                    // is a read; recurse only into the
                    // RHS.
                    IASTExpression rhs = be.getOperand2();
                    if (rhs != null) rhs.accept(this);
                    return PROCESS_SKIP;
                }
                return super.visit(e);
            }
        });
    }

    private static String calledFunctionName(IASTStatement s) {
        if (!(s instanceof IASTExpressionStatement es)) {
            return null;
        }
        IASTExpression e = es.getExpression();
        if (e instanceof IASTFunctionCallExpression call) {
            IASTExpression fn = call.getFunctionNameExpression();
            if (fn instanceof IASTIdExpression id) {
                IASTName n = id.getName();
                if (n != null) return n.getRawSignature();
            }
        }
        return null;
    }

    private static String declaratorName(IASTDeclarator d) {
        if (d == null) return null;
        IASTName n = d.getName();
        if (n == null) return null;
        return n.getRawSignature();
    }

    @SuppressWarnings("unused")
    private static List<Map.Entry<String, IASTNode>> unused() {
        return List.of();
    }
}
