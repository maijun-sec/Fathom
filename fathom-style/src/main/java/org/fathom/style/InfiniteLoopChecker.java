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
import org.eclipse.cdt.core.dom.ast.IASTBreakStatement;
import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTDoStatement;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNullStatement;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;

import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;

/**
 * CWE-835: infinite loop.
 *
 * <p>Detects three patterns:</p>
 * <ol>
 *   <li>{@code for (;;)} / {@code for (; 1;)} /
 *       {@code for (; true;)} — the C / C++ idiom for an
 *       infinite loop. Flagged when the body has no
 *       {@code break} or {@code return} that can break out of
 *       the loop.</li>
 *   <li>{@code while (1)} / {@code while (true)} / {@code while (0 == 0)}
 *       — same check, same flagging rule.</li>
 *   <li>{@code do { ... } while (1)} / {@code do { ... } while (true)}
 *       — same check, same flagging rule.</li>
 * </ol>
 *
 * <p>Heuristic (intentionally conservative): we don't model
 * control flow precisely — any {@code break} or {@code return}
 * in the body suppresses the warning. If the loop reads
 * {@code setjmp} / {@code longjmp} / {@code exit()} the loop
 * exit is implicit; we don't analyse those.</p>
 */
public final class InfiniteLoopChecker extends StyleChecker {

    public InfiniteLoopChecker() {
        super("fathom:CWE-835", "Infinite loop");
    }

    @Override
    public void check(IASTTranslationUnit tu, FindingReporter reporter) {
        tu.accept(new ASTVisitor() {
            {
                shouldVisitStatements = true;
            }
            @Override
public int visit(IASTStatement stmt) {
                  if (stmt instanceof IASTForStatement fors) {
                      if (isInfiniteFor(fors) && !hasBreakOrReturn(fors.getBody())) {
                        flag(reporter, stmt, "for (;;)");
                    }
                } else if (stmt instanceof IASTWhileStatement wh) {
                    if (isInfiniteWhile(wh.getCondition())
                            && !hasBreakOrReturn(wh.getBody())) {
                        flag(reporter, stmt, "while (true)");
                    }
                } else if (stmt instanceof IASTDoStatement ds) {
                    if (isInfiniteWhile(ds.getCondition())
                            && !hasBreakOrReturn(ds.getBody())) {
                        flag(reporter, stmt, "do { ... } while (true)");
                    }
                }
                return super.visit(stmt);
            }
        });
    }

    // ─────────────────────── helpers ───────────────────────

    /** {@code for (init; cond; iter)} is infinite when
     *  {@code init} and {@code iter} are empty and
     *  {@code cond} is absent, "1", or "true". */
private static boolean isInfiniteFor(IASTForStatement fors) {
          // For `for (;;)` the parser exposes the empty slots as
          // IASTNullStatement rather than null. Treat NullStatement
          // (and missing) as "no clause".
          IASTStatement init = fors.getInitializerStatement();
          if (init != null && !(init instanceof IASTNullStatement)) return false;
          IASTExpression iter = fors.getIterationExpression();
          if (iter != null) return false;
          return isInfiniteCond(fors.getConditionExpression());
      }

    private static boolean isInfiniteWhile(IASTExpression cond) {
        return isInfiniteCond(cond);
    }

    /** A condition is infinite when it is absent, the
     *  literal "1" or "true" (or the negation of those, but
     *  we keep it simple and only accept the positive form). */
    private static boolean isInfiniteCond(IASTExpression e) {
        if (e == null) return true;
        if (e instanceof IASTLiteralExpression lit) {
            String v = lit.getRawSignature();
            return "1".equals(v) || "true".equals(v);
        }
        // !(0) — boolean true via double negation
        if (e instanceof IASTUnaryExpression ue
                && ue.getOperator() == IASTUnaryExpression.op_not
                && ue.getOperand() instanceof IASTUnaryExpression inn
                && inn.getOperator() == IASTUnaryExpression.op_not) {
            return isInfiniteCond(inn.getOperand());
        }
        // (0 == 0)
        if (e instanceof IASTBinaryExpression be
                && be.getOperator() == IASTBinaryExpression.op_equals) {
            return isZero(be.getOperand1())
                    && isZero(be.getOperand2());
        }
        return false;
    }

    private static boolean isZero(IASTExpression e) {
        if (e instanceof IASTLiteralExpression lit) {
            String v = lit.getRawSignature();
            return "0".equals(v);
        }
        return false;
    }

    /** Does the body contain a {@code break} or {@code return}
     *  that breaks out of the immediate loop? Conservative: we
     *  only look for a top-level break / return, not breaks
     *  inside nested control flow. */
    private static boolean hasBreakOrReturn(IASTStatement body) {
        if (body == null) return false;
        if (body instanceof IASTBreakStatement) return true;
        if (body instanceof IASTReturnStatement) return true;
        if (body instanceof IASTCompoundStatement cs) {
            IASTStatement[] stmts = cs.getStatements();
            for (IASTStatement s : stmts) {
                if (hasBreakOrReturn(s)) return true;
            }
        }
        if (body instanceof IASTIfStatement ifs) {
            // `if (cond) break;` — the if as a whole may or may not
            // break out of the loop, but the conservative answer
            // for "do we definitely break?" is no. However, if the
            // then-branch is a compound of just break/return, treat
            // the whole if as a definite break. This is the pattern
            // the CWE-835 guarded-loop test exercises.
            if (hasBreakOrReturn(ifs.getThenClause())) {
                IASTStatement elseClause = ifs.getElseClause();
                if (elseClause == null || hasBreakOrReturn(elseClause)) {
                    return true;
                }
            }
        }
        return false;
    }

    private void flag(FindingReporter reporter, IASTStatement stmt,
                       String pattern) {
        reporter.report(new Finding(
                Finding.Kind.INFINITE_LOOP,
                Finding.Severity.LOW,
                "Infinite loop ('" + pattern + "') with no break / return "
                        + "in the body (CWE-835).",
                /* function */ null,
                /* atInstruction */ null,
                DangerousFunctionChecker.locationOf(stmt),
                /* counterexample */ null));
    }
}
