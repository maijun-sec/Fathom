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
import org.eclipse.cdt.core.dom.ast.IASTBreakStatement;
import org.eclipse.cdt.core.dom.ast.IASTCaseStatement;
import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTContinueStatement;
import org.eclipse.cdt.core.dom.ast.IASTDefaultStatement;
import org.eclipse.cdt.core.dom.ast.IASTGotoStatement;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;

import java.util.List;

/**
 * CWE-484: omitted {@code break} in a switch case.
 *
 * <p>Walks every {@code IASTSwitchStatement}. The case body
 * is the sequence of statements between a {@code case} and
 * the next {@code case} / {@code default} — there is no
 * {@code IASTCaseStatement.getBody()} method. We slice the
 * switch body into per-case ranges and flag each non-final,
 * non-empty case that does not end with
 * {@code break} / {@code return} / {@code continue} /
 * {@code goto}.</p>
 *
 * <p>Heuristic (intentionally conservative — better to miss
 * one than to flag a correctly-handled fall-through):</p>
 * <ul>
 *   <li>Empty case bodies (a {@code case} followed
 *       immediately by another {@code case}) are intentional
 *       fall-through, NOT flagged.</li>
 *   <li>The last case / case-before-default is not flagged
 *       even if it has no break — falling out of the switch
 *       is intentional.</li>
 *   <li>A case ending in {@code break} / {@code return} /
 *       {@code continue} / {@code goto} is not flagged.</li>
 * </ul>
 */
public final class OmittedBreakChecker extends StyleChecker {

    public OmittedBreakChecker() {
        super("fathom:CWE-484", "Omitted break in switch");
    }

    @Override
    public void check(IASTTranslationUnit tu, FindingReporter reporter) {
        tu.accept(new ASTVisitor() {
            {
                shouldVisitStatements = true;
            }
            @Override
            public int visit(IASTStatement stmt) {
                if (!(stmt instanceof IASTSwitchStatement sw)) {
                    return super.visit(stmt);
                }
                checkSwitch(sw, reporter);
                return super.visit(sw);
            }
        });
    }

    private static void checkSwitch(IASTSwitchStatement sw,
                                    FindingReporter reporter) {
        List<IASTStatement> body = flatten(sw.getBody());
        // Slice the body into per-case ranges. A case range
        // starts at the case / default and ends right before
        // the next case / default / end-of-switch.
        IASTStatement[] arr = body.toArray(new IASTStatement[0]);
        int n = arr.length;
        int caseStart = -1;
        String caseLabel = null;
        for (int i = 0; i <= n; i++) {
            IASTStatement s = i < n ? arr[i] : null;
            boolean isCaseOrDefault = s instanceof IASTCaseStatement
                    || s instanceof IASTDefaultStatement;
            if (isCaseOrDefault) {
                if (caseStart >= 0) {
                    int caseEnd = i;
                    // The case just before a default is allowed to
                    // fall through into default — that is normal C
                    // idiom, not a bug. We report the case BEFORE
                    // the default, but only if its body is non-empty
                    // and does not end with a terminator.
                    if (!(s instanceof IASTDefaultStatement)) {
                        handleCaseRange(reporter, arr, caseStart,
                                caseEnd, caseLabel, caseStart == n - 1);
                    }
                }
                if (s instanceof IASTCaseStatement cs) {
                    caseStart = i;
                    caseLabel = caseLabelOf(cs);
                } else if (s instanceof IASTDefaultStatement) {
                    caseStart = i;
                    caseLabel = "<default>";
                }
            }
        }
    }

    /** Inspect {@code arr[caseStart..caseEnd)} (the statements
     *  belonging to the case at index caseStart). The
     *  {@code isLast} flag is true for the final case in
     *  the switch. */
    private static void handleCaseRange(FindingReporter reporter,
                                        IASTStatement[] arr,
                                        int caseStart, int caseEnd,
                                        String caseLabel,
                                        boolean isLast) {
        // Empty case body → intentional fall-through.
        if (caseEnd - caseStart <= 1) return;
        if (isLast) return; // fall out is intentional
        IASTStatement last = arr[caseEnd - 1];
        if (isTerminator(last)) return;
        reporter.report(new Finding(
                Finding.Kind.OMITTED_BREAK,
                Finding.Severity.MEDIUM,
                "Switch case '" + caseLabel
                        + "' falls through (no break / return / "
                        + "continue / goto; CWE-484).",
                /* function */ null,
                /* atInstruction */ null,
                DangerousFunctionChecker.locationOf(last),
                /* counterexample */ null));
    }

    private static boolean isTerminator(IASTStatement s) {
        return s instanceof IASTBreakStatement
                || s instanceof IASTReturnStatement
                || s instanceof IASTContinueStatement
                || s instanceof IASTGotoStatement;
    }

    private static String caseLabelOf(IASTCaseStatement cs) {
        if (cs.getExpression() == null) return "<case>";
        String raw = cs.getExpression().getRawSignature();
        return raw == null ? "<case>" : raw;
    }

    private static List<IASTStatement> flatten(IASTStatement body) {
        if (body == null) return List.of();
        if (body instanceof IASTCompoundStatement cs) {
            return List.of(cs.getStatements());
        }
        return List.of(body);
    }
}
