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
import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTDefaultStatement;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;

/**
 * CWE-478: missing default case in a switch statement.
 *
 * <p>Walks every {@code IASTSwitchStatement} and checks whether
 * its body contains an {@code IASTDefaultStatement}. Switches
 * without a default branch silently fall through when no
 * case matches, which is a common source of bugs in
 * control-flow-heavy code (parsers, state machines, protocol
 * stacks).</p>
 *
 * <p>Excludes enums (where the C standard requires the
 * compiler to handle every value, so the missing-default
 * case is usually caught by the enum-exhaustiveness checker
 * in another pass).</p>
 */
public final class MissingDefaultCaseChecker extends StyleChecker {

    public MissingDefaultCaseChecker() {
        super("fathom:CWE-478", "Missing default case in switch");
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
                IASTStatement body = sw.getBody();
                boolean hasDefault = bodyHasDefault(body);
                if (hasDefault) return super.visit(sw);

                String ctrl = safeName(sw.getControllerExpression());
                reporter.report(new Finding(
                        Finding.Kind.MISSING_DEFAULT_CASE,
                        Finding.Severity.MEDIUM,
                        "Switch on '" + ctrl
                                + "' has no default branch (CWE-478).",
                        /* function */ null,
                        /* atInstruction */ null,
                        DangerousFunctionChecker.locationOf(sw),
                        /* counterexample */ null));
                return super.visit(sw);
            }
        });
    }

    private static boolean bodyHasDefault(IASTStatement body) {
        if (body == null) return false;
        if (body instanceof IASTDefaultStatement) return true;
        if (body instanceof IASTCompoundStatement cs) {
            for (IASTStatement s : cs.getStatements()) {
                if (s instanceof IASTDefaultStatement) return true;
            }
        }
        return false;
    }

    /** Best-effort textual render of the switch
     *  controller expression. Used only for the message. */
    private static String safeName(org.eclipse.cdt.core.dom.ast.IASTExpression e) {
        if (e == null) return "<expr>";
        String raw = e.getRawSignature();
        return raw == null ? "<expr>" : raw;
    }
}
