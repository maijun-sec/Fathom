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
package io.github.maijunsec.fathom.style.checks;

import java.util.HashSet;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "unused-parameter".
 *
 * <p>Detects: a named parameter that the function body never mentions.</p>
 *
 * <p>Covers MISRA C++:2023 rule 0.2.2 (Required): a named parameter shall be
 * used at least once.</p>
 *
 * <h2>Scope</h2>
 *
 * <p>An unnamed parameter is not reported: the author has already said that
 * the value is not needed.</p>
 *
 * <p>A parameter that the body only writes to still counts as used here; a
 * write without a read is a different defect and has its own rule.</p>
 */
public final class UnusedParameterChecker extends AbstractStyleCheck {

    public UnusedParameterChecker() {
        super("unused-parameter", "parameter is never used in the function body",
                REQUIRED, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition fn)) return;
        if (!(fn.getDeclarator() instanceof IASTStandardFunctionDeclarator fd)) return;
        IASTParameterDeclaration[] params = fd.getParameters();
        if (params.length == 0) return;
        Set<String> used = usedNames(fn);
        for (IASTParameterDeclaration param : params) {
            String name = parameterName(param);
            if (name == null) continue;               // an unnamed parameter
            if (used.contains(name)) continue;
            flag(ctx, param, "parameter '" + name + "' is never used");
        }
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** The names the body of a function mentions. */
    private static Set<String> usedNames(IASTFunctionDefinition fn) {
        Set<String> names = new HashSet<>();
        if (fn.getBody() == null) return names;
        fn.getBody().accept(new ASTVisitor() {
            {
                shouldVisitExpressions = true;
            }
            @Override
            public int visit(IASTExpression expr) {
                if (expr instanceof IASTIdExpression id) {
                    IASTName name = id.getName();
                    if (name != null) {
                        String raw = name.getRawSignature();
                        if (raw != null && !raw.isEmpty()) names.add(raw);
                    }
                }
                return super.visit(expr);
            }
        });
        return names;
    }

    /** The declared name of a parameter, or {@code null}. */
    private static String parameterName(IASTParameterDeclaration param) {
        if (param.getDeclarator() == null) return null;
        IASTName name = param.getDeclarator().getName();
        if (name == null) return null;
        String raw = name.getRawSignature();
        return (raw == null || raw.isEmpty()) ? null : raw;
    }
}
