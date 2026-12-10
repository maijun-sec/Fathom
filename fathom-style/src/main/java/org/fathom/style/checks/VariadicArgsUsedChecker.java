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

import java.util.LinkedHashSet;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "variadic-args-used".
 *
 * <p>Detects: the use of the variadic argument list of a function - a call
 * that passes arguments to the {@code ...} of a variadic parameter, and a
 * reference to a variadic function that is not a call.</p>
 *
 * <p>Covers MISRA C++:2023 rule 21.10.1 (Required): the variadic argument
 * list is not type checked, so the values that reach it have to be read out
 * by hand.</p>
 *
 * <h2>Scope</h2>
 *
 * <p>Only the functions declared in this translation unit are known to be
 * variadic. A call to a variadic function that comes from an included header
 * is not reported, because the parser does not read the header.</p>
 */
public final class VariadicArgsUsedChecker extends AbstractStyleCheck {

    /** The names of the variadic functions declared in the unit. */
    private Set<String> variadicNames = Set.of();

    public VariadicArgsUsedChecker() {
        super("variadic-args-used", "variadic argument list is used",
                REQUIRED, IASTFunctionCallExpression.class, IASTName.class);
    }

    @Override
    public void init(StyleContext ctx) {
        Set<String> names = new LinkedHashSet<>();
        ctx.unit().accept(new ASTVisitor() {
            {
                shouldVisitDeclarations = true;
            }
            @Override
            public int visit(IASTDeclaration decl) {
                if (decl instanceof IASTSimpleDeclaration sd) {
                    for (IASTDeclarator d : sd.getDeclarators()) {
                        if (!(d instanceof IASTStandardFunctionDeclarator fd)) continue;
                        if (!fd.takesVarArgs()) continue;
                        IASTName name = fd.getName();
                        if (name == null) continue;
                        String raw = name.getRawSignature();
                        if (raw != null && !raw.isEmpty()) names.add(raw);
                    }
                }
                return super.visit(decl);
            }
        });
        variadicNames = names;
    }

    @Override
    public void finish(StyleContext ctx) {
        variadicNames = Set.of();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFunctionCallExpression call) {
            String name = calleeName(call);
            if (name == null || !variadicNames.contains(name)) return;
            flag(ctx, call, "call passes arguments to the variadic parameter of '"
                    + name + "'");
            return;
        }
        if (node instanceof IASTName name) {
            if (!isUse(name)) return;
            String raw = name.getRawSignature();
            if (raw == null || !variadicNames.contains(raw)) return;
            flag(ctx, name, "variadic function '" + raw + "' is used");
        }
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** The plain name a call resolves to, or {@code null}. */
    private static String calleeName(IASTFunctionCallExpression call) {
        IASTExpression fnExpr = call.getFunctionNameExpression();
        if (!(fnExpr instanceof IASTIdExpression id)) return null;
        IASTName name = id.getName();
        if (name == null || name.isQualified()) return null;
        String raw = name.getRawSignature();
        return (raw == null || raw.isEmpty()) ? null : raw;
    }

    /**
     * Whether a name is a use of a function rather than its declaration, and
     * is not the callee of a call - the call form is reported by the call
     * visit.
     */
    private static boolean isUse(IASTName name) {
        IASTNode parent = name.getParent();
        if (!(parent instanceof IASTIdExpression id)) return false;
        IASTNode grandParent = id.getParent();
        if (grandParent instanceof IASTFunctionCallExpression call) {
            return call.getFunctionNameExpression() != id;
        }
        return true;
    }
}
