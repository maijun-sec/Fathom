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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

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
 * Content-derived rule id: "incorrect-number-of-arguments".
 *
 * <p>Detects: a call whose argument list does not fit the parameter list of
 * the function it calls - too few arguments, or too many for a function that
 * does not take a variadic argument list.</p>
 *
 * <p>Covers MISRA C++:2023 rule 8.2.11 (Required).</p>
 *
 * <h2>Scope</h2>
 *
 * <p>Only the functions declared in this translation unit are known, so only
 * the calls to them are checked. A call to a function of an included header
 * is not reported.</p>
 */
public final class IncorrectNumberOfArgumentsChecker extends AbstractStyleCheck {

    /** The parameter counts of the functions declared in the unit. */
    private Map<String, List<int[]>> signatures = Map.of();

    public IncorrectNumberOfArgumentsChecker() {
        super("incorrect-number-of-arguments", "call has the wrong number of arguments",
                REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void init(StyleContext ctx) {
        Map<String, List<int[]>> map = new LinkedHashMap<>();
        ctx.unit().accept(new ASTVisitor() {
            {
                shouldVisitDeclarations = true;
            }
            @Override
            public int visit(IASTDeclaration decl) {
                if (decl instanceof IASTSimpleDeclaration sd) {
                    for (IASTDeclarator d : sd.getDeclarators()) {
                        if (!(d instanceof IASTStandardFunctionDeclarator fd)) continue;
                        IASTName name = fd.getName();
                        if (name == null) continue;
                        String raw = name.getRawSignature();
                        if (raw == null || raw.isEmpty()) continue;
                        map.computeIfAbsent(raw, k -> new ArrayList<>())
                                .add(new int[] { fd.getParameters().length,
                                        fd.takesVarArgs() ? 1 : 0 });
                    }
                }
                return super.visit(decl);
            }
        });
        signatures = map;
    }

    @Override
    public void finish(StyleContext ctx) {
        signatures = Map.of();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        String name = calleeName(call);
        if (name == null) return;
        List<int[]> candidates = signatures.get(name);
        if (candidates == null || candidates.isEmpty()) return;
        int given = call.getArguments().length;
        for (int[] signature : candidates) {
            int fixed = signature[0];
            boolean variadic = signature[1] != 0;
            if (variadic ? given >= fixed : given == fixed) return;
        }
        flag(ctx, call, "call to '" + name + "' passes " + given
                + " arguments, which does not fit its declaration");
    }

    /** The plain name a call resolves to, or {@code null}. */
    private static String calleeName(IASTFunctionCallExpression call) {
        IASTExpression fnExpr = call.getFunctionNameExpression();
        if (!(fnExpr instanceof IASTIdExpression id)) return null;
        IASTName name = id.getName();
        if (name == null || name.isQualified()) return null;
        String raw = name.getRawSignature();
        return (raw == null || raw.isEmpty()) ? null : raw;
    }
}
