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
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPointerOperator;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "return-local-pointer".
 *
 * <p>Detects: a function that returns the address of one of its own local
 * variables. The variable dies when the function returns, so the pointer the
 * caller receives dangles.</p>
 *
 * <p>Covers MISRA C++:2023 rule 6.8.2 (Mandatory).</p>
 *
 * <h2>Scope</h2>
 *
 * <p>Only the variables that the function declares itself are reported. The
 * address of a parameter, of a file scope variable or of a member of the
 * enclosing class outlives the call and is accepted.</p>
 */
public final class ReturnLocalPointerChecker extends AbstractStyleCheck {

    public ReturnLocalPointerChecker() {
        super("return-local-pointer", "function returns a pointer to a local variable",
                MANDATORY, IASTReturnStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTReturnStatement ret)) return;
        IASTExpression value = ret.getReturnValue();
        if (value == null) return;
        if (!(value instanceof IASTUnaryExpression un)) return;
        if (un.getOperator() != IASTUnaryExpression.op_amper) return;
        IASTExpression operand = un.getOperand();
        if (!(operand instanceof IASTIdExpression id)) return;
        IASTName name = id.getName();
        if (name == null) return;
        String raw = name.getRawSignature();
        if (raw == null || raw.isEmpty()) return;
        IASTNode fn = StyleContext.enclosingFunction(ret);
        if (!(fn instanceof IASTFunctionDefinition fd)) return;
        if (!returnsPointer(fd)) return;
        if (!localNames(fd).contains(raw)) return;
        flag(ctx, ret, "function returns a pointer to the local variable '" + raw + "'");
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Whether a function declares a pointer as its return type. */
    private static boolean returnsPointer(IASTFunctionDefinition fn) {
        if (fn.getDeclarator() == null) return false;
        for (IASTPointerOperator op : fn.getDeclarator().getPointerOperators()) {
            if ("*".equals(op.getRawSignature())) return true;
        }
        return false;
    }

    /** The names of the variables the function declares itself. */
    private static Set<String> localNames(IASTFunctionDefinition fn) {
        Set<String> names = new HashSet<>();
        if (fn.getBody() == null) return names;
        fn.getBody().accept(new ASTVisitor() {
            {
                shouldVisitDeclarations = true;
            }
            @Override
            public int visit(IASTDeclaration decl) {
                if (decl instanceof IASTSimpleDeclaration sd) {
                    for (IASTDeclarator d : sd.getDeclarators()) {
                        if (d == null || d instanceof IASTFunctionDeclarator) continue;
                        IASTName name = d.getName();
                        if (name == null) continue;
                        String raw = name.getRawSignature();
                        if (raw != null && !raw.isEmpty()) names.add(raw);
                    }
                }
                return super.visit(decl);
            }
        });
        return names;
    }
}
