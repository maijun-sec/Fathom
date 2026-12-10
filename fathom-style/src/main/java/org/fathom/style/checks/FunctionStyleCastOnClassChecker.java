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

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashSet;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTCastExpression;
import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPClassType;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "function-style-cast-on-class".
 *
 * <p>Detects: a function-style cast applied to a class type.</p>
 *
 * <p>The functional notation {@code Point(1, 2)} reads like a constructor call
 * but is a conversion: the reader cannot tell from the expression alone
 * whether a constructor, a converting constructor or an aggregate
 * initialisation is involved. The rule reports the notation, not the
 * conversion itself.</p>
 *
 * <p>CDT parses the functional notation as a call whose callee names a class,
 * so the rule listens for calls as well as for cast nodes: a call with a
 * single argument whose callee is the name of a class declared in the same
 * translation unit is the functional cast.</p>
 */
public final class FunctionStyleCastOnClassChecker extends AbstractStyleCheck {

    /** The class names declared in the translation unit, built on first use. */
    private Set<String> classNames;

    public FunctionStyleCastOnClassChecker() {
        super("function-style-cast-on-class", "function-style cast applied to a class type",
                REQUIRED, IASTCastExpression.class, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTCastExpression cast) {
            checkCast(cast, ctx);
            return;
        }
        if (node instanceof IASTFunctionCallExpression call) {
            checkCall(call, ctx);
        }
    }

    /**
     * A cast node written in the functional notation: the type name comes
     * first and is followed by a parenthesised argument list.
     */
    private void checkCast(IASTCastExpression cast, StyleContext ctx) {
        IType target = targetType(cast);
        if (target == null) return;
        if (!isClassType(target)) return;
        String text = StyleContext.textOf(cast);
        if (text.isEmpty() || text.startsWith("(")) return;
        flag(ctx, cast, "function-style cast applied to a class type");
    }

    /** A call whose callee names a class: the functional cast notation. */
    private void checkCall(IASTFunctionCallExpression call, StyleContext ctx) {
        IASTInitializerClause[] args = call.getArguments();
        if (args == null || args.length != 1) return;
        IASTExpression callee = call.getFunctionNameExpression();
        if (!(callee instanceof IASTIdExpression id)) return;
        IASTName name = id.getName();
        if (name == null) return;
        String simple = simpleName(name.getRawSignature());
        if (simple.isEmpty()) return;
        if (!classNamesOf(ctx).contains(simple)) return;
        flag(ctx, call, "function-style cast applied to a class type");
    }

    private static IType targetType(IASTCastExpression cast) {
        try {
            return cast.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private static boolean isClassType(IType type) {
        IType current = type;
        for (int i = 0; i < 8 && current instanceof ITypedef typedef; i++) {
            IType next = typedef.getType();
            if (next == null) return false;
            current = next;
        }
        return current instanceof ICPPClassType;
    }

    /** The class names declared in the translation unit, built once per run. */
    private Set<String> classNamesOf(StyleContext ctx) {
        if (classNames == null) {
            classNames = new HashSet<>();
            collectClassNames(ctx.unit());
        }
        return classNames;
    }

    private void collectClassNames(IASTNode node) {
        if (node == null) return;
        if (node instanceof IASTSimpleDeclaration declaration) {
            IASTCompositeTypeSpecifier specifier =
                    declaration.getDeclSpecifier() instanceof IASTCompositeTypeSpecifier composite
                            ? composite : null;
            if (specifier != null) {
                IASTName name = specifier.getName();
                if (name != null) {
                    String simple = simpleName(name.getRawSignature());
                    if (!simple.isEmpty()) classNames.add(simple);
                }
            }
        }
        Deque<IASTNode> stack = new ArrayDeque<>();
        for (IASTNode child : node.getChildren()) {
            if (child != null) stack.push(child);
        }
        while (!stack.isEmpty()) {
            IASTNode current = stack.pop();
            collectClassNames(current);
        }
    }

    /** The last component of a possibly qualified name. */
    private static String simpleName(String raw) {
        if (raw == null) return "";
        String text = raw.trim();
        int scope = text.lastIndexOf("::");
        if (scope >= 0) text = text.substring(scope + 2);
        return text.trim();
    }
}
