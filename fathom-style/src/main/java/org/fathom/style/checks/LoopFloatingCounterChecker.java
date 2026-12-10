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

import org.eclipse.cdt.core.dom.ast.IASTDeclarationStatement;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.IVariable;
import org.eclipse.cdt.core.dom.ast.IBasicType;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "loop-floating-counter".
 *
 * <p>Detects: a loop counter of floating type.</p>
 *
 * <p>A floating counter never reaches its bound exactly, so the loop
 * either ends one step too late or needs a tolerance nobody can see in
 * the source. The rule looks at the variable the head of the loop
 * declares and at the variables the condition reads.</p>
 */
public final class LoopFloatingCounterChecker extends AbstractStyleCheck {

    public LoopFloatingCounterChecker() {
        super("loop-floating-counter", "loop counter of floating type",
              REQUIRED, IASTForStatement.class, IASTWhileStatement.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTForStatement stmt) {
            if (hasFloatingCounter(stmt.getInitializerStatement(), stmt.getConditionExpression())) {
                flag(ctx, stmt, "loop counter is of floating type");
            }
            return;
        }
        if (node instanceof IASTWhileStatement stmt) {
            if (hasFloatingCounter(null, stmt.getCondition())) {
                flag(ctx, stmt, "loop counter is of floating type");
            }
        }
    }

    /** True when the counter or one of the variables of the condition floats. */
    private static boolean hasFloatingCounter(IASTStatement init, IASTExpression condition) {
        if (init instanceof IASTDeclarationStatement declaration) {
            if (declaration.getDeclaration() instanceof IASTSimpleDeclaration simple) {
                for (IASTDeclarator declarator : simple.getDeclarators()) {
                    if (isFloatingTypeName(simple.getDeclSpecifier().getRawSignature())) {
                        return true;
                    }
                    IASTName name = declarator.getName();
                    if (name != null && hasFloatingVariable(name)) return true;
                }
            }
        }
        if (condition == null) return false;
        if (isFloatingType(condition.getExpressionType())) return true;
        return hasFloatingVariable(condition);
    }

    /** True when the expression reads a variable of floating type. */
    private static boolean hasFloatingVariable(IASTNode node) {
        if (node == null) return false;
        if (node instanceof IASTName name) {
            IVariable variable = variableOf(name);
            if (variable != null && isFloatingType(variable.getType())) return true;
        }
        for (IASTNode kid : node.getChildren()) {
            if (hasFloatingVariable(kid)) return true;
        }
        return false;
    }

    /** The variable a name stands for, or null. */
    private static IVariable variableOf(IASTName name) {
        try {
            if (name.resolveBinding() instanceof IVariable variable) return variable;
        } catch (RuntimeException ex) {
            return null;
        }
        return null;
    }

    /** True when the type is a floating point type. */
    private static boolean isFloatingType(IType type) {
        if (!(type instanceof IBasicType basic)) return false;
        IBasicType.Kind kind = basic.getKind();
        return kind == IBasicType.Kind.eFloat
                || kind == IBasicType.Kind.eDouble
                || kind == IBasicType.Kind.eFloat128;
    }

    /** True when the declared type is a floating point type. */
    private static boolean isFloatingTypeName(String name) {
        if (name == null) return false;
        String text = name.replaceAll("\\s+", " ").trim();
        return "float".equals(text) || "double".equals(text) || "long double".equals(text);
    }
}
