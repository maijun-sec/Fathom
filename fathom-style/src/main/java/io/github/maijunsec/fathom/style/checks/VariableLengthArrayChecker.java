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

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTArrayDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTArrayModifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFieldDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.IParameter;
import org.eclipse.cdt.core.dom.ast.IQualifierType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.IVariable;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "variable-length-array".
 *
 * <p>Detects: an array whose size is not a constant expression.</p>
 *
 * <p>A variable-length array has no size that can be computed from the
 * type, so it cannot be a class member, cannot be used in a {@code static}
 * object and cannot be allocated with {@code new}. It is an optional
 * feature of C, and C++ does not have it at all.</p>
 *
 * <p>The size is accepted when it is written as a literal, when it names a
 * parameter, or when it names a variable with a const-qualified type. Any
 * other size is reported: an array whose size is not provably constant is
 * a variable-length array.</p>
 */
public final class VariableLengthArrayChecker extends AbstractStyleCheck {

    /** The constness of the names declared in the current translation unit. */
    private Map<String, Boolean> constNames;

    public VariableLengthArrayChecker() {
        super("variable-length-array", "variable-length array type",
              REQUIRED, IASTFieldDeclarator.class, IASTSimpleDeclaration.class);
    }

    @Override
    public void init(StyleContext ctx) {
        constNames = null;
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFieldDeclarator field) {
            if (belongsToDeclaration(field)) return;
            if (hasVariableLength(field, ctx)) {
                flag(ctx, node, "variable-length array");
            }
            return;
        }
        if (node instanceof IASTSimpleDeclaration decl) {
            for (IASTDeclarator declarator : decl.getDeclarators()) {
                if (hasVariableLength(declarator, ctx)) {
                    flag(ctx, node, "variable-length array");
                    return;
                }
            }
        }
    }

    /**
     * Whether the field declarator belongs to a simple declaration, which
     * reports it in its own right.
     */
    private static boolean belongsToDeclaration(IASTFieldDeclarator field) {
        for (IASTNode cur = field.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTSimpleDeclaration) return true;
        }
        return false;
    }

    /** Whether the declarator chain holds an array with a non-constant size. */
    private boolean hasVariableLength(IASTDeclarator declarator, StyleContext ctx) {
        for (IASTDeclarator current = declarator; current != null;
                current = current.getNestedDeclarator()) {
            if (!(current instanceof IASTArrayDeclarator array)) continue;
            for (IASTArrayModifier modifier : array.getArrayModifiers()) {
                IASTExpression size = modifier.getConstantExpression();
                if (size == null) continue;
                if (!isConstantSize(size, ctx)) return true;
            }
        }
        return false;
    }

    /**
     * Whether the size expression names a constant.
     *
     * <p>A literal is a constant. A name is a constant when it resolves to
     * a variable with a const-qualified type. A name the parser could not
     * resolve is looked up among the const declarations of the translation
     * unit.</p>
     */
    private boolean isConstantSize(IASTExpression size, StyleContext ctx) {
        if (size instanceof IASTLiteralExpression) return true;
        if (!(size instanceof IASTIdExpression id)) return true;
        IBinding binding = id.getName().getBinding();
        if (binding instanceof IParameter) return false;
        if (binding instanceof IVariable variable) {
            IType type = variable.getType();
            if (type instanceof IQualifierType qualifier) {
                return qualifier.isConst();
            }
            return false;
        }
        String name = identifierOf(id);
        if (name.isEmpty()) return false;
        Boolean constant = constNamesOf(ctx).get(name);
        return constant != null && constant;
    }

    /** The constness of every name declared in the translation unit. */
    private Map<String, Boolean> constNamesOf(StyleContext ctx) {
        if (constNames != null) return constNames;
        constNames = new HashMap<>();
        collectConstNames(ctx.unit());
        return constNames;
    }

    /** Records, for every declared name, whether all its declarations are const. */
    private void collectConstNames(IASTTranslationUnit unit) {
        Deque<IASTNode> stack = new ArrayDeque<>();
        for (IASTNode child : unit.getChildren()) stack.push(child);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            if (node instanceof IASTSimpleDeclaration decl) {
                boolean isConst = decl.getDeclSpecifier() != null
                        && decl.getDeclSpecifier().isConst();
                for (IASTDeclarator declarator : decl.getDeclarators()) {
                    String name = identifierOf(declarator);
                    if (name.isEmpty()) continue;
                    Boolean known = constNames.get(name);
                    if (known == null) {
                        constNames.put(name, isConst);
                    } else if (!isConst) {
                        constNames.put(name, Boolean.FALSE);
                    }
                }
            }
            for (IASTNode child : node.getChildren()) stack.push(child);
        }
    }

    /** The identifier a declarator or an expression introduces. */
    private static String identifierOf(IASTDeclarator declarator) {
        if (declarator == null) return "";
        return identifierOf(declarator.getName());
    }

    private static String identifierOf(IASTIdExpression expression) {
        return expression == null ? "" : identifierOf(expression.getName());
    }

    private static String identifierOf(IASTName name) {
        if (name == null) return "";
        String text = name.toString();
        if (text == null) return "";
        int colon = text.lastIndexOf("::");
        if (colon >= 0) text = text.substring(colon + 2);
        return text.trim();
    }
}
