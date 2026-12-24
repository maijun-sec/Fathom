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
import java.util.Locale;

import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IType;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "implicit-conversion-to-bool".
 *
 * <p>Detects: an implicit conversion of a non-boolean operand to
 * {@code bool}.</p>
 *
 * <p>The rule fires on the initialiser of a boolean variable whose value
 * is not already a boolean: any other type is converted by the
 * language, and the conversion turns "not zero" into "true" without the
 * reader seeing it. An explicit comparison says what was meant.</p>
 */
public final class ImplicitConversionToBoolChecker extends AbstractStyleCheck {

    public ImplicitConversionToBoolChecker() {
        super("implicit-conversion-to-bool", "implicit conversion to bool",
              REQUIRED, IASTExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTExpression expression)) return;
        IASTNode parent = expression.getParent();
        if (!(parent instanceof IASTEqualsInitializer init)) return;
        IASTInitializerClause clause = init.getInitializerClause();
        if (clause != expression) return;
        IASTNode declaration = init.getParent();
        while (declaration != null && !(declaration instanceof IASTSimpleDeclaration)) {
            declaration = declaration.getParent();
        }
        if (!(declaration instanceof IASTSimpleDeclaration simple)) return;
        if (!isBool(spellingOf(simple.getDeclSpecifier()))) return;
        String valueType = typeSpelling(expression);
        if (valueType == null) return;
        if (isBool(valueType)) return;
        flag(ctx, expression, "implicit conversion to bool: " + expression.getRawSignature());
    }

    /** Whether a written type name is the boolean type. */
    private static boolean isBool(String spelling) {
        if (spelling == null) return false;
        String type = spelling.toLowerCase(Locale.ROOT)
                .replace("const", "").replace("volatile", "").replace("constexpr", "")
                .replaceAll("\\s+", "");
        return type.equals("bool");
    }

    // ─────────────────────── type resolution ───────────────────────

    /** A declaration the AST carries, with the type it was written with. */
    private static final class Declaration {
        private final String spelling;
        private final int offset;

        Declaration(String spelling, int offset) {
            this.spelling = spelling;
            this.offset = offset;
        }
    }

    /**
     * The declaration of {@code name} that is visible at {@code use}.
     *
     * <p>The nearest declaration that starts before the use wins, so a
     * local shadows a parameter that carries the same name.</p>
     */
    private static Declaration findDeclaration(IASTNode use, String name) {
        IASTNode root;
        try {
            root = use.getTranslationUnit();
        } catch (RuntimeException ex) {
            return null;
        }
        if (root == null || name == null || name.isEmpty()) return null;
        int useOffset = offsetOf(use);
        Declaration best = null;
        Deque<IASTNode> stack = new ArrayDeque<>();
        stack.push(root);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            Declaration candidate = declarationOf(node, name);
            if (candidate != null
                    && (useOffset < 0 || candidate.offset <= useOffset)
                    && (best == null || candidate.offset > best.offset)) {
                best = candidate;
            }
            IASTNode[] children = node.getChildren();
            if (children == null) continue;
            for (IASTNode child : children) {
                if (child != null) stack.push(child);
            }
        }
        return best;
    }

    /** The declaration a node introduces, when it declares {@code name}. */
    private static Declaration declarationOf(IASTNode node, String name) {
        if (node instanceof IASTSimpleDeclaration simple) {
            String spelling = spellingOf(simple.getDeclSpecifier());
            for (IASTDeclarator declarator : simple.getDeclarators()) {
                if (declarator.getName() == null) continue;
                if (!name.equals(declarator.getName().toString())) continue;
                return new Declaration(spelling, offsetOf(declarator));
            }
        } else if (node instanceof IASTParameterDeclaration parameter) {
            IASTDeclarator declarator = parameter.getDeclarator();
            if (declarator == null || declarator.getName() == null) return null;
            if (!name.equals(declarator.getName().toString())) return null;
            return new Declaration(spellingOf(parameter.getDeclSpecifier()), offsetOf(declarator));
        }
        return null;
    }

    private static String spellingOf(IASTDeclSpecifier specifier) {
        return specifier == null ? null : specifier.getRawSignature();
    }

    /** The offset of a node in the source, or {@code -1} when it has none. */
    private static int offsetOf(IASTNode node) {
        try {
            IASTFileLocation location = node.getFileLocation();
            if (location == null) return -1;
            return location.getNodeOffset();
        } catch (RuntimeException ex) {
            return -1;
        }
    }

    /**
     * The type of an expression, written as the source spells it.
     *
     * <p>The expression type is unresolved for a type the parser cannot
     * see, so the declaration the expression names is looked up and its
     * declaration specifier is read instead.</p>
     */
    private static String typeSpelling(IASTExpression expression) {
        if (expression == null) return null;
        IType type = expression.getExpressionType();
        if (type != null) {
            String text = type.toString();
            if (text != null && !text.contains("@") && !text.startsWith("org.eclipse")) {
                return text;
            }
        }
        if (expression instanceof IASTIdExpression id) {
            IASTName name = id.getName();
            if (name == null) return null;
            Declaration declaration = findDeclaration(expression, name.toString());
            return declaration == null ? null : declaration.spelling;
        }
        return null;
    }
}
