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

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "bare-zero-literal".
 *
 * <p>Detects: a bare zero used where a null pointer constant was meant -
 * either as the initialiser of a pointer or as the other side of a
 * comparison against a pointer.</p>
 *
 * <p>A zero is an integer, not a pointer, so the conversion is implicit
 * and easy to miss; {@code nullptr} says what is meant. A macro that
 * expands to zero is reported as well, because the zero it stands for is
 * invisible in the source.</p>
 */
public final class BareZeroLiteralChecker extends AbstractStyleCheck {

    public BareZeroLiteralChecker() {
        super("bare-zero-literal", "bare 0 used where a null pointer constant was meant",
              REQUIRED, IASTLiteralExpression.class, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTLiteralExpression lit) {
            checkInitialiser(lit, ctx);
        } else if (node instanceof IASTBinaryExpression bin) {
            checkComparison(bin, ctx);
        }
    }

    /** A zero that initialises a pointer. */
    private void checkInitialiser(IASTLiteralExpression lit, StyleContext ctx) {
        if (!isZero(lit)) return;
        IASTNode parent = lit.getParent();
        if (!(parent instanceof IASTEqualsInitializer init)) return;
        IASTInitializerClause clause = init.getInitializerClause();
        if (clause != lit) return;
        IASTNode declarator = init.getParent();
        if (!(declarator instanceof IASTDeclarator decl)) return;
        if (decl.getPointerOperators().length == 0) return;
        flag(ctx, lit, "bare 0 used as a null pointer constant: " + lit.getRawSignature());
    }

    /** A zero compared against a pointer. */
    private void checkComparison(IASTBinaryExpression bin, StyleContext ctx) {
        int operator = bin.getOperator();
        if (operator != IASTBinaryExpression.op_equals && operator != IASTBinaryExpression.op_notequals) {
            return;
        }
        IASTExpression left = bin.getOperand1();
        IASTExpression right = bin.getOperand2();
        if (isZero(left) && isPointer(right)) {
            flag(ctx, bin, "bare 0 compared against a pointer: " + bin.getRawSignature());
        } else if (isZero(right) && isPointer(left)) {
            flag(ctx, bin, "bare 0 compared against a pointer: " + bin.getRawSignature());
        }
    }

    /** Whether the expression is an integer constant with the value zero. */
    private static boolean isZero(IASTExpression expression) {
        if (!(expression instanceof IASTLiteralExpression lit)) return false;
        if (lit.getKind() != IASTLiteralExpression.lk_integer_constant) return false;
        Long value = valueOf(new String(lit.getValue()).trim());
        if (value == null) value = valueOf(lit.getRawSignature());
        return value != null && value == 0L;
    }

    /** Whether the expression names a pointer. */
    private static boolean isPointer(IASTExpression expression) {
        if (!(expression instanceof IASTIdExpression id)) return false;
        IASTName name = id.getName();
        if (name == null) return false;
        Declaration declaration = findDeclaration(translationUnit(expression),
                name.toString(), offsetOf(expression));
        return declaration != null && declaration.pointer;
    }

    /** The value of an integer literal written in decimal, octal or hexadecimal. */
    private static Long valueOf(String text) {
        if (text == null || text.isEmpty()) return null;
        int end = text.length();
        int start = end;
        while (start > 0 && isSuffixCharacter(text.charAt(start - 1))) start--;
        String digits = text.substring(0, start);
        if (digits.isEmpty()) return null;
        try {
            if (digits.length() > 1 && digits.charAt(0) == '0'
                    && (digits.charAt(1) == 'x' || digits.charAt(1) == 'X')) {
                return Long.parseLong(digits.substring(2), 16);
            }
            if (digits.length() > 1 && digits.charAt(0) == '0') {
                return Long.parseLong(digits.substring(1), 8);
            }
            return Long.parseLong(digits);
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private static boolean isSuffixCharacter(char c) {
        return c == 'u' || c == 'U' || c == 'l' || c == 'L';
    }

    /** A declaration the AST knows about, with the type it was written with. */
    private static final class Declaration {
        final String spelling;
        final boolean pointer;
        final int offset;

        Declaration(String spelling, boolean pointer, int offset) {
            this.spelling = spelling;
            this.pointer = pointer;
            this.offset = offset;
        }
    }

    /**
     * The declaration of {@code name} that is visible at {@code useOffset},
     * or {@code null} when the AST does not carry one.
     */
    private static Declaration findDeclaration(IASTNode root, String name, int useOffset) {
        if (root == null || name == null || name.isEmpty()) return null;
        Declaration best = null;
        Declaration fallback = null;
        Deque<IASTNode> stack = new ArrayDeque<>();
        stack.push(root);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            Declaration candidate = declarationOf(node, name);
            if (candidate != null) {
                if (fallback == null || candidate.offset < fallback.offset) fallback = candidate;
                if (useOffset < 0 || candidate.offset <= useOffset) {
                    if (best == null || candidate.offset > best.offset) best = candidate;
                }
            }
            IASTNode[] children = node.getChildren();
            if (children == null) continue;
            for (IASTNode child : children) {
                if (child != null) stack.push(child);
            }
        }
        return best != null ? best : fallback;
    }

    /** The declaration a node introduces, when it declares {@code name}. */
    private static Declaration declarationOf(IASTNode node, String name) {
        if (node instanceof IASTSimpleDeclaration simple) {
            String spelling = spellingOf(simple.getDeclSpecifier());
            for (IASTDeclarator declarator : simple.getDeclarators()) {
                if (declarator.getName() == null) continue;
                if (!name.equals(declarator.getName().toString())) continue;
                return new Declaration(spelling,
                        declarator.getPointerOperators().length > 0, offsetOf(declarator));
            }
        } else if (node instanceof IASTParameterDeclaration parameter) {
            IASTDeclarator declarator = parameter.getDeclarator();
            if (declarator == null || declarator.getName() == null) return null;
            if (!name.equals(declarator.getName().toString())) return null;
            return new Declaration(spellingOf(parameter.getDeclSpecifier()),
                    declarator.getPointerOperators().length > 0, offsetOf(declarator));
        }
        return null;
    }

    private static String spellingOf(IASTDeclSpecifier specifier) {
        return specifier == null ? null : specifier.getRawSignature();
    }

    /** The translation unit a node belongs to, or {@code null}. */
    private static IASTNode translationUnit(IASTNode node) {
        try {
            return node.getTranslationUnit();
        } catch (RuntimeException ex) {
            return null;
        }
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
}
