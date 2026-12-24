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

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IType;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "signed-unsigned-comparison".
 *
 * <p>Detects: a comparison between a signed operand and an unsigned
 * operand.</p>
 *
 * <p>The usual arithmetic conversions turn the signed operand into an
 * unsigned one, so a negative value becomes a very large positive one and
 * the comparison answers a different question than it appears to ask.</p>
 *
 * <p>A comparison against a non-negative constant is left alone: that is
 * the common idiom that compares an unsigned value with zero.</p>
 */
public final class SignedUnsignedComparisonChecker extends AbstractStyleCheck {

    public SignedUnsignedComparisonChecker() {
        super("signed-unsigned-comparison", "comparison between a signed and an unsigned operand",
              REQUIRED, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTBinaryExpression bin)) return;
        if (!isComparison(bin.getOperator())) return;
        IASTExpression left = bin.getOperand1();
        IASTExpression right = bin.getOperand2();
        if (isNonNegativeConstant(left) || isNonNegativeConstant(right)) return;
        String leftType = typeSpelling(left);
        String rightType = typeSpelling(right);
        boolean mixed = (isSigned(leftType) && isUnsigned(rightType))
                || (isUnsigned(leftType) && isSigned(rightType));
        if (!mixed) return;
        flag(ctx, bin, "comparison between a signed and an unsigned operand: "
                + bin.getRawSignature());
    }

    /** Whether the operator is a comparison. */
    private static boolean isComparison(int operator) {
        return operator == IASTBinaryExpression.op_lessThan
                || operator == IASTBinaryExpression.op_greaterThan
                || operator == IASTBinaryExpression.op_lessEqual
                || operator == IASTBinaryExpression.op_greaterEqual
                || operator == IASTBinaryExpression.op_equals
                || operator == IASTBinaryExpression.op_notequals;
    }

    /** Whether the expression is an integer constant with a non-negative value. */
    private static boolean isNonNegativeConstant(IASTExpression expression) {
        if (!(expression instanceof IASTLiteralExpression lit)) return false;
        if (lit.getKind() != IASTLiteralExpression.lk_integer_constant) return false;
        Long value = valueOf(lit.getRawSignature());
        return value != null && value >= 0L;
    }

    /** The value of an integer literal, or {@code null} when it cannot be read. */
    private static Long valueOf(String raw) {
        if (raw == null || raw.isEmpty()) return null;
        int end = raw.length();
        int start = end;
        while (start > 0 && isSuffixCharacter(raw.charAt(start - 1))) start--;
        String digits = raw.substring(0, start);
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

    /** Whether a written type name denotes an unsigned type. */
    private static boolean isUnsigned(String spelling) {
        if (spelling == null) return false;
        String type = spelling.toLowerCase(Locale.ROOT).replaceAll("\\s+", "");
        if (type.startsWith("unsigned")) return true;
        return type.startsWith("uint") && type.endsWith("_t");
    }

    /** Whether a written type name denotes a signed type. */
    private static boolean isSigned(String spelling) {
        if (spelling == null) return false;
        String type = spelling.toLowerCase(Locale.ROOT).replaceAll("\\s+", "");
        if (type.startsWith("unsigned")) return false;
        if (type.equals("char") || type.equals("signedchar") || type.equals("wchar_t")) return true;
        if (type.equals("int") || type.equals("short") || type.equals("long")
                || type.equals("longint") || type.equals("longlong")
                || type.equals("longlongint") || type.equals("signedint")
                || type.equals("signedshort") || type.equals("signedlong")
                || type.equals("signedlonglong")) {
            return true;
        }
        return type.startsWith("int") && type.endsWith("_t");
    }
}
