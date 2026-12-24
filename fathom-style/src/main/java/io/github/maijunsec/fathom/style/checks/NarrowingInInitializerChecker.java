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

import org.eclipse.cdt.core.dom.ast.IArrayType;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTInitializerList;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IBasicType;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;
import org.eclipse.cdt.core.dom.ast.IVariable;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "narrowing-initializer".
 *
 * <p>Detects: a narrowing conversion in a braced initializer.</p>
 *
 * <p>Two conversions are reported: a floating-point value initialised into
 * an integer element, which truncates the value, and an integer literal
 * whose value does not fit into the integer element, which changes it. The
 * element type is taken from the declared type of the object the list
 * initialises; a list initialising a class is not analysed, because the
 * member types are not resolved.</p>
 */
public final class NarrowingInInitializerChecker extends AbstractStyleCheck {

    public NarrowingInInitializerChecker() {
        super("narrowing-initializer", "narrowing conversion in a braced initializer",
                REQUIRED, IASTInitializerList.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTInitializerList list)) return;
        IType element = elementType(list);
        if (element == null) return;
        IASTInitializerClause[] clauses = list.getClauses();
        if (clauses == null) return;
        for (IASTInitializerClause clause : clauses) {
            if (!(clause instanceof IASTExpression value)) continue;
            if (!isNarrowing(value, element)) continue;
            flag(ctx, value, "narrowing conversion in a braced initializer");
        }
    }

    /**
     * The type of the elements the list initialises, or {@code null} when it
     * cannot be determined.
     */
    private static IType elementType(IASTInitializerList list) {
        IASTNode parent = list.getParent();
        if (!(parent instanceof IASTEqualsInitializer init)) return null;
        IASTNode owner = init.getParent();
        if (!(owner instanceof IASTDeclarator declarator)) return null;
        IASTName name = declarator.getName();
        if (name == null) return null;
        IBinding binding;
        try {
            binding = name.resolveBinding();
        } catch (RuntimeException ex) {
            return null;
        }
        if (!(binding instanceof IVariable variable)) return null;
        IType resolved = resolve(variable.getType());
        if (resolved instanceof IArrayType array) return array.getType();
        return null;
    }

    /**
     * True when the value cannot be represented faithfully in the element
     * type.
     */
    private static boolean isNarrowing(IASTExpression value, IType element) {
        IType source = typeOf(value);
        if (source == null) return false;
        if (isFloating(source) && isIntegral(element)) return true;
        Long literal = literalValue(value);
        if (literal == null) return false;
        int width = widthOf(element);
        if (width <= 0) return false;
        return !fits(literal, width, isSigned(element));
    }

    private static boolean fits(long value, int width, boolean signed) {
        if (width <= 0 || width > 63) return true;
        if (signed) {
            long min = -(1L << (width - 1));
            long max = (1L << (width - 1)) - 1;
            return value >= min && value <= max;
        }
        long max = (1L << width) - 1;
        return value >= 0 && value <= max;
    }

    /** The value of an integer literal, or {@code null} when it is not one. */
    private static Long literalValue(IASTExpression value) {
        if (!(value instanceof IASTLiteralExpression literal)) return null;
        if (literal.getKind() != IASTLiteralExpression.lk_integer_constant) return null;
        String text;
        try {
            text = new String(literal.getValue()).trim();
        } catch (RuntimeException ex) {
            return null;
        }
        int end = text.length();
        while (end > 0 && Character.isLetter(text.charAt(end - 1))) end--;
        text = text.substring(0, end).trim();
        if (text.isEmpty()) return null;
        try {
            if (text.length() > 1 && text.charAt(0) == '0') {
                if (text.startsWith("0x") || text.startsWith("0X")) {
                    return Long.parseLong(text.substring(2), 16);
                }
                if (text.startsWith("0b") || text.startsWith("0B")) {
                    return Long.parseLong(text.substring(2), 2);
                }
                return Long.parseLong(text.substring(1), 8);
            }
            return Long.parseLong(text);
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    // ─────────────────────── type helpers ───────────────────────

    private static IType typeOf(IASTExpression expr) {
        try {
            return expr.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private static boolean isFloating(IType type) {
        IType resolved = resolve(type);
        if (!(resolved instanceof org.eclipse.cdt.core.dom.ast.IBasicType basic)) return false;
        IBasicType.Kind kind = basic.getKind();
        return kind == IBasicType.Kind.eFloat
                || kind == IBasicType.Kind.eDouble
                || kind == IBasicType.Kind.eFloat128;
    }

    private static boolean isIntegral(IType type) {
        IType resolved = resolve(type);
        if (!(resolved instanceof org.eclipse.cdt.core.dom.ast.IBasicType basic)) return false;
        IBasicType.Kind kind = basic.getKind();
        return kind == IBasicType.Kind.eInt
                || kind == IBasicType.Kind.eInt128
                || kind == IBasicType.Kind.eChar
                || kind == IBasicType.Kind.eChar8
                || kind == IBasicType.Kind.eWChar
                || kind == IBasicType.Kind.eChar16
                || kind == IBasicType.Kind.eChar32;
    }

    /** The width of an integral type in bits, or -1 when it is unknown. */
    private static int widthOf(IType type) {
        IType resolved = resolve(type);
        if (!(resolved instanceof org.eclipse.cdt.core.dom.ast.IBasicType basic)) return -1;
        IBasicType.Kind kind = basic.getKind();
        switch (kind) {
            case eBoolean:
                return 1;
            case eChar:
            case eChar8:
                return 8;
            case eChar16:
            case eWChar:
                return 16;
            case eChar32:
                return 32;
            case eInt:
            case eInt128:
                if (basic.isLong() || basic.isLongLong()) return 64;
                if (basic.isShort()) return 16;
                return 32;
            default:
                return -1;
        }
    }

    private static boolean isSigned(IType type) {
        IType resolved = resolve(type);
        if (!(resolved instanceof org.eclipse.cdt.core.dom.ast.IBasicType basic)) return true;
        IBasicType.Kind kind = basic.getKind();
        if (kind == IBasicType.Kind.eChar || kind == IBasicType.Kind.eChar8) return true;
        return basic.isSigned();
    }

    /** Strip typedefs so the underlying type can be classified. */
    private static IType resolve(IType type) {
        IType current = type;
        for (int i = 0; i < 8 && current instanceof ITypedef typedef; i++) {
            IType next = typedef.getType();
            if (next == null) return current;
            current = next;
        }
        return current;
    }
}
