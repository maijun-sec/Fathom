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
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNamedTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IPointerType;
import org.eclipse.cdt.core.dom.ast.IType;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "pointer-scaling".
 *
 * <p>Detects: pointer arithmetic that scales the pointer by hand.</p>
 *
 * <p>Covers MISRA C++:2023 rule 8.7.1 (Required).</p>
 *
 * <p>{@code p + n} moves the pointer by {@code n} <b>elements</b>, not by
 * {@code n} bytes: the compiler multiplies the offset by the size of the
 * pointee. A program that computes the byte offset itself and adds it to
 * the pointer gets a pointer to the wrong place, and on a type of a
 * different size it gets a pointer outside the object altogether. The
 * subscript {@code p[i]} is the safe form and is not reported.</p>
 *
 * <h2>The type table</h2>
 *
 * <p>The parser is given no include path, so the fixed-width types of
 * the corpus do not resolve and the expression type of every such value
 * is a problem type. What is available is the <b>declared</b> type: the
 * name a declaration was written with. This rule reads the declared type
 * name and looks it up in a small table of the built-in and fixed-width
 * types.</p>
 *
 * <p>A name that is not in the table is unknown, and an unknown type
 * makes the rule stay silent rather than guess.</p>
 */
public final class PointerScalingChecker extends AbstractStyleCheck {

    public PointerScalingChecker() {
        super("pointer-scaling", "pointer arithmetic that scales the pointer by hand",
              REQUIRED, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTBinaryExpression binary)) return;
        int operator = binary.getOperator();
        if (operator != IASTBinaryExpression.op_plus
                && operator != IASTBinaryExpression.op_minus) {
            return;
        }
        IASTExpression left = binary.getOperand1();
        IASTExpression right = binary.getOperand2();
        boolean leftPointer = isPointer(left);
        boolean rightPointer = isPointer(right);
        if (leftPointer == rightPointer) return;
        IASTExpression offset = leftPointer ? right : left;
        if (!isInteger(offset)) return;
        flag(ctx, binary, "pointer arithmetic that scales the pointer by hand: "
                + StyleContext.textOf(binary));
    }

    // ─────────────────────────── the rule ───────────────────────────

    /** Whether the expression is a pointer. */
    private static boolean isPointer(IASTExpression expression) {
        if (expression == null) return false;
        IType type = expression.getExpressionType();
        if (type instanceof IPointerType) return true;
        if (!(expression instanceof IASTIdExpression id)) return false;
        IASTName name = id.getName();
        if (name == null) return false;
        Decl declaration = findDeclaration(expression, name.toString());
        return declaration != null && declaration.pointer;
    }

    /** Whether the expression is an integer value of a known type. */
    private static boolean isInteger(IASTExpression expression) {
        TypeInfo info = typeInfoOf(expression);
        return info != null && !info.floating;
    }

    // ─────────────────────── the type table ───────────────────────

    /** What the rule knows about a written type name. */
    private static final class TypeInfo {
        final boolean signed;
        final int width;
        final boolean floating;

        TypeInfo(boolean signed, int width, boolean floating) {
            this.signed = signed;
            this.width = width;
            this.floating = floating;
        }
    }

    /** The type names the rule can read, keyed by their normalised spelling. */
    private static final Map<String, TypeInfo> TYPES = types();

    private static Map<String, TypeInfo> types() {
        Map<String, TypeInfo> map = new LinkedHashMap<>();
        map.put("char", new TypeInfo(true, 8, false));
        map.put("signedchar", new TypeInfo(true, 8, false));
        map.put("int8_t", new TypeInfo(true, 8, false));
        map.put("unsignedchar", new TypeInfo(false, 8, false));
        map.put("uint8_t", new TypeInfo(false, 8, false));
        map.put("short", new TypeInfo(true, 16, false));
        map.put("shortint", new TypeInfo(true, 16, false));
        map.put("signedshort", new TypeInfo(true, 16, false));
        map.put("int16_t", new TypeInfo(true, 16, false));
        map.put("unsignedshort", new TypeInfo(false, 16, false));
        map.put("unsignedshortint", new TypeInfo(false, 16, false));
        map.put("uint16_t", new TypeInfo(false, 16, false));
        map.put("int", new TypeInfo(true, 32, false));
        map.put("signedint", new TypeInfo(true, 32, false));
        map.put("int32_t", new TypeInfo(true, 32, false));
        map.put("unsigned", new TypeInfo(false, 32, false));
        map.put("unsignedint", new TypeInfo(false, 32, false));
        map.put("uint32_t", new TypeInfo(false, 32, false));
        map.put("long", new TypeInfo(true, 64, false));
        map.put("longint", new TypeInfo(true, 64, false));
        map.put("signedlong", new TypeInfo(true, 64, false));
        map.put("int64_t", new TypeInfo(true, 64, false));
        map.put("unsignedlong", new TypeInfo(false, 64, false));
        map.put("unsignedlongint", new TypeInfo(false, 64, false));
        map.put("uint64_t", new TypeInfo(false, 64, false));
        map.put("longlong", new TypeInfo(true, 64, false));
        map.put("longlongint", new TypeInfo(true, 64, false));
        map.put("unsignedlonglong", new TypeInfo(false, 64, false));
        map.put("size_t", new TypeInfo(false, 32, false));
        map.put("float", new TypeInfo(true, 32, true));
        map.put("double", new TypeInfo(true, 64, true));
        map.put("longdouble", new TypeInfo(true, 64, true));
        return map;
    }

    /**
     * The type a name denotes, or {@code null} when the name is unknown.
     *
     * <p>The name is normalised first: the qualifier of a qualified name
     * is dropped, the white space is removed, and the leading type
     * qualifiers ({@code const}, {@code volatile}, {@code constexpr})
     * are cut away.</p>
     */
    private static TypeInfo lookup(String name) {
        if (name == null) return null;
        String key = name.trim().toLowerCase(Locale.ROOT);
        int scope = key.lastIndexOf("::");
        if (scope >= 0) key = key.substring(scope + 2);
        key = key.replaceAll("\\s+", "");
        while (true) {
            if (key.startsWith("const")) {
                key = key.substring("const".length());
            } else if (key.startsWith("volatile")) {
                key = key.substring("volatile".length());
            } else if (key.startsWith("constexpr")) {
                key = key.substring("constexpr".length());
            } else {
                break;
            }
        }
        return TYPES.get(key);
    }

    // ─────────────────────── declared type lookup ───────────────────────

    /** A declaration of the translation unit, with the type it was written with. */
    private static final class Decl {
        final String typeName;
        final int offset;
        final boolean pointer;

        Decl(String typeName, int offset, boolean pointer) {
            this.typeName = typeName;
            this.offset = offset;
            this.pointer = pointer;
        }
    }

    /** What the rule knows about the type of an expression. */
    private static TypeInfo typeInfoOf(IASTExpression expression) {
        if (expression == null) return null;
        if (!(expression instanceof IASTIdExpression id)) return null;
        IASTName name = id.getName();
        if (name == null) return null;
        Decl declaration = findDeclaration(expression, name.toString());
        if (declaration == null) return null;
        return lookup(declaration.typeName);
    }

    /** The declaration of {@code name} that is visible at {@code use}. */
    private static Decl findDeclaration(IASTNode use, String name) {
        IASTNode root;
        try {
            root = use.getTranslationUnit();
        } catch (RuntimeException ex) {
            return null;
        }
        if (root == null || name == null || name.isEmpty()) return null;
        int useOffset = offsetOf(use);
        Decl best = null;
        Deque<IASTNode> stack = new ArrayDeque<>();
        stack.push(root);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            Decl candidate = declarationOf(node, name);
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
    private static Decl declarationOf(IASTNode node, String name) {
        if (node instanceof IASTSimpleDeclaration simple) {
            String spelling = typeNameOf(simple.getDeclSpecifier());
            for (IASTDeclarator declarator : simple.getDeclarators()) {
                IASTName declaratorName = declarator.getName();
                if (declaratorName == null) continue;
                if (!name.equals(declaratorName.toString())) continue;
                return new Decl(spelling, offsetOf(declarator), isPointer(declarator));
            }
        } else if (node instanceof IASTParameterDeclaration parameter) {
            IASTDeclarator declarator = parameter.getDeclarator();
            if (declarator == null) return null;
            IASTName declaratorName = declarator.getName();
            if (declaratorName == null) return null;
            if (!name.equals(declaratorName.toString())) return null;
            return new Decl(typeNameOf(parameter.getDeclSpecifier()),
                    offsetOf(declarator), isPointer(declarator));
        }
        return null;
    }

    /** The name a declaration was written with. */
    private static String typeNameOf(IASTDeclSpecifier specifier) {
        if (specifier == null) return null;
        if (specifier instanceof IASTNamedTypeSpecifier named) {
            IASTName name = named.getName();
            return name == null ? null : name.getRawSignature();
        }
        return specifier.getRawSignature();
    }

    /** Whether the declarator declares a pointer. */
    private static boolean isPointer(IASTDeclarator declarator) {
        for (IASTDeclarator current = declarator; current != null;
                current = current.getNestedDeclarator()) {
            if (current.getPointerOperators() != null
                    && current.getPointerOperators().length > 0) {
                return true;
            }
        }
        return false;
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
