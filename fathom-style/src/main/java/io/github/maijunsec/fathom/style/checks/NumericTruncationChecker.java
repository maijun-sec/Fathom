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
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNamedTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "numeric-truncation".
 *
 * <p>Detects: a value that is truncated by a narrower target type.</p>
 *
 * <p>Covers MISRA C++:2023 rule 7.0.6 (Required).</p>
 *
 * <p>Two conversions lose information: a floating value into an integer
 * type, which drops the fraction and may put the value out of range, and
 * an integer value into a strictly narrower integer type, which keeps the
 * low bits and changes the value. The compiler does not warn about
 * either, because both are the conversions the standard prescribes.</p>
 *
 * <h2>The type table</h2>
 *
 * <p>The parser is given no include path, so the fixed-width types of
 * the corpus do not resolve and the expression type of every such value
 * is a problem type. What is available is the <b>declared</b> type: the
 * name a declaration was written with. This rule reads the declared type
 * name and looks it up in a small table of the signedness and the width
 * of the built-in and fixed-width types.</p>
 *
 * <p>A name that is not in the table is unknown, and an unknown type
 * makes the rule stay silent rather than guess.</p>
 */
public final class NumericTruncationChecker extends AbstractStyleCheck {

    public NumericTruncationChecker() {
        super("numeric-truncation", "value truncated by a narrower target type",
              REQUIRED, IASTEqualsInitializer.class, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTEqualsInitializer initializer) {
            checkInitialiser(initializer, ctx);
            return;
        }
        if (node instanceof IASTBinaryExpression binary) {
            checkAssignment(binary, ctx);
        }
    }

    // ─────────────────────────── the rule ───────────────────────────

    /** An initialiser whose target type is narrower than the value. */
    private void checkInitialiser(IASTEqualsInitializer initializer, StyleContext ctx) {
        IASTSimpleDeclaration declaration = enclosingDeclaration(initializer);
        if (declaration == null) return;
        TypeInfo target = lookup(typeNameOf(declaration.getDeclSpecifier()));
        if (target == null) return;
        IASTInitializerClause clause = initializer.getInitializerClause();
        IASTExpression source = expressionOf(clause);
        if (source == null) return;
        TypeInfo sourceType = typeInfoOf(source);
        if (sourceType == null) return;
        if (!isNarrowing(target, sourceType)) return;
        flag(ctx, initializer, "value truncated by a narrower target type: "
                + StyleContext.textOf(initializer));
    }

    /** An assignment whose target type is narrower than the value. */
    private void checkAssignment(IASTBinaryExpression binary, StyleContext ctx) {
        if (binary.getOperator() != IASTBinaryExpression.op_assign) return;
        IASTExpression left = binary.getOperand1();
        if (!(left instanceof IASTIdExpression id)) return;
        IASTName name = id.getName();
        if (name == null) return;
        Decl declaration = findDeclaration(binary, name.toString());
        if (declaration == null) return;
        TypeInfo target = lookup(declaration.typeName);
        if (target == null) return;
        TypeInfo sourceType = typeInfoOf(binary.getOperand2());
        if (sourceType == null) return;
        if (!isNarrowing(target, sourceType)) return;
        flag(ctx, binary, "value truncated by a narrower target type: "
                + StyleContext.textOf(binary));
    }

    /**
     * Whether the conversion from the source to the target loses
     * information.
     *
     * <p>A floating value into an integer target always loses the
     * fraction. An integer value into an integer target loses
     * information when the target is strictly narrower.</p>
     */
    private static boolean isNarrowing(TypeInfo target, TypeInfo source) {
        if (source.floating && !target.floating) return true;
        if (source.floating || target.floating) return false;
        return source.width > target.width;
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

        Decl(String typeName, int offset) {
            this.typeName = typeName;
            this.offset = offset;
        }
    }

    /** What the rule knows about the type of an expression. */
    private static TypeInfo typeInfoOf(IASTExpression expression) {
        if (expression == null) return null;
        if (expression instanceof IASTLiteralExpression literal) {
            if (literal.getKind() == IASTLiteralExpression.lk_float_constant) {
                return lookup("double");
            }
            return null;
        }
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
                return new Decl(spelling, offsetOf(declarator));
            }
        } else if (node instanceof IASTParameterDeclaration parameter) {
            IASTDeclarator declarator = parameter.getDeclarator();
            if (declarator == null) return null;
            IASTName declaratorName = declarator.getName();
            if (declaratorName == null) return null;
            if (!name.equals(declaratorName.toString())) return null;
            return new Decl(typeNameOf(parameter.getDeclSpecifier()), offsetOf(declarator));
        }
        return null;
    }

    /** The declaration a node sits in. */
    private static IASTSimpleDeclaration enclosingDeclaration(IASTNode node) {
        for (IASTNode current = node; current != null; current = current.getParent()) {
            if (current instanceof IASTSimpleDeclaration declaration) return declaration;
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

    /** The expression an initializer clause carries. */
    private static IASTExpression expressionOf(IASTInitializerClause clause) {
        if (clause == null) return null;
        if (clause instanceof IASTEqualsInitializer equals) {
            IASTInitializerClause inner = equals.getInitializerClause();
            return inner instanceof IASTExpression expression ? expression : null;
        }
        if (clause instanceof IASTExpression expression) return expression;
        return null;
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
