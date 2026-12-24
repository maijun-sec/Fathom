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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IBasicType;
import org.eclipse.cdt.core.dom.ast.IEnumeration;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "inappropriate-operand-type".
 *
 * <p>Detects: an operand of an inappropriate essential type.</p>
 *
 * <p>The rule judges the operators the standard names for it: the bitwise
 * operators and the shift operators, and the remainder operator.</p>
 *
 * <p>The bitwise operators and the shift operators work on the bit pattern
 * of an unsigned integer. A signed integer has no bit pattern of that kind,
 * and neither has a floating point value, a pointer, a character, a boolean
 * or an enumerated type, so an operand of one of those kinds is
 * inappropriate. The left operand decides the type of the result, so it is
 * the operand that is judged.</p>
 *
 * <p>The remainder operator works on integers. A floating point value, a
 * boolean or a pointer has no integral meaning, so those operands are
 * reported; a signed integer is fine here, unlike in a bitwise
 * operation.</p>
 *
 * <p>An operand whose type the parser could not work out is left alone: the
 * rule does not report a type it cannot decide. The type is read from the
 * declaration of the operand when the parser leaves it open, so the fixed
 * width integer types are judged even though the header that defines them
 * is not read.</p>
 *
 * <h2>Overlap with {@code bitwise-on-signed}</h2>
 * <p>Both rules judge MISRA C++:2023 rule 7.0.4, and on the example of that
 * clause they report the same two expressions. They do not decide the same
 * property: this rule judges the left operand, the one that decides the type
 * of the result, while {@code bitwise-on-signed} judges whether any operand
 * is signed. An operation whose left operand is unsigned and whose right
 * operand is signed is reported by that rule alone.</p>
 */
public final class InappropriateOperandTypeChecker extends AbstractStyleCheck {

    /** What the rule can say about the type of an operand. */
    private enum Kind {
        /** An unsigned integer type. */
        UNSIGNED_INTEGER,
        /** An integer type that is not an unsigned one. */
        INTEGER,
        /** A type that holds no integer value. */
        OTHER,
        /** A type the parser could not work out. */
        UNKNOWN
    }

    /** A declaration the AST carries, with the type it was written with. */
    private static final class Declaration {
        private final String spelling;
        private final int offset;

        Declaration(String spelling, int offset) {
            this.spelling = spelling;
            this.offset = offset;
        }
    }

    /** The type each name was declared with, by name. */
    private Map<String, List<Declaration>> declarations = Map.of();

    public InappropriateOperandTypeChecker() {
        super("inappropriate-operand-type", "operand of an inappropriate essential type",
                REQUIRED, IASTBinaryExpression.class);
    }

    @Override
    public void init(StyleContext ctx) {
        Map<String, List<Declaration>> map = new LinkedHashMap<>();
        ctx.unit().accept(new ASTVisitor() {
            {
                shouldVisitDeclarations = true;
                shouldVisitParameterDeclarations = true;
            }
            @Override
            public int visit(IASTDeclaration decl) {
                if (decl instanceof IASTSimpleDeclaration simple) {
                    String spelling = spellingOf(simple.getDeclSpecifier());
                    for (IASTDeclarator declarator : simple.getDeclarators()) {
                        record(map, declarator, spelling);
                    }
                }
                return super.visit(decl);
            }
            @Override
            public int visit(IASTParameterDeclaration parameter) {
                record(map, parameter.getDeclarator(), spellingOf(parameter.getDeclSpecifier()));
                return super.visit(parameter);
            }
        });
        declarations = map;
    }

    @Override
    public void finish(StyleContext ctx) {
        declarations = Map.of();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTBinaryExpression binary)) return;
        int operator = binary.getOperator();
        if (isBitPatternOperator(operator)) {
            Kind kind = classify(binary.getOperand1());
            if (kind == Kind.INTEGER || kind == Kind.OTHER) {
                flag(ctx, binary, "operand of an inappropriate essential type");
            }
            return;
        }
        if (operator == IASTBinaryExpression.op_modulo) {
            Kind left = classify(binary.getOperand1());
            Kind right = classify(binary.getOperand2());
            if (left == Kind.OTHER || right == Kind.OTHER) {
                flag(ctx, binary, "operand of an inappropriate essential type");
            }
        }
    }

    /** The operators that work on the bit pattern of an unsigned integer. */
    private static boolean isBitPatternOperator(int operator) {
        return operator == IASTBinaryExpression.op_binaryAnd
                || operator == IASTBinaryExpression.op_binaryXor
                || operator == IASTBinaryExpression.op_binaryOr
                || operator == IASTBinaryExpression.op_shiftLeft
                || operator == IASTBinaryExpression.op_shiftRight;
    }

    /** What the type of an operand amounts to for this rule. */
    private Kind classify(IASTExpression operand) {
        IType type = typeOf(operand);
        IBasicType basic = basicOf(type);
        if (basic != null) {
            IBasicType.Kind kind = basic.getKind();
            if (kind == IBasicType.Kind.eBoolean
                    || kind == IBasicType.Kind.eVoid
                    || kind == IBasicType.Kind.eNullPtr
                    || kind == IBasicType.Kind.eUnspecified
                    || isFloatingKind(kind)) {
                return Kind.OTHER;
            }
            if (basic.isUnsigned() || isUnsignedCharacterKind(kind)) {
                return Kind.UNSIGNED_INTEGER;
            }
            return Kind.INTEGER;
        }
        if (resolve(type) instanceof IEnumeration) return Kind.INTEGER;
        if (isKnown(type)) return Kind.OTHER;
        // The parser could not work the type out: read the declaration.
        String spelling = declaredSpelling(operand);
        if (spelling == null) return Kind.UNKNOWN;
        if (isUnsignedIntegerSpelling(spelling)) return Kind.UNSIGNED_INTEGER;
        if (isIntegerSpelling(spelling)) return Kind.INTEGER;
        return Kind.UNKNOWN;
    }

    /**
     * The kinds that name a floating point type.
     */
    private static boolean isFloatingKind(IBasicType.Kind kind) {
        return kind == IBasicType.Kind.eFloat
                || kind == IBasicType.Kind.eDouble
                || kind == IBasicType.Kind.eFloat128
                || kind == IBasicType.Kind.eDecimal32
                || kind == IBasicType.Kind.eDecimal64
                || kind == IBasicType.Kind.eDecimal128;
    }

    /**
     * The fixed width character types are unsigned by the standard, and the
     * basic type does not say so.
     */
    private static boolean isUnsignedCharacterKind(IBasicType.Kind kind) {
        return kind == IBasicType.Kind.eChar8
                || kind == IBasicType.Kind.eChar16
                || kind == IBasicType.Kind.eChar32;
    }

    /**
     * Whether the written type name denotes an unsigned integer type.
     *
     * <p>Only the names the standard fixes are recognised: the types written
     * with the {@code unsigned} keyword, the fixed width unsigned types and
     * the size type.</p>
     */
    private static boolean isUnsignedIntegerSpelling(String spelling) {
        String type = spelling.toLowerCase(Locale.ROOT).replaceAll("\\s+", "");
        if (type.startsWith("unsigned")) return true;
        if (type.startsWith("uint") && type.endsWith("_t")) return true;
        return type.equals("size_t");
    }

    /** Whether the written type name denotes an integer type. */
    private static boolean isIntegerSpelling(String spelling) {
        String type = spelling.toLowerCase(Locale.ROOT).replaceAll("\\s+", "");
        return type.startsWith("int")
                || type.startsWith("uint")
                || type.startsWith("signed")
                || type.startsWith("unsigned")
                || type.startsWith("long")
                || type.startsWith("short")
                || type.startsWith("char")
                || type.startsWith("wchar")
                || type.endsWith("_t");
    }

    private static void record(Map<String, List<Declaration>> map,
                                IASTDeclarator declarator, String spelling) {
        if (declarator == null || declarator.getName() == null || spelling == null) return;
        String raw = declarator.getName().getRawSignature();
        if (raw == null || raw.isEmpty()) return;
        map.computeIfAbsent(raw, k -> new ArrayList<>())
                .add(new Declaration(spelling, offsetOf(declarator)));
    }

    /**
     * The type the name was declared with.
     *
     * <p>The nearest declaration that starts before the use wins, so a
     * local shadows a parameter that carries the same name.</p>
     */
    private String declaredSpelling(IASTExpression operand) {
        if (!(operand instanceof IASTIdExpression id)) return null;
        IASTName name = id.getName();
        if (name == null) return null;
        String raw = name.getRawSignature();
        if (raw == null || raw.isEmpty()) return null;
        List<Declaration> candidates = declarations.get(raw);
        if (candidates == null || candidates.isEmpty()) return null;
        int useOffset = offsetOf(operand);
        Declaration best = null;
        for (Declaration candidate : candidates) {
            if (useOffset >= 0 && candidate.offset > useOffset) continue;
            if (best == null || candidate.offset > best.offset) best = candidate;
        }
        return best == null ? null : best.spelling;
    }

    private static String spellingOf(org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier specifier) {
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

    private static IType typeOf(IASTExpression expr) {
        if (expr == null) return null;
        try {
            return expr.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /** The basic type behind a type, with the typedefs stripped off. */
    private static IBasicType basicOf(IType type) {
        IType resolved = resolve(type);
        return resolved instanceof IBasicType basic ? basic : null;
    }

    /**
     * True when the type is known well enough to judge. A type the parser
     * could not work out - one that is still a typedef, or one the parser
     * gave up on - is not.
     */
    private static boolean isKnown(IType type) {
        IType resolved = resolve(type);
        if (resolved == null) return false;
        if (resolved instanceof ITypedef) return false;
        return !resolved.getClass().getSimpleName().startsWith("Problem");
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
