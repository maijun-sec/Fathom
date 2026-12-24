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

import java.util.Locale;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTCastExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTTypeId;
import org.eclipse.cdt.core.dom.ast.IBasicType;
import org.eclipse.cdt.core.dom.ast.IEnumeration;
import org.eclipse.cdt.core.dom.ast.IPointerType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "pointer-to-integer-cast".
 *
 * <p>Detects: a cast from a pointer to an integer type.</p>
 *
 * <p>Covers MISRA C++:2023 rule 8.2.7 (Advisory): a cast should not convert
 * a pointer type to an integral type. Turning a pointer into an integer
 * drops the provenance of the value: the compiler can no longer tell that
 * the integer once denoted an address. The reverse direction is reported
 * by the {@code integer-to-pointer-cast} rule.</p>
 *
 * <p>An enumerated type counts as an integer type here: the value it holds
 * is the value of the integer type it is built on.</p>
 *
 * <h2>How the target type is read</h2>
 *
 * <p>The corpus is parsed without an include path, so every type that is
 * named in a standard header - {@code int32_t}, {@code std::uintptr_t} -
 * is unresolved: the type of the cast comes back as a problem type and
 * the type system cannot answer the question. The rule therefore reads the
 * target by the name the source <em>writes</em>, taken from the
 * {@link IASTTypeId} of the cast, and falls back to the type system only
 * for a target the parser could resolve (a built-in type or an
 * enumeration declared in the translation unit).</p>
 *
 * <p>The integral test is strict on purpose. A cast whose target is spelled
 * as anything but an integer type - a pointer type, a class type, a
 * floating point type - is not a pointer-to-integer cast, and reporting
 * every pointer-to-pointer cast would drown the rule in noise.</p>
 */
public final class PointerToIntegerCastChecker extends AbstractStyleCheck {

    /**
     * The built-in integer type keywords.
     *
     * <p>A type written as a combination of these words - {@code unsigned
     * long}, {@code long long}, {@code signed char} - is an integer type
     * too.</p>
     */
    private static final Set<String> INTEGER_KEYWORDS = Set.of(
            "int", "char", "short", "long", "unsigned", "signed");

    /**
     * The standard integer typedefs that count as an integral type.
     *
     * <p>The list is the integer typedefs of the C standard library: the
     * exact-width, the least-width, the fastest-width and the
     * pointer-width types of {@code <stdint.h>} (C99 section 7.18, C11
     * section 7.20), together with {@code size_t}, {@code ssize_t} and
     * {@code ptrdiff_t} of {@code <stddef.h>} and the C++ character types
     * {@code char16_t}, {@code char32_t} and {@code wchar_t}.</p>
     */
    private static final Set<String> STANDARD_INTEGER_TYPES = Set.of(
            "int8_t", "int16_t", "int32_t", "int64_t",
            "uint8_t", "uint16_t", "uint32_t", "uint64_t",
            "int_least8_t", "int_least16_t", "int_least32_t", "int_least64_t",
            "uint_least8_t", "uint_least16_t", "uint_least32_t", "uint_least64_t",
            "int_fast8_t", "int_fast16_t", "int_fast32_t", "int_fast64_t",
            "uint_fast8_t", "uint_fast16_t", "uint_fast32_t", "uint_fast64_t",
            "intptr_t", "uintptr_t", "intmax_t", "uintmax_t",
            "size_t", "ssize_t", "ptrdiff_t",
            "char16_t", "char32_t", "wchar_t");

    /**
     * The integer types that exist to hold a pointer.
     *
     * <p>{@code uintptr_t} and {@code intptr_t} are the integer types the
     * standard library defines for the very purpose of holding the value
     * of a pointer, so a pointer cast to one of them is the portable way of
     * doing it and is not reported.</p>
     */
    private static final Set<String> POINTER_SIZED_TYPES = Set.of(
            "uintptr_t", "intptr_t");

    public PointerToIntegerCastChecker() {
        super("pointer-to-integer-cast", "pointer cast to an integer type",
                REQUIRED, IASTCastExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCastExpression cast)) return;
        if (!isPointer(operandType(cast))) return;
        if (!isIntegralTarget(cast)) return;
        flag(ctx, cast, "pointer cast to an integer type");
    }

    private static IType operandType(IASTCastExpression cast) {
        IASTExpression operand = cast.getOperand();
        if (operand == null) return null;
        try {
            return operand.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private static IType targetType(IASTCastExpression cast) {
        try {
            return cast.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private static boolean isPointer(IType type) {
        return resolve(type) instanceof IPointerType;
    }

    /**
     * Whether the target of the cast is an integer type.
     *
     * <p>A target the parser could resolve is judged by the type system: a
     * basic type is judged by the kind it carries, an enumeration by the
     * integer type it is built on. A target the parser could not resolve is
     * judged by the name the source spells.</p>
     */
    private static boolean isIntegralTarget(IASTCastExpression cast) {
        String spelled = spelledTarget(cast);
        IType target = targetType(cast);
        boolean integral;
        if (target instanceof IEnumeration) {
            integral = true;
        } else if (target instanceof IBasicType basic) {
            integral = isIntegralBasic(basic);
        } else {
            integral = isIntegralSpelling(spelled);
        }
        if (!integral) return false;
        return spelled == null || !POINTER_SIZED_TYPES.contains(spelled);
    }

    /**
     * Whether a basic type holds an integer value.
     *
     * <p>The kind of a basic type does not carry the width or the signedness:
     * an {@code int}, a {@code short}, a {@code long} and an
     * {@code unsigned long} all share one kind. The basic type carries the
     * width and the signedness in its own properties, so a type is judged
     * by the value it holds and not by the name of its kind: an integer type
     * of any width and any signedness holds an integer value, a character
     * type holds one as well.</p>
     */
    private static boolean isIntegralBasic(IBasicType basic) {
        IBasicType.Kind kind = basic.getKind();
        if (kind == IBasicType.Kind.eBoolean
                || kind == IBasicType.Kind.eVoid
                || kind == IBasicType.Kind.eNullPtr
                || kind == IBasicType.Kind.eUnspecified) {
            return false;
        }
        return !isFloatingKind(kind);
    }

    /** The kinds that name a floating point type. */
    private static boolean isFloatingKind(IBasicType.Kind kind) {
        return kind == IBasicType.Kind.eFloat
                || kind == IBasicType.Kind.eDouble
                || kind == IBasicType.Kind.eFloat128
                || kind == IBasicType.Kind.eDecimal32
                || kind == IBasicType.Kind.eDecimal64
                || kind == IBasicType.Kind.eDecimal128;
    }

    /**
     * The name the cast writes its target type with.
     *
     * <p>The name is taken from the type specifier of the cast's
     * {@link IASTTypeId}, with a namespace qualifier stripped: a cast to
     * {@code std::uintptr_t} is written down as {@code uintptr_t}. A target
     * that is spelled as a pointer has no name of its own and yields
     * {@code null}, because a pointer is not an integer type.</p>
     */
    private static String spelledTarget(IASTCastExpression cast) {
        IASTTypeId typeId = cast.getTypeId();
        if (typeId == null) return null;
        IASTDeclarator declarator = typeId.getAbstractDeclarator();
        if (declarator != null && declarator.getPointerOperators().length > 0) {
            return null;
        }
        IASTDeclSpecifier specifier = typeId.getDeclSpecifier();
        if (specifier == null) return null;
        String spelled = withoutQualifiers(LibraryRuleSupport.declSpecName(specifier));
        if (spelled == null || spelled.isEmpty()) return null;
        return LibraryRuleSupport.simpleName(spelled);
    }

    /**
     * The written type name without its qualifiers.
     *
     * <p>{@code const}, {@code volatile} and {@code constexpr} say how the
     * value is used, not what it holds, so they are dropped before the name
     * is compared with the list of integer types.</p>
     */
    private static String withoutQualifiers(String spelled) {
        if (spelled == null) return null;
        StringBuilder sb = new StringBuilder();
        for (String word : spelled.split("\\s+")) {
            if (word.isEmpty()) continue;
            String lower = word.toLowerCase(Locale.ROOT);
            if (lower.equals("const") || lower.equals("volatile")
                    || lower.equals("constexpr")) {
                continue;
            }
            sb.append(word).append(' ');
        }
        return sb.toString().trim();
    }

    /**
     * Whether a written type name names an integer type.
     *
     * <p>A name is an integer type when it is one of the standard integer
     * typedefs, or when it is written as one of the built-in integer
     * keywords or a combination of them.</p>
     */
    private static boolean isIntegralSpelling(String spelled) {
        if (spelled == null || spelled.isEmpty()) return false;
        if (STANDARD_INTEGER_TYPES.contains(spelled)) return true;
        String[] words = spelled.toLowerCase(Locale.ROOT).split("\\s+");
        if (words.length == 0) return false;
        for (String word : words) {
            if (word.isEmpty()) continue;
            if (!INTEGER_KEYWORDS.contains(word)) return false;
        }
        return true;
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
