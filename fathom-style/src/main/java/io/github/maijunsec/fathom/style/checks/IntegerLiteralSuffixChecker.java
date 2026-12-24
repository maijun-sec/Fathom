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

import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "integer-literal-suffix".
 *
 * <p>Detects: an integer constant that initialises an unsigned-typed
 * variable but carries no {@code u} / {@code U} suffix.</p>
 *
 * <p>Without the suffix the constant has type {@code int} and is converted
 * to the unsigned type afterwards, which changes the value of every
 * constant that does not fit into an {@code int}.</p>
 *
 * <p>The unsignedness is read from the declaration the constant
 * initialises, written as it was in the source: a header type such as
 * {@code uint32_t} counts as unsigned even when the parser cannot resolve
 * it.</p>
 */
public final class IntegerLiteralSuffixChecker extends AbstractStyleCheck {

    public IntegerLiteralSuffixChecker() {
        super("integer-literal-suffix", "integer constant without an explicit unsigned suffix",
              REQUIRED, IASTLiteralExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTLiteralExpression lit)) return;
        if (lit.getKind() != IASTLiteralExpression.lk_integer_constant) return;
        String raw = lit.getRawSignature();
        if (raw == null) return;
        if (hasUnsignedSuffix(raw)) return;
        if (!isUnsignedType(declaredType(lit))) return;
        flag(ctx, lit, "integer constant without an unsigned suffix: " + raw);
    }

    /** Whether the literal carries a {@code u} or {@code U} suffix. */
    private static boolean hasUnsignedSuffix(String raw) {
        String suffix = suffix(raw);
        return suffix.indexOf('u') >= 0 || suffix.indexOf('U') >= 0;
    }

    /** The suffix of an integer literal: the trailing {@code u}, {@code U}, {@code l}, {@code L}. */
    private static String suffix(String raw) {
        int end = raw.length();
        int start = end;
        while (start > 0 && isSuffixCharacter(raw.charAt(start - 1))) start--;
        return raw.substring(start, end);
    }

    private static boolean isSuffixCharacter(char c) {
        return c == 'u' || c == 'U' || c == 'l' || c == 'L';
    }

    /**
     * The type the constant initialises, written as it was in the source.
     *
     * <p>Only a constant that is the whole initialiser is considered: a
     * constant that is one term of an initialiser expression is left
     * alone.</p>
     */
    private static String declaredType(IASTLiteralExpression lit) {
        IASTNode node = lit.getParent();
        IASTEqualsInitializer initializer = null;
        while (node != null) {
            if (node instanceof IASTEqualsInitializer) {
                initializer = (IASTEqualsInitializer) node;
                break;
            }
            if (node instanceof IASTSimpleDeclaration) return null;
            node = node.getParent();
        }
        if (initializer == null) return null;
        IASTInitializerClause clause = initializer.getInitializerClause();
        if (clause != lit) return null;
        IASTNode declaration = initializer.getParent();
        while (declaration != null && !(declaration instanceof IASTSimpleDeclaration)) {
            declaration = declaration.getParent();
        }
        if (!(declaration instanceof IASTSimpleDeclaration simple)) return null;
        IASTDeclSpecifier specifier = simple.getDeclSpecifier();
        return specifier == null ? null : specifier.getRawSignature();
    }

    /** Whether a written type name denotes an unsigned type. */
    private static boolean isUnsignedType(String spelling) {
        if (spelling == null) return false;
        String type = spelling.toLowerCase(Locale.ROOT).replaceAll("\\s+", "");
        if (type.startsWith("unsigned")) return true;
        return type.startsWith("uint") && type.endsWith("_t");
    }
}
