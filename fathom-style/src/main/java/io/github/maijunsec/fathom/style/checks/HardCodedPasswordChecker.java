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

import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "hard-coded-password".
 *
 * <p>Detects: a password written into the source as a string literal.</p>
 *
 * <p>A password that lives in the source lives in the version control
 * history, in every build of the product, and in every copy of the
 * artefact the product ships. It is not a secret that can be rotated; it
 * is a fact about the program.</p>
 *
 * <p>The predicate: an initialiser whose value is a string literal, whose
 * target name reads like a password - it contains {@code pass},
 * {@code pwd}, {@code secret} or {@code credential} - and whose value is
 * not one of the placeholders that carry no secret ({@code "password"},
 * {@code "changeme"}, {@code "***"} or the empty string).</p>
 */
public final class HardCodedPasswordChecker extends AbstractStyleCheck {

    /** The name fragments that read like a password. */
    private static final Set<String> PASSWORD_FRAGMENTS =
            Set.of("pass", "pwd", "secret", "credential");

    /** The values that carry no secret and are therefore left alone. */
    private static final Set<String> PLACEHOLDERS =
            Set.of("", "password", "changeme", "***", "xxx", "todo");

    public HardCodedPasswordChecker() {
        super("hard-coded-password", "password written into the source as a literal",
              REQUIRED, IASTEqualsInitializer.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTEqualsInitializer initializer)) return;
        IASTInitializerClause clause = initializer.getInitializerClause();
        if (!(clause instanceof IASTLiteralExpression literal)) return;
        if (literal.getKind() != IASTLiteralExpression.lk_string_literal) return;
        IASTNode parent = initializer.getParent();
        if (!(parent instanceof IASTDeclarator declarator)) return;
        IASTName name = declarator.getName();
        if (name == null) return;
        String variable = name.getRawSignature();
        if (variable == null) return;
        if (!isPasswordName(variable)) return;
        String value = stringValue(literal);
        if (value == null) return;
        if (PLACEHOLDERS.contains(value.toLowerCase(Locale.ROOT))) return;
        flag(ctx, initializer, "hard-coded password in '" + variable + "'");
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Whether the name reads like the name of a password. */
    private static boolean isPasswordName(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        for (String fragment : PASSWORD_FRAGMENTS) {
            if (lower.contains(fragment)) return true;
        }
        return false;
    }

    /** The text of a string literal, without the quotes. */
    private static String stringValue(IASTLiteralExpression literal) {
        String raw = literal.getRawSignature();
        if (raw == null) return null;
        String text = raw.trim();
        if (text.length() >= 2 && text.charAt(0) == '"' && text.charAt(text.length() - 1) == '"') {
            return text.substring(1, text.length() - 1);
        }
        return text;
    }
}
