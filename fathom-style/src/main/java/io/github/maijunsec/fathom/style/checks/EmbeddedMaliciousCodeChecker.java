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

import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "embedded-malicious-code".
 *
 * <p>Detects: a credential built into the source - a back door that only
 * the author knows.</p>
 *
 * <p>A comparison against a literal that reads like a credential
 * ({@code "admin"}, {@code "root"}, a long opaque token) is the shape of a
 * hidden way in: the program accepts a secret that is written in the
 * source, so the source is the secret, and everyone who reads the source
 * has it.</p>
 *
 * <p>The predicate: a string literal that looks like a credential -
 * one of its words is {@code admin}, {@code root}, {@code password},
 * {@code secret}, {@code master} or {@code backdoor}, or it is an opaque
 * token of at least sixteen characters that mixes letters and digits -
 * used either in a comparison against an identifier, or as the value of a
 * variable whose name reads like a credential.</p>
 */
public final class EmbeddedMaliciousCodeChecker extends AbstractStyleCheck {

    /** The words that make a literal read like a credential. */
    private static final Set<String> CREDENTIAL_WORDS =
            Set.of("admin", "root", "password", "secret", "master", "backdoor");

    /** The name fragments that read like a credential. */
    private static final Set<String> CREDENTIAL_NAME_FRAGMENTS =
            Set.of("credential", "secret", "token", "passwd", "pwd", "password", "admin");

    /** The shortest opaque token that is reported. */
    private static final int MINIMUM_TOKEN_LENGTH = 16;

    public EmbeddedMaliciousCodeChecker() {
        super("embedded-malicious-code", "credential embedded in the source",
              REQUIRED, IASTBinaryExpression.class, IASTEqualsInitializer.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTBinaryExpression binary) {
            checkComparison(binary, ctx);
            return;
        }
        if (node instanceof IASTEqualsInitializer initializer) {
            checkInitialiser(initializer, ctx);
        }
    }

    // ─────────────────────────── the rule ───────────────────────────

    /** A credential compared against an identifier. */
    private void checkComparison(IASTBinaryExpression binary, StyleContext ctx) {
        int operator = binary.getOperator();
        if (operator != IASTBinaryExpression.op_equals
                && operator != IASTBinaryExpression.op_notequals) {
            return;
        }
        IASTExpression left = binary.getOperand1();
        IASTExpression right = binary.getOperand2();
        if (isCredentialLiteral(left) && isIdentifier(right)) {
            flag(ctx, binary, "credential embedded in the source: "
                    + StyleContext.textOf(binary));
            return;
        }
        if (isCredentialLiteral(right) && isIdentifier(left)) {
            flag(ctx, binary, "credential embedded in the source: "
                    + StyleContext.textOf(binary));
        }
    }

    /** A credential assigned to a variable that reads like a credential. */
    private void checkInitialiser(IASTEqualsInitializer initializer, StyleContext ctx) {
        IASTInitializerClause clause = initializer.getInitializerClause();
        if (!(clause instanceof IASTLiteralExpression literal)) return;
        if (literal.getKind() != IASTLiteralExpression.lk_string_literal) return;
        IASTNode parent = initializer.getParent();
        if (!(parent instanceof IASTDeclarator declarator)) return;
        IASTName name = declarator.getName();
        if (name == null) return;
        String variable = name.getRawSignature();
        if (variable == null) return;
        if (!isCredentialName(variable)) return;
        String value = stringValue(literal);
        if (value == null) return;
        if (!looksLikeCredential(value)) return;
        flag(ctx, initializer, "credential embedded in the source: " + variable);
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Whether the expression is a literal that looks like a credential. */
    private static boolean isCredentialLiteral(IASTExpression expression) {
        if (!(expression instanceof IASTLiteralExpression literal)) return false;
        if (literal.getKind() != IASTLiteralExpression.lk_string_literal) return false;
        String value = stringValue(literal);
        if (value == null) return false;
        return looksLikeCredential(value);
    }

    /** Whether the expression is a plain identifier. */
    private static boolean isIdentifier(IASTExpression expression) {
        if (!(expression instanceof IASTIdExpression id)) return false;
        IASTName name = id.getName();
        return name != null && name.getRawSignature() != null;
    }

    /** Whether the text reads like a credential. */
    private static boolean looksLikeCredential(String text) {
        for (String word : wordsOf(text)) {
            if (CREDENTIAL_WORDS.contains(word)) return true;
        }
        return isOpaqueToken(text);
    }

    /**
     * Whether the text is an opaque token.
     *
     * <p>An opaque token is at least sixteen characters long, holds only
     * the characters a key or a password is written with, and mixes
     * letters with digits. A path or a sentence is not one: a path holds
     * a separator and a sentence holds a space.</p>
     */
    private static boolean isOpaqueToken(String text) {
        if (text.length() < MINIMUM_TOKEN_LENGTH) return false;
        boolean digit = false;
        boolean letter = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (Character.isDigit(c)) {
                digit = true;
            } else if (Character.isLetter(c)) {
                letter = true;
            } else if (c != '+' && c != '=' && c != '-' && c != '_') {
                return false;
            }
        }
        return digit && letter;
    }

    /** Whether the name reads like the name of a credential. */
    private static boolean isCredentialName(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        for (String fragment : CREDENTIAL_NAME_FRAGMENTS) {
            if (lower.contains(fragment)) return true;
        }
        return false;
    }

    /** The lower-case words a text is built from. */
    private static Set<String> wordsOf(String text) {
        Set<String> words = new LinkedHashSet<>();
        StringBuilder current = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (!Character.isLetterOrDigit(c)) {
                flush(current, words);
                continue;
            }
            current.append(Character.toLowerCase(c));
        }
        flush(current, words);
        return words;
    }

    /** Moves the pending word into the set. */
    private static void flush(StringBuilder current, Set<String> words) {
        if (current.length() == 0) return;
        words.add(current.toString());
        current.setLength(0);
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
