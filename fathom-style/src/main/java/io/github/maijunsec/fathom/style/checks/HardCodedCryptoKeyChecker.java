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

import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "hard-coded-crypto-key".
 *
 * <p>Detects: a cryptographic key, initialisation vector, nonce, salt or
 * cipher key written into the source as a literal.</p>
 *
 * <p>A key that lives in the source protects nothing: the same key is in
 * every build, in the version control history and in every copy of the
 * binary. It also cannot be rotated without a new release.</p>
 *
 * <p>The predicate: an initialiser whose value is a string literal of at
 * least eight characters, whose target name reads like a key - one of its
 * words is {@code key}, {@code iv}, {@code nonce}, {@code salt},
 * {@code seed} or {@code cipher}. The name is split into words on the
 * non-letter characters and on the camel-case humps, so
 * {@code encryptionKey} counts and {@code driveway} does not.</p>
 */
public final class HardCodedCryptoKeyChecker extends AbstractStyleCheck {

    /** The words that read like a cryptographic key. */
    private static final Set<String> KEY_WORDS =
            Set.of("key", "iv", "nonce", "salt", "seed", "cipher");

    /** The shortest value that can be a key. */
    private static final int MINIMUM_LENGTH = 8;

    public HardCodedCryptoKeyChecker() {
        super("hard-coded-crypto-key", "cryptographic key written into the source as a literal",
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
        if (!isKeyName(variable)) return;
        String value = stringValue(literal);
        if (value == null || value.length() < MINIMUM_LENGTH) return;
        flag(ctx, initializer, "hard-coded cryptographic key in '" + variable + "'");
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Whether the name reads like the name of a key. */
    private static boolean isKeyName(String name) {
        for (String word : wordsOf(name)) {
            if (KEY_WORDS.contains(word)) return true;
        }
        return false;
    }

    /**
     * The lower-case words a name is built from.
     *
     * <p>The name is cut at the characters that cannot be part of a word
     * and at the humps of a camel-case name, so {@code encryptionKey}
     * yields {@code encryption} and {@code key} while {@code IVKey}
     * yields {@code iv} and {@code key}.</p>
     */
    private static Set<String> wordsOf(String name) {
        Set<String> words = new LinkedHashSet<>();
        if (name == null) return words;
        StringBuilder current = new StringBuilder();
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (!Character.isLetterOrDigit(c)) {
                flush(current, words);
                continue;
            }
            boolean upper = Character.isUpperCase(c);
            boolean nextUpper = i + 1 < name.length() && Character.isUpperCase(name.charAt(i + 1));
            if (upper && current.length() > 0 && !nextUpper) {
                flush(current, words);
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
