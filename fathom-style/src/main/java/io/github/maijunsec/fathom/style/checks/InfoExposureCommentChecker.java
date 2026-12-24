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
import java.util.regex.Pattern;

import org.eclipse.cdt.core.dom.ast.IASTComment;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "info-exposure-comment".
 *
 * <p>Detects: a comment that names a secret.</p>
 *
 * <p>A comment that says which password, which key or which token the
 * program uses tells the reader where to look, and comments are the
 * part of the source that is copied into tickets, into chat and into
 * review discussions far more freely than the code is.</p>
 *
 * <p>The predicate: a comment whose text contains one of the words
 * that name a secret - {@code password}, {@code passwd},
 * {@code secret}, {@code api key}, {@code apikey}, {@code private key},
 * {@code credential}, {@code confidential}, {@code internal only},
 * {@code do not share} - or a mention of a credential token.</p>
 *
 * <p>A bare mention of the word "token" is not enough: the word is also
 * used for a preprocessor token and for a lexical token, and a comment
 * about those does not expose anything. The word is therefore only read
 * as a secret when it names a credential - an access token, an
 * authentication token, a bearer token - or when it is given a
 * value.</p>
 */
public final class InfoExposureCommentChecker extends AbstractStyleCheck {

    /** The words that name a secret. */
    private static final Set<String> SECRET_WORDS = Set.of(
            "password", "passwd", "secret", "api key", "apikey", "private key",
            "credential", "internal only", "confidential", "do not share");

    /** The qualifiers that turn the word "token" into a credential. */
    private static final Set<String> TOKEN_QUALIFIERS = Set.of(
            "access", "auth", "authentication", "api", "bearer", "session",
            "refresh", "security", "oauth", "jwt");

    /** A token that is given a value. */
    private static final Pattern TOKEN_WITH_VALUE =
            Pattern.compile("\\btokens?\\b\\s*[:=]");

    public InfoExposureCommentChecker() {
        super("info-exposure-comment", "comment that names a secret",
              REQUIRED, IASTNode.class);
    }

    @Override
    public void init(StyleContext ctx) {
        for (IASTComment comment : ctx.unit().getComments()) {
            if (comment == null) continue;
            String text = new String(comment.getComment());
            if (!namesASecret(text)) continue;
            flag(ctx, comment, "comment that names a secret: "
                    + firstLine(text));
        }
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        // The comments of a translation unit are not part of its tree, so
        // they are read in init() rather than in the walk.
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Whether the comment text names a secret. */
    private static boolean namesASecret(String text) {
        if (text == null) return false;
        String lower = text.toLowerCase(Locale.ROOT);
        for (String word : SECRET_WORDS) {
            if (lower.contains(word)) return true;
        }
        return namesACredentialToken(lower);
    }

    /** Whether the comment talks about a credential token. */
    private static boolean namesACredentialToken(String lower) {
        if (!lower.contains("token")) return false;
        if (TOKEN_WITH_VALUE.matcher(lower).find()) return true;
        for (String qualifier : TOKEN_QUALIFIERS) {
            if (lower.contains(qualifier + " token")
                    || lower.contains(qualifier + "-token")
                    || lower.contains(qualifier + "_token")) {
                return true;
            }
        }
        return false;
    }

    /** The first line of a text, for the finding message. */
    private static String firstLine(String text) {
        int end = text.indexOf('\n');
        String line = end < 0 ? text : text.substring(0, end);
        line = line.replaceAll("\\s+", " ").trim();
        return line.length() > 60 ? line.substring(0, 60) + "..." : line;
    }
}
