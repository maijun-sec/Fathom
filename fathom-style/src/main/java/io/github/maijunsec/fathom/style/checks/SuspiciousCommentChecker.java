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

import java.util.List;
import java.util.regex.Pattern;

import org.eclipse.cdt.core.dom.ast.IASTComment;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "suspicious-comment".
 *
 * <p>Detects: a comment that marks unfinished work.</p>
 *
 * <p>A comment that says the code is temporary, that something is not
 * implemented yet or that a part needs review is a promise to come back.
 * The promise is rarely kept, so the marker is a marker of debt: it should
 * be tracked somewhere other than in the source.</p>
 *
 * <p>The markers are {@code HACK}, {@code XXX}, {@code FIXME},
 * {@code WORKAROUND}, {@code not implemented}, {@code for now},
 * {@code temporary}, {@code do not use} and {@code needs review}. They are
 * matched case-insensitively on word boundaries.</p>
 *
 * <p>Comments are not part of the AST tree in CDT, so the rule reads them
 * from the translation unit after the walk.</p>
 */
public final class SuspiciousCommentChecker extends AbstractStyleCheck {

    /** The markers of unfinished work. */
    private static final List<String> MARKERS = List.of(
            "HACK", "XXX", "FIXME", "WORKAROUND",
            "not implemented", "for now", "temporary",
            "do not use", "needs review");

    public SuspiciousCommentChecker() {
        super("suspicious-comment", "comment that marks unfinished work",
              ADVISORY, IASTNode.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        // The comments are not part of the AST tree: they are read in finish.
    }

    @Override
    public void finish(StyleContext ctx) {
        for (IASTComment comment : ctx.unit().getComments()) {
            if (comment == null) continue;
            String text = new String(comment.getComment());
            if (text == null) continue;
            for (String marker : MARKERS) {
                if (matches(text, marker)) {
                    flag(ctx, comment, "suspicious comment (" + marker + "): "
                            + firstLine(text));
                    break;
                }
            }
        }
    }

    /** True when the comment holds the marker on a word boundary. */
    private static boolean matches(String text, String marker) {
        return Pattern.compile("(?i)\\b" + Pattern.quote(marker) + "\\b")
                .matcher(text)
                .find();
    }

    /** The first line of the comment, for the message. */
    private static String firstLine(String text) {
        int end = text.indexOf('\n');
        String line = end < 0 ? text : text.substring(0, end);
        return line.trim();
    }
}
