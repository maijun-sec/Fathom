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

import org.eclipse.cdt.core.dom.ast.IASTComment;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "nested-comment".
 *
 * <p>Detects: a comment opener inside a C-style block comment.</p>
 *
 * <p>A block comment ends at the first closing delimiter, so a nested
 * opener silently truncates the comment and the text after it is read as
 * code.</p>
 *
 * <p>Comments are not part of the AST tree, so the rule reads them from
 * the translation unit when it is visited.</p>
 *
 * <p>The finding sits on the line the nested opener is on, not on the line
 * the comment starts on: the opener is the thing that goes wrong, and the
 * line it is on is the line the reader has to look at.</p>
 */
public final class NestedCommentChecker extends AbstractStyleCheck {

    public NestedCommentChecker() {
        super("nested-comment", "comment opener inside a C-style comment",
              REQUIRED, IASTNode.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTTranslationUnit unit)) return;
        IASTComment[] comments = unit.getComments();
        if (comments == null) return;
        for (IASTComment comment : comments) {
            if (comment == null || !comment.isBlockComment()) continue;
            String text = CommentText.textOf(comment);
            // the first two characters are the opening delimiter
            int nested = text.indexOf("/*", 2);
            if (nested < 0) continue;
            int line = CommentText.startLine(comment);
            if (line < 1) continue;
            line += CommentText.lineBreaks(text, 0, nested);
            flag(ctx, StyleContext.lineOf(comment, line), "nested C-style comment");
        }
    }
}

/**
 * The text of a comment and the places inside it.
 *
 * <p>Two rules of this package report a place inside a comment rather than
 * the comment itself: the nested opener of a block comment, and the line a
 * line splice pulls into a line comment. Neither place has a node of its
 * own, so the rules work with the comment's text and count the line breaks
 * in it.</p>
 *
 * <p>The helper lives inside the file of {@link NestedCommentChecker} on
 * purpose: the round's contract fixes the set of files the package owns, so
 * a package-private top-level class inside one of the package's own files
 * keeps the shared code next to the rules that use it without adding a file
 * to the package.</p>
 */
final class CommentText {

    private CommentText() {}

    /** The text of a comment, delimiters included. */
    static String textOf(IASTComment comment) {
        if (comment == null) return "";
        char[] chars = comment.getComment();
        return chars == null ? "" : new String(chars);
    }

    /** The line the comment starts on, or {@code -1} when it has no location. */
    static int startLine(IASTComment comment) {
        if (comment == null) return -1;
        IASTFileLocation loc;
        try {
            loc = comment.getFileLocation();
        } catch (RuntimeException ex) {
            return -1;
        }
        return loc == null ? -1 : loc.getStartingLineNumber();
    }

    /**
     * The number of line breaks in a stretch of text.
     *
     * <p>A CRLF pair counts once: the carriage return is followed by the line
     * feed, so it is not a break of its own.</p>
     */
    static int lineBreaks(String text, int from, int to) {
        if (text == null) return 0;
        int n = 0;
        int end = Math.min(to, text.length());
        for (int i = Math.max(from, 0); i < end; i++) {
            char c = text.charAt(i);
            if (c == '\n') {
                n++;
            } else if (c == '\r' && (i + 1 >= end || text.charAt(i + 1) != '\n')) {
                n++;
            }
        }
        return n;
    }
}
