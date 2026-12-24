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
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "line-splice-in-comment".
 *
 * <p>Detects: a line splice inside a line comment, that is a backslash at
 * the end of a line that continues a line comment onto the next line.</p>
 *
 * <p>The splice happens before the comment is removed, so the next line
 * is part of the comment as well. The code that follows is commented out
 * without the reader seeing it.</p>
 *
 * <p>Comments are not part of the AST tree, so the rule reads them from
 * the translation unit when it is visited.</p>
 *
 * <p>The finding sits on the line the splice pulls into the comment, not on
 * the line the comment starts on: that is the line the reader does not
 * see, and the line the splice costs.</p>
 */
public final class LineSpliceInCommentChecker extends AbstractStyleCheck {

    public LineSpliceInCommentChecker() {
        super("line-splice-in-comment", "line splicing inside a line comment",
              REQUIRED, IASTNode.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTTranslationUnit unit)) return;
        IASTComment[] comments = unit.getComments();
        if (comments == null) return;
        for (IASTComment comment : comments) {
            if (comment == null || comment.isBlockComment()) continue;
            String text = CommentText.textOf(comment);
            int splice = spliceIndex(text);
            if (splice < 0) continue;
            int line = CommentText.startLine(comment);
            if (line < 1) continue;
            // the backslash ends its own line, so the line it pulls into the
            // comment is one line further down
            line += CommentText.lineBreaks(text, 0, splice) + 1;
            flag(ctx, StyleContext.lineOf(comment, line),
                    "line splicing inside a line comment");
        }
    }

    /**
     * The index of the backslash that ends a line, or {@code -1} when there
     * is none.
     *
     * <p>The index points at the backslash; the line break follows it.</p>
     */
    private static int spliceIndex(String text) {
        for (int i = 0; i + 1 < text.length(); i++) {
            if (text.charAt(i) != '\\') continue;
            char next = text.charAt(i + 1);
            if (next == '\n' || next == '\r') return i;
        }
        return -1;
    }
}
