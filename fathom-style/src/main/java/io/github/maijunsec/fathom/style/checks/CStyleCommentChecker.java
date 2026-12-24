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
 * Content-derived rule id: "c-style-comment".
 *
 * <p>Detects: a C-style block comment, that is a comment that starts with
 * the slash-star delimiter instead of the double slash of a line
 * comment.</p>
 *
 * <p>The rule is a style rule: a line comment ends at the end of the line
 * and cannot swallow the code that follows it, so it is the form to
 * prefer.</p>
 *
 * <p>Comments are not part of the AST tree, so the rule reads them from
 * the translation unit when it is visited.</p>
 */
public final class CStyleCommentChecker extends AbstractStyleCheck {

    public CStyleCommentChecker() {
        super("c-style-comment", "C-style block comment",
              ADVISORY, IASTNode.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTTranslationUnit unit)) return;
        IASTComment[] comments = unit.getComments();
        if (comments == null) return;
        for (IASTComment comment : comments) {
            if (comment == null || !comment.isBlockComment()) continue;
            flag(ctx, comment, "C-style block comment");
        }
    }
}
