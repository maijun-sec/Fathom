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

import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "empty-file".
 *
 * <p>Detects: a file that holds no code at all.</p>
 *
 * <p>A file without a declaration, without a comment and without a
 * preprocessor statement is empty: it contributes nothing to the build and
 * usually only exists because a file was created and never filled in.</p>
 */
public final class EmptyFileChecker extends AbstractStyleCheck {

    public EmptyFileChecker() {
        super("empty-file", "file without any content",
              ADVISORY, IASTNode.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        // The content of the file is judged in finish.
    }

    @Override
    public void finish(StyleContext ctx) {
        IASTTranslationUnit unit = ctx.unit();
        if (unit.getDeclarations().length > 0) return;
        if (unit.getComments().length > 0) return;
        if (unit.getAllPreprocessorStatements().length > 0) return;
        flag(ctx, unit, "file without any content");
    }
}
