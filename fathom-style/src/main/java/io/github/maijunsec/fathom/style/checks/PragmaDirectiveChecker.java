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
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorPragmaStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "pragma-directive".
 *
 * <p>Detects: a {@code #pragma} directive and the {@code _Pragma}
 * operator.</p>
 *
 * <p>Covers MISRA C++:2023 rule 19.6.1: the {@code #pragma} directive
 * should not be used. A pragma is an instruction to the compiler that
 * the language does not define, so what it does depends on the compiler
 * that reads it - and the source says nothing about which one that
 * should be.</p>
 *
 * <p>The presence of the pragma is the defect here, so every pragma is
 * reported. The message says which form it is, so the reader can tell
 * the {@code _Pragma} operator from the directive.</p>
 */
public final class PragmaDirectiveChecker extends AbstractStyleCheck {

    public PragmaDirectiveChecker() {
        super("pragma-directive", "pragma directive",
              ADVISORY, IASTPreprocessorPragmaStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorPragmaStatement pragma)) return;
        flag(ctx, node, pragma.isPragmaOperator()
                ? "_Pragma operator"
                : "pragma directive: " + StyleContext.textOf(node));
    }
}
