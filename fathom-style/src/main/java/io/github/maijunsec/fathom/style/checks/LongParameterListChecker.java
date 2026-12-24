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

import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "long-parameter-list".
 *
 * <p>Detects: a function definition with more than seven parameters.</p>
 *
 * <p>A long parameter list is a design smell: the caller has to remember
 * the order of the arguments, and every change to the list touches every
 * call. Seven is the point where the list stops being readable in one
 * glance.</p>
 */
public final class LongParameterListChecker extends AbstractStyleCheck {

    /** The number of parameters a function may have. */
    private static final int MAX_PARAMETERS = 7;

    public LongParameterListChecker() {
        super("long-parameter-list", "function with an unusually long parameter list",
              ADVISORY, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition definition)) return;
        if (!(definition.getDeclarator() instanceof IASTStandardFunctionDeclarator declarator)) {
            return;
        }
        int parameters = declarator.getParameters().length;
        if (parameters <= MAX_PARAMETERS) return;
        flag(ctx, definition, "function with " + parameters
                + " parameters: " + definition.getRawSignature());
    }
}
