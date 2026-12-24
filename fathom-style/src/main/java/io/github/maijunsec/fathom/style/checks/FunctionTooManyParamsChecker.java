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
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "function-too-many-params".
 *
 * <p>Detects: a function with an unusually large parameter list - more than
 * {@value #MAX_PARAMETERS} parameters.</p>
 *
 * <p>A long parameter list is hard to call correctly: the caller has to keep
 * the order of the arguments in mind, and two arguments of the same type can
 * be swapped without a diagnostic. It also signals that the function wants
 * a group of values rather than one, which a structure expresses better.</p>
 */
public final class FunctionTooManyParamsChecker extends AbstractStyleCheck {

    /** The largest parameter list that is not reported. */
    private static final int MAX_PARAMETERS = 5;

    public FunctionTooManyParamsChecker() {
        super("function-too-many-params", "function has too many parameters",
                ADVISORY, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition fn)) return;
        if (!(fn.getDeclarator() instanceof IASTStandardFunctionDeclarator fd)) return;
        IASTParameterDeclaration[] params = fd.getParameters();
        if (params.length <= MAX_PARAMETERS) return;
        flag(ctx, fn, "function takes " + params.length
                + " parameters, more than the " + MAX_PARAMETERS + " allowed");
    }
}
