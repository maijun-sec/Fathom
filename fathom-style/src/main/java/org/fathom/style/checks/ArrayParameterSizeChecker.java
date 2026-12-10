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
package org.fathom.style.checks;

import org.eclipse.cdt.core.dom.ast.IASTArrayDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTArrayModifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "array-parameter-size".
 *
 * <p>Detects: an array parameter that is declared without a size, as in
 * {@code void f(int a[])}.</p>
 *
 * <p>The size of an array parameter is not part of the parameter's type -
 * the parameter decays to a pointer - so a declaration without a size tells
 * the callee nothing about how many elements the caller passes. The callee
 * has to guess, and the guess is unchecked.</p>
 *
 * <p>Covers MISRA C++:2023 rule 11.3.1 (Advisory): a variable of array type
 * should not be declared.</p>
 */
public final class ArrayParameterSizeChecker extends AbstractStyleCheck {

    public ArrayParameterSizeChecker() {
        super("array-parameter-size", "array parameter declared without a size",
                ADVISORY, IASTParameterDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTParameterDeclaration param)) return;
        IASTDeclarator declarator = param.getDeclarator();
        if (!(declarator instanceof IASTArrayDeclarator array)) return;
        for (IASTArrayModifier modifier : array.getArrayModifiers()) {
            if (modifier.getConstantExpression() != null) continue;
            flag(ctx, param, "array parameter is declared without a size");
            return;
        }
    }
}
