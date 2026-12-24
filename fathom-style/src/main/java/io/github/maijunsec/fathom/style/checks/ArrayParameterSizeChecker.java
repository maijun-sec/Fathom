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

import org.eclipse.cdt.core.dom.ast.IASTArrayDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "array-parameter-size".
 *
 * <p>Detects: a variable that is declared with an array type, as in
 * {@code int32_t buf[10];}.</p>
 *
 * <p>An array does not carry its own size: the number of elements lives
 * apart from the elements, and a pointer to the first element carries no
 * size at all. A type that wraps the array keeps the two together, so they
 * cannot drift apart.</p>
 *
 * <p>Covers MISRA C++:2023 rule 11.3.1 (Advisory): a variable of array type
 * should not be declared.</p>
 *
 * <h2>Scope</h2>
 *
 * <p>A parameter is not a variable of array type: an array parameter decays
 * to a pointer, so the parameter has a pointer type and the size of the
 * array it points to is not part of its type. A pointer or a reference to
 * an array is not a variable of array type either, and a type alias for an
 * array declares a type, not a variable. None of the three is reported.</p>
 */
public final class ArrayParameterSizeChecker extends AbstractStyleCheck {

    public ArrayParameterSizeChecker() {
        super("array-parameter-size", "variable declared with an array type",
                ADVISORY, IASTSimpleDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTSimpleDeclaration declaration)) return;
        if (isTypedef(declaration)) return;
        for (IASTDeclarator declarator : declaration.getDeclarators()) {
            if (!declaresArray(declarator)) continue;
            flag(ctx, declarator, "variable is declared with an array type");
        }
    }

    /** Whether the declaration is a type alias rather than a variable. */
    private static boolean isTypedef(IASTSimpleDeclaration declaration) {
        IASTDeclSpecifier specifier = declaration.getDeclSpecifier();
        return specifier != null
                && specifier.getStorageClass() == IASTDeclSpecifier.sc_typedef;
    }

    /**
     * Whether the declarator declares a variable of array type.
     *
     * <p>The array declarator holds the name of the variable directly when
     * the variable is the array. When the name sits under a pointer or a
     * reference, the variable is a pointer or a reference to an array, and
     * its type is not an array type.</p>
     */
    private static boolean declaresArray(IASTDeclarator declarator) {
        if (!(declarator instanceof IASTArrayDeclarator array)) return false;
        for (IASTNode child : array.getChildren()) {
            if (child instanceof IASTName) return true;
        }
        return false;
    }
}
