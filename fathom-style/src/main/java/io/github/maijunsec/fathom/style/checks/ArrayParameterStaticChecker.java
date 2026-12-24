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
import org.eclipse.cdt.core.dom.ast.IASTArrayModifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "array-parameter-static".
 *
 * <p>Detects: the {@code static} keyword inside the brackets of an array
 * parameter declaration, as in {@code void f(int a[static 10])}.</p>
 *
 * <p>The construct is a C-only promise that the pointer argument points to
 * at least ten elements. It says nothing about the length of the array, it
 * is not part of the parameter's type, and C++ does not have it. A caller
 * that violates the promise gets no diagnostic.</p>
 */
public final class ArrayParameterStaticChecker extends AbstractStyleCheck {

    public ArrayParameterStaticChecker() {
        super("array-parameter-static", "'static' inside an array parameter declaration",
                ADVISORY, IASTParameterDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTParameterDeclaration param)) return;
        IASTDeclarator declarator = param.getDeclarator();
        if (!(declarator instanceof IASTArrayDeclarator array)) return;
        for (IASTArrayModifier modifier : array.getArrayModifiers()) {
            String raw = modifier.getRawSignature();
            if (raw == null) continue;
            if (!containsStaticKeyword(raw)) continue;
            flag(ctx, param, "array parameter declares 'static': " + raw.trim());
            return;
        }
    }

    /**
     * Whether a bracketed array modifier carries the {@code static} keyword.
     * The keyword is looked for as a word so that a size expression such as
     * {@code [static_cast<int>(10)]} is not mistaken for it.
     */
    private static boolean containsStaticKeyword(String modifier) {
        int index = modifier.indexOf("static");
        while (index >= 0) {
            boolean startOk = index == 0 || !isWordChar(modifier.charAt(index - 1));
            int end = index + "static".length();
            boolean endOk = end >= modifier.length() || !isWordChar(modifier.charAt(end));
            if (startOk && endOk) return true;
            index = modifier.indexOf("static", index + 1);
        }
        return false;
    }

    private static boolean isWordChar(char c) {
        return Character.isLetterOrDigit(c) || c == '_';
    }
}
