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

import org.eclipse.cdt.core.dom.ast.IASTEnumerationSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTEnumerationSpecifier;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "enum-forward-declaration".
 *
 * <p>Detects: an opaque enumeration declaration.</p>
 *
 * <p>An opaque enumeration declaration - {@code enum E : int;} - names an
 * enumeration without defining it. It exists so that two headers can refer
 * to the same enumeration, but it splits the type over two places, and the
 * definition and the declaration can drift apart.</p>
 */
public final class EnumForwardDeclarationChecker extends AbstractStyleCheck {

    public EnumForwardDeclarationChecker() {
        super("enum-forward-declaration", "opaque enum declaration",
              REQUIRED, IASTEnumerationSpecifier.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTEnumerationSpecifier spec)) return;
        if (!(spec instanceof ICPPASTEnumerationSpecifier cpp)) return;
        if (!cpp.isOpaque()) return;
        flag(ctx, node, "opaque enum declaration");
    }
}
