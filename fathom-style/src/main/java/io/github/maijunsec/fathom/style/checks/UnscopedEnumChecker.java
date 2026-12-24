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
 * Content-derived rule id: "unscoped-enum".
 *
 * <p>Detects: an enumeration without an explicit fixed underlying type.</p>
 *
 * <p>Without a fixed underlying type the size and the signedness of the
 * enumeration are chosen by the implementation, so the same source can
 * produce a different layout on another compiler. Writing the underlying
 * type down makes the layout part of the declaration.</p>
 *
 * <p>A scoped enumeration is not reported: its enumerators are already
 * confined to the enumeration, which is what the rule is about. A C
 * enumeration is always reported, because C has no way to write a fixed
 * underlying type down.</p>
 */
public final class UnscopedEnumChecker extends AbstractStyleCheck {

    public UnscopedEnumChecker() {
        super("unscoped-enum", "enum without a fixed underlying type",
              REQUIRED, IASTEnumerationSpecifier.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTEnumerationSpecifier spec)) return;
        if (spec instanceof ICPPASTEnumerationSpecifier cpp) {
            if (cpp.isScoped()) return;
            if (cpp.getBaseType() != null) return;
        }
        flag(ctx, node, "enum without an explicit fixed underlying type");
    }
}
