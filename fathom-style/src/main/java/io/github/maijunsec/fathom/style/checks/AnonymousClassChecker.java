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

import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCompositeTypeSpecifier;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "anonymous-class".
 *
 * <p>Detects: a class or a struct without a name.</p>
 *
 * <p>An unnamed type cannot be referred to, so it can only be used through
 * the object it declares, and every such declaration introduces a distinct
 * type that no other declaration can name. A named type keeps the two
 * interchangeable.</p>
 *
 * <p>Unions are not reported here: they have a rule of their own.</p>
 */
public final class AnonymousClassChecker extends AbstractStyleCheck {

    public AnonymousClassChecker() {
        super("anonymous-class", "class or struct without a name",
              REQUIRED, IASTCompositeTypeSpecifier.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCompositeTypeSpecifier spec)) return;
        int key = spec.getKey();
        boolean isClassOrStruct =
                key == IASTCompositeTypeSpecifier.k_struct
                        || key == ICPPASTCompositeTypeSpecifier.k_class;
        if (!isClassOrStruct) return;
        if (spec.getName() != null) {
            String text = spec.getName().toString();
            if (text != null && !text.trim().isEmpty()) return;
        }
        flag(ctx, node, "class or struct without a name");
    }
}
