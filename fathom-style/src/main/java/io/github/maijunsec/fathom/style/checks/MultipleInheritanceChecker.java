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

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "multiple-inheritance".
 *
 * <p>Detects: a class that derives from more than one base class.</p>
 *
 * <p>Multiple inheritance makes the base sub-objects ambiguous: a conversion
 * from the derived class to one of the bases needs an explicit cast, and a
 * member with the same name in two bases is ambiguous unless it is hidden
 * again. The rule reports the class declaration, not the individual bases.</p>
 *
 * <h2>Predicate</h2>
 * <p>The rule is dispatched on the composite type specifier of a class and
 * fires when the class lists more than one base specifier.</p>
 */
public final class MultipleInheritanceChecker extends AbstractStyleCheck {

    public MultipleInheritanceChecker() {
        super("multiple-inheritance", "class with more than one base class",
                ADVISORY, IASTCompositeTypeSpecifier.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCompositeTypeSpecifier spec)) {
            return;
        }
        org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCompositeTypeSpecifier.ICPPASTBaseSpecifier[] bases =
                spec.getBaseSpecifiers();
        if (bases == null || bases.length <= 1) return;
        flag(ctx, spec, "class with " + bases.length + " base classes");
    }
}
