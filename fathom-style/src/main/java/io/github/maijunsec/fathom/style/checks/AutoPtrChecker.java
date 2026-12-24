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

import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTTemplateId;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "auto-ptr".
 *
 * <p>Detects: the use of {@code std::auto_ptr} as a type - a template
 * instantiation of {@code auto_ptr}.</p>
 *
 * <p>The class copies on assignment and does not support the move
 * semantics, so an object that is copied leaves both copies pointing at the
 * same block. The class was deprecated in C++11 and removed in C++17.</p>
 *
 * <p>The predicate is the template name in a type position: only the name
 * that a template instantiation is built from is reported, so the qualified
 * name that contains it and any variable that happens to be called
 * {@code auto_ptr} are left alone.</p>
 */
public final class AutoPtrChecker extends AbstractStyleCheck {

    public AutoPtrChecker() {
        super("auto-ptr", "std::auto_ptr used",
              REQUIRED, IASTName.class, IASTIdExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        IASTName name;
        if (node instanceof IASTName n) {
            name = n;
        } else if (node instanceof IASTIdExpression id) {
            name = id.getName();
        } else {
            return;
        }
        if (name == null) return;
        if (!"auto_ptr".equals(LibraryRuleSupport.simpleName(
                LibraryRuleSupport.rawName(name)))) return;
        // Only the name a template instantiation is built from names the class.
        if (!(name.getParent() instanceof ICPPASTTemplateId)) return;
        flag(ctx, node, "std::auto_ptr used: the class copies on assignment "
                + "and was removed in C++17");
    }
}
