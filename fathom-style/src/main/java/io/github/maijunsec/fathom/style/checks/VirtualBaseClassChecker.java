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

import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCompositeTypeSpecifier;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "virtual-base-class".
 *
 * <p>Detects: a class that names a virtual base class.</p>
 *
 * <p>A virtual base class is shared by every class in the diamond, so the
 * subobject lives in one place and the classes that share it have to agree
 * on how it is initialised. The constructor of the most derived class then
 * has to know the whole diamond, and a change to one branch of it breaks
 * the others.</p>
 *
 * <p>This is the shape MISRA C++:2023 rule 13.1.1 asks for: a class should
 * not be inherited virtually.</p>
 */
public final class VirtualBaseClassChecker extends AbstractStyleCheck {

    public VirtualBaseClassChecker() {
        super("virtual-base-class", "virtual base class",
              ADVISORY, ICPPASTCompositeTypeSpecifier.ICPPASTBaseSpecifier.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTCompositeTypeSpecifier.ICPPASTBaseSpecifier base)) {
            return;
        }
        if (!base.isVirtual()) return;
        flag(ctx, node, "virtual base class");
    }
}
