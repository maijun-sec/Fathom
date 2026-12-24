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

import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "nested-class".
 *
 * <p>Detects: a class declared inside another class or inside a
 * function.</p>
 *
 * <p>A nested class is part of the enclosing class's interface: it is
 * declared, defined and used together with it, and its name is scoped to
 * the enclosing class. A class declared inside a function is even worse -
 * its type cannot be named from anywhere else, so it can only be used
 * through the function's own interface.</p>
 */
public final class NestedClassChecker extends AbstractStyleCheck {

    public NestedClassChecker() {
        super("nested-class", "class declared inside another class or a function",
              REQUIRED, IASTCompositeTypeSpecifier.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCompositeTypeSpecifier spec)) return;
        boolean inClass = false;
        boolean inFunction = false;
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompositeTypeSpecifier) {
                inClass = true;
                break;
            }
            if (cur instanceof IASTFunctionDefinition
                    || cur instanceof IASTCompoundStatement) {
                inFunction = true;
                break;
            }
        }
        if (inClass) {
            flag(ctx, node, "class declared inside another class");
        } else if (inFunction) {
            flag(ctx, node, "class declared inside a function");
        }
    }
}
