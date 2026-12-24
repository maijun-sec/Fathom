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
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTUsingDirective;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "using-directive".
 *
 * <p>Detects: a using-directive at namespace scope.</p>
 *
 * <p>A using-directive makes the names of the named namespace visible in
 * the enclosing namespace, so an unqualified name can resolve to something
 * the reader does not see at the point of use. The rule reports the
 * using-directive that sits at namespace scope, which is the one that
 * changes the meaning of names in the whole namespace.</p>
 *
 * <p>A using-directive inside a function body is confined to that block
 * and is not reported.</p>
 */
public final class UsingDirectiveChecker extends AbstractStyleCheck {

    public UsingDirectiveChecker() {
        super("using-directive", "using-directive",
              REQUIRED, ICPPASTUsingDirective.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTUsingDirective directive)) return;
        if (!atNamespaceScope(node)) return;
        flag(ctx, node, "using-directive at namespace scope");
    }

    /** Whether the node sits directly in a namespace (or translation unit) scope. */
    private static boolean atNamespaceScope(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompoundStatement
                    || cur instanceof IASTFunctionDefinition) {
                return false;
            }
        }
        return true;
    }
}
