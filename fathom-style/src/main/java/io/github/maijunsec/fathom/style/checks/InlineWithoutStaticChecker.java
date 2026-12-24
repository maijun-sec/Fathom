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

import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNamespaceDefinition;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "inline-without-static".
 *
 * <p>Detects: an inline function without internal linkage.</p>
 *
 * <p>An inline function has to be defined identically in every
 * translation unit that uses it. A function with external linkage can be
 * defined in another translation unit, and the linker then has to pick one
 * of the definitions - which is only correct if all of them are the same.
 * Giving the function internal linkage removes the question.</p>
 */
public final class InlineWithoutStaticChecker extends AbstractStyleCheck {

    public InlineWithoutStaticChecker() {
        super("inline-without-static", "inline function without internal linkage",
              REQUIRED, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition fn)) return;
        IASTDeclSpecifier spec = fn.getDeclSpecifier();
        if (spec == null || !spec.isInline()) return;
        if (spec.getStorageClass() == IASTDeclSpecifier.sc_static) return;
        if (inAnonymousNamespace(fn)) return;
        flag(ctx, node, "inline function without internal linkage");
    }

    /** Whether the node sits inside an unnamed namespace. */
    private static boolean inAnonymousNamespace(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof ICPPASTNamespaceDefinition ns) {
                String name = ns.getName() == null ? "" : ns.getName().toString();
                if (name.isEmpty()) return true;
            }
        }
        return false;
    }
}
