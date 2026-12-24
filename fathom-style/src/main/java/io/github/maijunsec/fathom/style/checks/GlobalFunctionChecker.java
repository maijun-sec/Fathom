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
import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTLinkageSpecification;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNamespaceDefinition;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "global-function".
 *
 * <p>Detects: a function declared in the global namespace.</p>
 *
 * <p>The global namespace is the one namespace every other namespace can
 * reach, so a name declared there is part of the interface of the program
 * and can collide with a name from anywhere else. The rule covers the
 * MISRA C++:2023 rule 6.0.3 - the global namespace should hold only
 * {@code main}, namespace declarations and {@code extern "C"} declarations.</p>
 *
 * <p>What is not reported:</p>
 * <ul>
 *   <li>a function in a named namespace - that name is only reachable
 *       through that namespace, so it cannot collide with anything;</li>
 *   <li>a function in an unnamed namespace, and a {@code static} function -
 *       both have internal linkage;</li>
 *   <li>{@code main}, which the standard names as an exception;</li>
 *   <li>a function in an {@code extern "C"} block, which the standard names
 *       as an exception too.</li>
 * </ul>
 */
public final class GlobalFunctionChecker extends AbstractStyleCheck {

    public GlobalFunctionChecker() {
        super("global-function", "function declared in the global namespace",
              REQUIRED, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition fn)) return;
        if (!atGlobalNamespace(fn)) return;
        IASTDeclSpecifier spec = fn.getDeclSpecifier();
        if (spec != null && spec.getStorageClass() == IASTDeclSpecifier.sc_static) return;
        if (isMain(fn)) return;
        if (inLinkageSpecification(fn)) return;
        flag(ctx, node, "function declared in the global namespace");
    }

    // ─────────────────────────── helpers ───────────────────────────

    /**
     * Whether the node sits in the global namespace.
     *
     * <p>A function in a namespace - named or not - is not in the global
     * namespace; neither is a member function or a function nested in
     * another function.</p>
     */
    private static boolean atGlobalNamespace(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof ICPPASTNamespaceDefinition) return false;
            if (cur instanceof IASTCompoundStatement
                    || cur instanceof IASTFunctionDefinition
                    || cur instanceof IASTCompositeTypeSpecifier) {
                return false;
            }
        }
        return true;
    }

    /** Whether the function is {@code main}. */
    private static boolean isMain(IASTFunctionDefinition fn) {
        IASTFunctionDeclarator declarator = fn.getDeclarator();
        if (declarator == null) return false;
        IASTName name = declarator.getName();
        if (name == null) return false;
        return "main".equals(name.getRawSignature());
    }

    /**
     * Whether the function sits in an {@code extern "C"} block.
     *
     * <p>A linkage specification names the linkage of the declarations it
     * holds; the one the standard makes an exception for is the C
     * linkage.</p>
     */
    private static boolean inLinkageSpecification(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (!(cur instanceof ICPPASTLinkageSpecification linkage)) continue;
            String literal = linkage.getLiteral();
            if (literal == null) continue;
            if (literal.contains("C")) return true;
        }
        return false;
    }
}
