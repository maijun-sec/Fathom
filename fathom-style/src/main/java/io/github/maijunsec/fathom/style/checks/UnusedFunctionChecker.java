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

import java.util.HashSet;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNamespaceDefinition;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "unused-function".
 *
 * <p>Detects: a function with internal linkage - one declared
 * {@code static} or one in an anonymous namespace - whose name is never
 * used in the translation unit.</p>
 *
 * <p>Covers MISRA C++:2023 rule 0.2.4 (Advisory): a function with limited
 * visibility should be used at least once.</p>
 *
 * <h2>Scope</h2>
 *
 * <p>The rule looks at one translation unit. A static function that another
 * translation unit cannot see is therefore decided here: if nothing in this
 * unit names it, nothing in this unit uses it.</p>
 *
 * <p>Two forms count as internal linkage: a function declared
 * {@code static}, and a function in an anonymous namespace. The second one
 * carries no keyword, but no other translation unit can name it either, so
 * the translation unit that declares it is the only place it can be
 * used.</p>
 */
public final class UnusedFunctionChecker extends AbstractStyleCheck {

    /** The names that are used somewhere in the translation unit. */
    private Set<String> usedNames = Set.of();

    public UnusedFunctionChecker() {
        super("unused-function", "function with internal linkage is never used",
                ADVISORY, IASTFunctionDefinition.class);
    }

    @Override
    public void init(StyleContext ctx) {
        Set<String> names = new HashSet<>();
        ctx.unit().accept(new ASTVisitor() {
            {
                shouldVisitExpressions = true;
            }
            @Override
            public int visit(IASTExpression expr) {
                if (expr instanceof IASTIdExpression id) {
                    IASTName name = id.getName();
                    if (name != null) {
                        String raw = name.getRawSignature();
                        if (raw != null && !raw.isEmpty()) names.add(raw);
                    }
                }
                return super.visit(expr);
            }
        });
        usedNames = names;
    }

    @Override
    public void finish(StyleContext ctx) {
        usedNames = Set.of();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition fn)) return;
        if (!hasInternalLinkage(fn)) return;
        if (fn.getDeclarator() == null || fn.getDeclarator().getName() == null) return;
        String raw = fn.getDeclarator().getName().getRawSignature();
        if (raw == null || raw.isEmpty()) return;
        if (usedNames.contains(raw)) return;
        flag(ctx, fn, "function '" + raw + "' has internal linkage and is "
                + "never used");
    }

    /**
     * Whether a function definition has internal linkage: it is declared
     * {@code static} or it sits in an anonymous namespace, and it is not a
     * member function.
     *
     * <p>The enclosing namespaces are found by walking up the parents. A
     * namespace definition without a name is an anonymous namespace, and a
     * function in one has the same limited visibility as a {@code static}
     * function: no other translation unit can name it.</p>
     */
    private static boolean hasInternalLinkage(IASTFunctionDefinition fn) {
        if (fn.getDeclSpecifier() == null) return false;
        boolean staticStorage = fn.getDeclSpecifier().getStorageClass()
                == org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier.sc_static;
        boolean anonymousNamespace = false;
        for (IASTNode cur = fn.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompositeTypeSpecifier) return false;
            if (cur instanceof ICPPASTNamespaceDefinition ns
                    && isAnonymous(ns)) {
                anonymousNamespace = true;
            }
        }
        return staticStorage || anonymousNamespace;
    }

    /** Whether a namespace definition carries no name. */
    private static boolean isAnonymous(ICPPASTNamespaceDefinition ns) {
        IASTName name = ns.getName();
        if (name == null) return true;
        String raw = name.getRawSignature();
        return raw == null || raw.trim().isEmpty();
    }
}
