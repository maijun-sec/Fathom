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
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTEnumerationSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNamespaceDefinition;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "static-at-namespace-scope".
 *
 * <p>Detects: an entity at namespace scope that specifies neither
 * {@code static} nor an unnamed namespace.</p>
 *
 * <p>An entity at namespace scope is seen by every other translation unit
 * unless it is given internal linkage, and there are two ways of writing
 * that down: a {@code static} declaration and an unnamed namespace. The rule
 * asks for one of the two to be there, so that the reader of the file can
 * see whether the entity belongs to the program or to the file.</p>
 *
 * <p>The global namespace is a namespace scope as well, so an entity at file
 * scope needs one of the two just the same.</p>
 *
 * <p>A file-scope {@code static} gives the object internal linkage, which
 * hides it from every other translation unit and makes the name a
 * per-file secret. It is the C way of saying "private to this file" and is
 * replaced in C++ by an unnamed namespace, which states the intent without
 * changing the name lookup rules for overloads.</p>
 *
 * <p>Only namespace scope is in scope here: a data member is a class member
 * and a {@code static} local is a local object, so neither is in scope
 * here.</p>
 */
public final class StaticAtNamespaceScopeChecker extends AbstractStyleCheck {

    public StaticAtNamespaceScopeChecker() {
        super("static-at-namespace-scope",
              "namespace scope entity without static or unnamed namespace",
              REQUIRED, IASTSimpleDeclaration.class, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFunctionDefinition fn) {
            if (!atNamespaceScope(node)) return;
            if (isStatic(fn.getDeclSpecifier())) return;
            if (inUnnamedNamespace(node)) return;
            flag(ctx, node, "namespace scope entity specifies neither static "
                    + "nor an unnamed namespace");
            return;
        }
        if (!(node instanceof IASTSimpleDeclaration decl)) return;
        if (!declaresEntity(decl)) return;
        if (!atNamespaceScope(decl)) return;
        if (isStatic(decl.getDeclSpecifier())) return;
        if (inUnnamedNamespace(decl)) return;
        flag(ctx, decl, "namespace scope entity specifies neither static "
                + "nor an unnamed namespace");
    }

    /**
     * Whether the declaration introduces a function or an object.
     *
     * <p>A class, a struct, a union, an enumeration and a typedef introduce
     * a type, and a type is not an entity with linkage.</p>
     */
    private static boolean declaresEntity(IASTSimpleDeclaration decl) {
        IASTDeclSpecifier spec = decl.getDeclSpecifier();
        if (spec == null) return false;
        if (spec.getStorageClass() == IASTDeclSpecifier.sc_typedef) return false;
        if (spec instanceof IASTCompositeTypeSpecifier) return false;
        if (spec instanceof IASTEnumerationSpecifier) return false;
        return decl.getDeclarators().length > 0;
    }

    /** Whether the declaration specifier carries the {@code static} storage class. */
    private static boolean isStatic(IASTDeclSpecifier spec) {
        return spec != null && spec.getStorageClass() == IASTDeclSpecifier.sc_static;
    }

    /**
     * Whether the node sits directly in a namespace (or translation unit)
     * scope - that is, outside every block, function and class body.
     */
    private static boolean atNamespaceScope(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompoundStatement
                    || cur instanceof IASTFunctionDefinition
                    || cur instanceof IASTCompositeTypeSpecifier) {
                return false;
            }
        }
        return true;
    }

    /** Whether the node sits in a namespace whose name is not written down. */
    private static boolean inUnnamedNamespace(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (!(cur instanceof ICPPASTNamespaceDefinition ns)) continue;
            IASTName name = ns.getName();
            String text = name == null ? "" : name.toString();
            if (text == null || text.trim().isEmpty()) return true;
        }
        return false;
    }
}
