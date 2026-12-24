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

import java.util.Locale;

import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPField;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "static-member-in-header".
 *
 * <p>Detects: a static data member that is defined in a header file.</p>
 *
 * <p>A static data member is one object per program, not one per class, so
 * the definition of it belongs in exactly one translation unit. A header
 * that carries the definition gives every translation unit that includes it
 * its own copy of the definition, and a program that includes the header
 * twice in different translation units defines the object twice.</p>
 *
 * <h2>Predicate</h2>
 * <p>The catalogue names the field declarator as the node type, but in CDT
 * 9.3 the field declarator is only used for a bit field; a data member is
 * declared by a plain declaration whose declarator carries the name. The
 * rule is therefore dispatched on the simple declaration.</p>
 *
 * <p>A declaration is a definition of a static data member when it carries
 * an initialiser and either declares a static member inside a class or
 * defines a class member at namespace scope. The file the declaration was
 * parsed from has to be a header file: a definition in a source file is
 * where the definition belongs.</p>
 */
public final class StaticMemberInHeaderChecker extends AbstractStyleCheck {

    public StaticMemberInHeaderChecker() {
        super("static-member-in-header", "static data member defined in a header file",
                REQUIRED, IASTSimpleDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTSimpleDeclaration decl)) return;
        String file = fileNameOf(node);
        if (file == null || !isHeaderFile(file)) return;
        if (!isStaticMemberDefinition(decl)) return;
        flag(ctx, decl, "static data member defined in a header file");
    }

    /**
     * Whether a declaration defines a static data member: it carries an
     * initialiser and it either declares a static member inside a class or
     * defines a member of a class at namespace scope.
     */
    private static boolean isStaticMemberDefinition(IASTSimpleDeclaration decl) {
        IASTDeclSpecifier spec = decl.getDeclSpecifier();
        boolean isStatic = spec != null
                && spec.getStorageClass() == IASTDeclSpecifier.sc_static;
        IASTCompositeTypeSpecifier owner = enclosingClassSpecifier(decl);
        for (IASTDeclarator d : decl.getDeclarators()) {
            if (d == null) continue;
            if (d.getInitializer() == null) continue;      // a declaration, not a definition
            if (isStatic && owner != null) return true;     // defined inside the class
            if (owner == null && isMemberDefinition(d)) return true;   // defined outside it
        }
        return false;
    }

    /** Whether a declarator names a member of a class at namespace scope. */
    private static boolean isMemberDefinition(IASTDeclarator d) {
        if (d.getName() == null) return false;
        if (!d.getName().isQualified()) return false;
        try {
            return d.getName().resolveBinding() instanceof ICPPField;
        } catch (RuntimeException ex) {
            return false;
        }
    }

    /** The file the node was parsed from, or {@code null} when unknown. */
    private static String fileNameOf(IASTNode node) {
        try {
            if (node.getFileLocation() == null) return null;
            return node.getFileLocation().getFileName();
        } catch (UnsupportedOperationException ex) {
            return null;
        }
    }

    /** Whether the file name has the extension of a header file. */
    private static boolean isHeaderFile(String fileName) {
        String lower = fileName.toLowerCase(Locale.ROOT);
        return lower.endsWith(".h") || lower.endsWith(".hh")
                || lower.endsWith(".hpp") || lower.endsWith(".hxx")
                || lower.endsWith(".h++") || lower.endsWith(".inl")
                || lower.endsWith(".tcc") || lower.endsWith(".inc");
    }

    /** The class a node is a member of, or {@code null} at namespace scope. */
    private static IASTCompositeTypeSpecifier enclosingClassSpecifier(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompositeTypeSpecifier spec) return spec;
        }
        return null;
    }
}
