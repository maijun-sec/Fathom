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
import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTEnumerationSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNamespaceDefinition;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "extern-c-in-implementation".
 *
 * <p>Detects: a function or an object with external linkage that is
 * introduced in a file that is not a header.</p>
 *
 * <p>An entity with external linkage is part of the interface of the
 * program, and the header is where that interface is written down: the
 * callers include the header and read the entity there. An entity that is
 * introduced in an implementation file is hidden from them - the callers see
 * the header, and the header does not mention the entity. An {@code extern
 * "C"} block in an implementation file is the same mistake in its sharpest
 * form, because it fixes the linkage of the entities it holds without any
 * header saying so.</p>
 *
 * <p>What is not reported:</p>
 * <ul>
 *   <li>an entity in a named namespace - the name of the namespace is part
 *       of the name of the entity, so the entity is reached through the
 *       namespace and not through the global namespace;</li>
 *   <li>a {@code static} entity - it has internal linkage, so no other
 *       translation unit can reach it;</li>
 *   <li>an entity in a class body or in a function body - neither is part of
 *       the interface of the program.</li>
 * </ul>
 *
 * <p>The rule reads "external linkage" as the linkage of the global
 * namespace: an entity whose name is spelled without a namespace is the one
 * name that every translation unit of the program shares.</p>
 */
public final class ExternCInImplementationChecker extends AbstractStyleCheck {

    public ExternCInImplementationChecker() {
        super("extern-c-in-implementation", "external linkage entity outside a header",
              REQUIRED, IASTSimpleDeclaration.class, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFunctionDefinition fn) {
            if (!hasExternalLinkage(fn)) return;
            if (!isImplementationFile(node)) return;
            flag(ctx, node, "external linkage entity introduced outside a header file");
            return;
        }
        if (!(node instanceof IASTSimpleDeclaration decl)) return;
        if (!declaresEntity(decl)) return;
        if (!hasExternalLinkage(decl)) return;
        if (!isImplementationFile(node)) return;
        flag(ctx, node, "external linkage entity introduced outside a header file");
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

    /**
     * Whether the entity is introduced in the global namespace and has
     * external linkage.
     */
    private static boolean hasExternalLinkage(IASTNode node) {
        if (!atGlobalNamespace(node)) return false;
        IASTDeclSpecifier spec = declSpecifierOf(node);
        if (spec != null && spec.getStorageClass() == IASTDeclSpecifier.sc_static) return false;
        return true;
    }

    /**
     * Whether the node sits in the global namespace.
     *
     * <p>A namespace - named or not - holds the entity under a name of its
     * own, and a block or a class body holds it where no other translation
     * unit can see it.</p>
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

    /** The declaration specifier of the declaration or definition. */
    private static IASTDeclSpecifier declSpecifierOf(IASTNode node) {
        if (node instanceof IASTFunctionDefinition fn) return fn.getDeclSpecifier();
        if (node instanceof IASTSimpleDeclaration decl) return decl.getDeclSpecifier();
        return null;
    }

    /**
     * Whether the file the node was parsed from is a file that is not a
     * header.
     */
    private static boolean isImplementationFile(IASTNode node) {
        String file = fileNameOf(node);
        if (file == null) return false;
        return !isHeaderFile(file);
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
        return lower.endsWith(".h") || lower.endsWith(".hpp") || lower.endsWith(".hh")
                || lower.endsWith(".hxx") || lower.endsWith(".h++");
    }
}
