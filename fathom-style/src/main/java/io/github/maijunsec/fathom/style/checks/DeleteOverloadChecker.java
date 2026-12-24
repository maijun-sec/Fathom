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

import java.util.ArrayList;
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "delete-overload".
 *
 * <p>Detects: a global {@code operator delete} that the file defines in
 * only one of its two forms.</p>
 *
 * <p>The global deallocation function comes in two forms: the unsized one,
 * which takes the pointer alone, and the sized one, which takes the size
 * of the block as well. A program that replaces the global deallocation
 * function has to replace both of them. An allocation that goes through
 * one form and a deletion that goes through the other leave the two
 * halves of the allocator out of step, and the size the caller knows is
 * not the size the allocator works with.</p>
 *
 * <p>This is the shape MISRA C++:2023 rule 21.6.4 asks for: if a project
 * defines either a sized or an unsized version of a global operator
 * delete, then both shall be defined.</p>
 *
 * <h2>Predicate</h2>
 * <p>The rule is dispatched on the function definition and on the function
 * declarator, because the replacement is often only declared. The global
 * {@code operator delete} definitions of the file are collected while the
 * walk runs, and the file is judged once the walk is over: when the file
 * defines the global deallocation function in only one of its two forms,
 * the first of those definitions is reported. A member of a class with the
 * same name is not a global replacement and is left alone.</p>
 *
 * <h2>Overlap with {@code global-new-delete}</h2>
 * <p>This rule and {@code GlobalNewDeleteChecker} decide the same property:
 * both report a file that defines the global deallocation function in only
 * one of its two forms, on the same node. The review of round R271 gave
 * both rules the same repair, and two rules that report one defect under
 * two ids count it twice. The two ids are kept as they are - a rule id is
 * the catalogue's public interface and is not changed in place - and the
 * question of merging them or of giving each one a subject of its own is
 * recorded in the R272 document.</p>
 */
public final class DeleteOverloadChecker extends AbstractStyleCheck {

    /** The name of the global deallocation function. */
    private static final String DELETE_OPERATOR = "operator delete";

    /** The definitions of the global deallocation function in this file. */
    private final List<IASTFunctionDeclarator> definitions = new ArrayList<>();

    public DeleteOverloadChecker() {
        super("delete-overload", "global operator delete defined in one form only",
                REQUIRED, IASTFunctionDefinition.class, IASTFunctionDeclarator.class);
    }

    @Override
    public void init(StyleContext ctx) {
        definitions.clear();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFunctionDefinition fn) {
            collect(fn.getDeclarator(), fn);
            return;
        }
        if (node instanceof IASTFunctionDeclarator decl) {
            // A declarator that belongs to a definition is visited as well;
            // only a declarator that stands on its own is a declaration.
            if (!(decl.getParent() instanceof IASTSimpleDeclaration sd)) return;
            collect(decl, sd);
        }
    }

    @Override
    public void finish(StyleContext ctx) {
        if (definitions.isEmpty()) return;
        boolean sized = false;
        boolean unsized = false;
        for (IASTFunctionDeclarator decl : definitions) {
            if (isSized(decl)) {
                sized = true;
            } else {
                unsized = true;
            }
        }
        if (sized && unsized) return;
        flag(ctx, definitions.get(0),
                "global operator delete is defined in one form only");
    }

    /** Collects one definition of the global deallocation function. */
    private void collect(IASTFunctionDeclarator decl, IASTNode owner) {
        if (decl == null) return;
        if (!DELETE_OPERATOR.equals(nameOf(decl))) return;
        if (enclosingClass(owner) != null) return;   // a class member, not a global
        definitions.add(decl);
    }

    /** Whether the deallocation function takes the size of the block. */
    private static boolean isSized(IASTFunctionDeclarator decl) {
        if (!(decl instanceof IASTStandardFunctionDeclarator std)) return false;
        IASTParameterDeclaration[] params = std.getParameters();
        if (params.length < 2) return false;
        return isSizeType(params[1]);
    }

    /** Whether the parameter declares a size type. */
    private static boolean isSizeType(IASTParameterDeclaration param) {
        if (param.getDeclSpecifier() == null) return false;
        String raw = param.getDeclSpecifier().getRawSignature();
        if (raw == null) return false;
        String cleaned = raw.replaceAll("\\bconst\\b", " ")
                .replaceAll("\\bvolatile\\b", " ")
                .replaceAll("\\s+", " ")
                .trim();
        int colon = cleaned.lastIndexOf("::");
        if (colon >= 0) cleaned = cleaned.substring(colon + 2).trim();
        return cleaned.endsWith("size_t");
    }

    /** The printed name of the function, without the class qualifier. */
    private static String nameOf(IASTFunctionDeclarator decl) {
        IASTName name = decl.getName();
        if (name == null) return "";
        String raw = name.getRawSignature();
        if (raw == null) return "";
        raw = raw.trim();
        int colon = raw.lastIndexOf("::");
        return colon < 0 ? raw : raw.substring(colon + 2).trim();
    }

    /** The class a node is a member of, or {@code null} at namespace scope. */
    private static IASTCompositeTypeSpecifier enclosingClass(IASTNode node) {
        if (node == null) return null;
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompositeTypeSpecifier spec) {
                return spec;
            }
        }
        return null;
    }
}
