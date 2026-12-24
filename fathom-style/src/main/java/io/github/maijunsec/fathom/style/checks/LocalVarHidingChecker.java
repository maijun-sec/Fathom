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
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarationStatement;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNamespaceDefinition;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "local-var-hiding".
 *
 * <p>Detects: a local declaration that hides a name declared in an enclosing
 * scope.</p>
 *
 * <p>Three enclosing scopes are considered: a parameter of the enclosing
 * function, a variable declared in an enclosing block before the block
 * that holds the declaration, and a variable declared at file or namespace
 * scope. All three are names the reader already has in mind when they reach
 * the declaration, so the shadowing declaration silently changes which
 * object a later statement talks about.</p>
 *
 * <p>A declaration that repeats a name from the <em>same</em> block is not
 * reported: that is a redeclaration, not a hiding.</p>
 */
public final class LocalVarHidingChecker extends AbstractStyleCheck {

    public LocalVarHidingChecker() {
        super("local-var-hiding", "local declaration hides an outer name",
              REQUIRED, IASTSimpleDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTSimpleDeclaration decl)) return;
        IASTDeclSpecifier spec = decl.getDeclSpecifier();
        if (spec == null) return;
        if (spec.getStorageClass() == IASTDeclSpecifier.sc_typedef) return;
        if (!isInsideBlock(decl)) return;
        for (IASTDeclarator declarator : decl.getDeclarators()) {
            String name = nameOf(declarator);
            if (name.isEmpty()) continue;
            if (hidesOuterName(decl, name)) {
                flag(ctx, decl, "local declaration '" + name + "' hides an outer name");
                return;
            }
        }
    }

    /** Whether the declaration sits inside a block, that is, it is a local. */
    private static boolean isInsideBlock(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompoundStatement) return true;
        }
        return false;
    }

    /**
     * Whether an enclosing scope already declares {@code name}.
     *
     * <p>The walk goes outwards; {@code child} is the node the current
     * scope was reached through, which tells a block whether the name was
     * declared before the block that holds the declaration.</p>
     *
     * <p>Three kinds of enclosing scope carry a name the reader already has
     * in mind: a parameter of the enclosing function, a declaration in an
     * enclosing block, and a declaration at file or namespace scope. The
     * last one is the one a reader is most likely to miss, because the
     * declaration is far away from the block that hides it.</p>
     */
    private static boolean hidesOuterName(IASTNode decl, String name) {
        IASTNode child = decl;
        for (IASTNode cur = decl.getParent(); cur != null;
                child = cur, cur = cur.getParent()) {
            if (cur instanceof IASTFunctionDefinition fn) {
                if (parameterNamed(fn, name)) return true;
            } else if (cur instanceof IASTCompoundStatement block) {
                if (declaredEarlierIn(block, child, name)) return true;
            } else if (cur instanceof ICPPASTNamespaceDefinition ns) {
                if (declaresVariableNamed(ns.getDeclarations(), name)) return true;
            } else if (cur instanceof IASTTranslationUnit unit) {
                if (declaresVariableNamed(unit.getDeclarations(), name)) return true;
            }
        }
        return false;
    }

    /**
     * Whether one of the declarations introduces a variable with this name.
     *
     * <p>Only variables count. The clause is about a variable hiding a
     * variable, so a name that belongs to something else in the outer scope
     * is left alone: a function (a local variable may share the name of a
     * function, and that is not what the clause is about), a typedef, and a
     * type.</p>
     */
    private static boolean declaresVariableNamed(IASTDeclaration[] declarations,
                                                 String name) {
        if (declarations == null) return false;
        for (IASTDeclaration declaration : declarations) {
            if (!(declaration instanceof IASTSimpleDeclaration decl)) continue;
            IASTDeclSpecifier spec = decl.getDeclSpecifier();
            if (spec == null) continue;
            if (spec.getStorageClass() == IASTDeclSpecifier.sc_typedef) continue;
            for (IASTDeclarator declarator : decl.getDeclarators()) {
                if (declarator instanceof IASTFunctionDeclarator) continue;
                if (name.equals(nameOf(declarator))) return true;
            }
        }
        return false;
    }

    /** Whether the function has a parameter with this name. */
    private static boolean parameterNamed(IASTFunctionDefinition fn, String name) {
        if (!(fn.getDeclarator() instanceof IASTStandardFunctionDeclarator std)) {
            return false;
        }
        for (IASTParameterDeclaration parameter : std.getParameters()) {
            if (name.equals(nameOf(parameter.getDeclarator()))) return true;
        }
        return false;
    }

    /**
     * Whether the block declares {@code name} in a statement that comes
     * before the statement the declaration was reached through.
     */
    private static boolean declaredEarlierIn(IASTCompoundStatement block,
                                             IASTNode child, String name) {
        IASTStatement[] statements = block.getStatements();
        int index = -1;
        for (int i = 0; i < statements.length; i++) {
            if (statements[i] == child) {
                index = i;
                break;
            }
        }
        if (index <= 0) return false;
        for (int i = 0; i < index; i++) {
            if (!(statements[i] instanceof IASTDeclarationStatement ds)) continue;
            IASTDeclaration declaration = ds.getDeclaration();
            if (!(declaration instanceof IASTSimpleDeclaration decl)) continue;
            for (IASTDeclarator declarator : decl.getDeclarators()) {
                if (declarator instanceof IASTFunctionDeclarator) continue;
                if (name.equals(nameOf(declarator))) return true;
            }
        }
        return false;
    }

    /** The identifier a declarator introduces, without any qualification. */
    private static String nameOf(IASTDeclarator declarator) {
        if (declarator == null) return "";
        IASTName name = declarator.getName();
        if (name == null) return "";
        String text = name.toString();
        if (text == null) return "";
        int colon = text.lastIndexOf("::");
        if (colon >= 0) text = text.substring(colon + 2);
        return text.trim();
    }
}
