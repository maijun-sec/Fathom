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

import java.util.ArrayDeque;
import java.util.Deque;

import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEnumerationSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTAliasDeclaration;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNamespaceDefinition;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "unused-type".
 *
 * <p>Detects: a type declared in the translation unit whose name is never
 * used anywhere else in that unit.</p>
 *
 * <p>The rule covers MISRA C++:2023 rule 0.2.3 - a type with limited
 * visibility should be used at least once.</p>
 *
 * <h2>What is a type declaration here</h2>
 * <p>A {@code class}, {@code struct}, {@code union} and {@code enum}
 * definition, a {@code typedef} and a C++11 alias declaration
 * ({@code using X = Y;}) all introduce a name. A name that occurs only at its
 * own declaration is dead weight: it should be removed or it should be used.</p>
 *
 * <h2>Which types are reported</h2>
 * <p>Only a type with limited visibility is reported: a type declared in an
 * anonymous namespace or a type declared inside a function. Such a type can
 * only be used inside this translation unit, so an unused one is dead
 * weight. A type at file scope is left alone: the rule cannot tell whether
 * the file is a header, where the type may be used by another translation
 * unit.</p>
 *
 * <h2>How the uses are counted</h2>
 * <p>The unit is walked and every name node whose text equals the declared
 * name is counted. The declaration itself contributes one occurrence, so a
 * name that is only declared has a count of one and is reported. A use in a
 * declaration, an expression or a type name contributes a second occurrence
 * and marks the type as used.</p>
 */
public final class UnusedTypeChecker extends AbstractStyleCheck {

    public UnusedTypeChecker() {
        super("unused-type", "type declared but never used",
              ADVISORY,
              IASTSimpleDeclaration.class,
              IASTCompositeTypeSpecifier.class,
              IASTEnumerationSpecifier.class,
              ICPPASTAliasDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof ICPPASTAliasDeclaration alias) {
            IASTName name = alias.getAlias();
            if (name != null) check(ctx, name.getRawSignature(), alias);
            return;
        }
        if (node instanceof IASTCompositeTypeSpecifier composite) {
            IASTName name = composite.getName();
            if (name != null) check(ctx, name.getRawSignature(), composite);
            return;
        }
        if (node instanceof IASTEnumerationSpecifier enumeration) {
            IASTName name = enumeration.getName();
            if (name != null) check(ctx, name.getRawSignature(), enumeration);
            return;
        }
        if (node instanceof IASTSimpleDeclaration decl) {
            IASTDeclSpecifier spec = decl.getDeclSpecifier();
            if (spec == null || spec.getStorageClass() != IASTDeclSpecifier.sc_typedef) {
                return;
            }
            for (IASTDeclarator declarator : decl.getDeclarators()) {
                if (declarator == null) continue;
                IASTName name = declarator.getName();
                if (name != null) check(ctx, name.getRawSignature(), declarator);
            }
        }
    }

    /** Report the type when its name occurs nowhere but at its declaration. */
    private void check(StyleContext ctx, String name, IASTNode node) {
        if (name == null || name.isEmpty()) return;
        if (!hasLimitedVisibility(node)) return;
        if (countOccurrences(ctx.unit(), name) <= 1) {
            flag(ctx, node, "unused type: " + name);
        }
    }

    /**
     * True when the declaration is invisible outside this translation unit:
     * a type in an anonymous namespace or a type declared inside a
     * function.
     */
    private static boolean hasLimitedVisibility(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof ICPPASTNamespaceDefinition namespace) {
                IASTName name = namespace.getName();
                if (name == null || name.getRawSignature() == null
                        || name.getRawSignature().isEmpty()) {
                    return true;
                }
            }
            if (cur instanceof IASTFunctionDefinition) return true;
        }
        return false;
    }

    /** The number of name nodes in the unit that carry the given text. */
    private static int countOccurrences(IASTNode root, String name) {
        int count = 0;
        Deque<IASTNode> stack = new ArrayDeque<>();
        stack.push(root);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            if (node instanceof IASTName candidate
                    && name.equals(candidate.getRawSignature())) {
                count++;
            }
            pushChildren(node, stack);
        }
        return count;
    }

    /** Push the children of a node onto the work stack. */
    private static void pushChildren(IASTNode node, Deque<IASTNode> stack) {
        IASTNode[] children;
        try {
            children = node.getChildren();
        } catch (RuntimeException ex) {
            return;
        }
        if (children == null) return;
        for (IASTNode child : children) {
            if (child != null) stack.push(child);
        }
    }
}
