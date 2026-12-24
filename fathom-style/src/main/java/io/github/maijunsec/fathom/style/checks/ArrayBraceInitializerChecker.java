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

import org.eclipse.cdt.core.dom.ast.IASTArrayDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTArrayModifier;
import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTInitializerList;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "array-brace-initializer".
 *
 * <p>Detects: an aggregate that is initialized without braces.</p>
 *
 * <p>Two shapes are reported: an aggregate whose initializer is a single
 * value instead of a braced list, and an aggregate whose elements are
 * themselves aggregates but are initialized without a brace of their own.
 * The second shape is the one that bites: {@code int m[2][3] = {1,2,3,4,5,6};}
 * fills the first row and then the second, and the reader has to work out
 * the layout from the declaration.</p>
 */
public final class ArrayBraceInitializerChecker extends AbstractStyleCheck {

    public ArrayBraceInitializerChecker() {
        super("array-brace-initializer", "aggregate initialized without braces",
              REQUIRED, IASTInitializer.class, IASTSimpleDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTSimpleDeclaration decl) {
            for (IASTDeclarator declarator : decl.getDeclarators()) {
                IASTInitializer initializer = declarator.getInitializer();
                if (initializer == null) continue;
                if (!isBraced(initializer)) continue;
                IASTInitializerList list = listOf(initializer);
                if (list == null) continue;
                if (hasBracedElements(declarator, list)) continue;
                flag(ctx, decl, "aggregate element initialized without braces");
            }
            return;
        }
        if (node instanceof IASTInitializer initializer) {
            if (isBraced(initializer)) return;
            IASTDeclarator declarator = enclosingDeclarator(node);
            if (declarator == null) return;
            if (!isAggregate(declarator)) return;
            flag(ctx, node, "aggregate initialized without braces");
        }
    }

    /** Whether the initializer is a braced list. */
    private static boolean isBraced(IASTInitializer initializer) {
        return listOf(initializer) != null;
    }

    /** The braced list of an initializer, or {@code null}. */
    private static IASTInitializerList listOf(IASTInitializer initializer) {
        if (initializer instanceof IASTInitializerList list) return list;
        if (initializer instanceof IASTEqualsInitializer equals) {
            IASTInitializerClause clause = equals.getInitializerClause();
            if (clause instanceof IASTInitializerList list) return list;
        }
        return null;
    }

    /**
     * Whether every element of the list is braced.
     *
     * <p>Only an aggregate whose elements are aggregates themselves need
     * the extra braces: an array with more than one dimension, and a
     * structure whose members include an aggregate.</p>
     */
    private static boolean hasBracedElements(IASTDeclarator declarator,
                                             IASTInitializerList list) {        IASTInitializer[] elements = list.getInitializers();
        if (arrayDimensions(declarator) > 1) {
            for (IASTInitializer element : elements) {
                if (!isBraced(element)) return false;
            }
            return true;
        }
        IASTCompositeTypeSpecifier owner = enclosingType(declarator);
        if (owner == null) return true;
        IASTDeclaration[] members = owner.getMembers();
        int count = Math.min(members.length, elements.length);
        for (int i = 0; i < count; i++) {
            if (!isAggregateMember(members[i])) continue;
            if (!isBraced(elements[i])) return false;
        }
        return true;
    }

    /** The number of dimensions of an array declarator. */
    private static int arrayDimensions(IASTDeclarator declarator) {
        for (IASTDeclarator current = declarator; current != null;
                current = current.getNestedDeclarator()) {
            if (current instanceof IASTArrayDeclarator array) {
                return Math.max(1, array.getArrayModifiers().length);
            }
        }
        return 0;
    }

    /** Whether the declarator declares an aggregate. */
    private static boolean isAggregate(IASTDeclarator declarator) {
        if (arrayDimensions(declarator) > 0) return true;
        return enclosingType(declarator) != null;
    }

    /** Whether a class member is itself an aggregate. */
    private static boolean isAggregateMember(IASTDeclaration member) {
        if (!(member instanceof IASTSimpleDeclaration decl)) return false;
        IASTDeclSpecifier spec = decl.getDeclSpecifier();
        if (spec instanceof IASTCompositeTypeSpecifier) return true;
        for (IASTDeclarator declarator : decl.getDeclarators()) {
            if (arrayDimensions(declarator) > 0) return true;
        }
        return false;
    }

    /** The class or struct the declarator belongs to. */
    private static IASTCompositeTypeSpecifier enclosingType(IASTDeclarator declarator) {
        for (IASTNode cur = declarator.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompositeTypeSpecifier spec) return spec;
            if (cur instanceof IASTSimpleDeclaration decl) {
                IASTDeclSpecifier spec = decl.getDeclSpecifier();
                return spec instanceof IASTCompositeTypeSpecifier composite ? composite : null;
            }
        }
        return null;
    }

    /** The declarator the node belongs to. */
    private static IASTDeclarator enclosingDeclarator(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTDeclarator declarator) return declarator;
        }
        return null;
    }
}
