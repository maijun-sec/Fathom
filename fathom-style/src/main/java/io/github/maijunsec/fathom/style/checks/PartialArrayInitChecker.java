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
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTInitializerList;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "partial-array-init".
 *
 * <p>Detects: an array whose initializer does not cover the whole
 * array.</p>
 *
 * <p>An array that is initialized with fewer values than it has elements
 * leaves the remaining elements zero, whether that was meant or not. The
 * reader has to compare the number of initializers with the size of the
 * array to see it.</p>
 *
 * <p>The comparison is made over the whole array: the number of values the
 * array needs is the product of its dimensions, and the number the
 * initializer supplies is the number of values it names.</p>
 */
public final class PartialArrayInitChecker extends AbstractStyleCheck {

    public PartialArrayInitChecker() {
        super("partial-array-init", "array is only partially initialized",
              REQUIRED, IASTInitializerList.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTInitializerList list)) return;
        IASTDeclarator declarator = enclosingDeclarator(node);
        if (declarator == null) return;
        if (!isOwnInitializer(list, declarator)) return;
        if (!(declarator instanceof IASTArrayDeclarator array)) return;
        long expected = expectedElements(array);
        if (expected < 0) return;
        long supplied = suppliedElements(list);
        if (supplied >= expected) return;
        flag(ctx, node, "array is initialized with " + supplied + " of "
                + expected + " elements");
    }

    /**
     * The number of elements the array holds, or {@code -1} when a
     * dimension is not a constant.
     */
    private static long expectedElements(IASTArrayDeclarator array) {
        long expected = 1;
        for (IASTArrayModifier modifier : array.getArrayModifiers()) {
            long size = constantValue(modifier.getConstantExpression());
            if (size < 0) return -1;
            expected *= size;
        }
        return expected;
    }

    /** The number of values the initializer list names. */
    private static long suppliedElements(IASTInitializerList list) {
        long supplied = 0;
        for (IASTInitializer initializer : list.getInitializers()) {
            if (initializer instanceof IASTInitializerList nested) {
                supplied += suppliedElements(nested);
            } else {
                supplied++;
            }
        }
        return supplied;
    }

    /** The value of a constant expression, or {@code -1} when unknown. */
    private static long constantValue(IASTExpression expression) {
        if (expression == null) return -1;
        if (!(expression instanceof IASTLiteralExpression literal)) return -1;
        if (literal.getKind() != IASTLiteralExpression.lk_integer_constant) return -1;
        String text = new String(literal.getValue()).trim();
        int end = text.length();
        while (end > 0) {
            char c = text.charAt(end - 1);
            if (c == 'u' || c == 'U' || c == 'l' || c == 'L') {
                end--;
            } else {
                break;
            }
        }
        try {
            return Long.parseLong(text.substring(0, end));
        } catch (NumberFormatException ex) {
            return -1;
        }
    }

    /** Whether the list is the initializer of the declarator itself. */
    private static boolean isOwnInitializer(IASTInitializerList list, IASTDeclarator declarator) {
        IASTInitializer initializer = declarator.getInitializer();
        if (initializer == null) return false;
        if (initializer == list) return true;
        if (initializer instanceof org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer equals) {
            return equals.getInitializerClause() == list;
        }
        return false;
    }

    /** The declarator the node belongs to. */
    private static IASTDeclarator enclosingDeclarator(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTDeclarator declarator) return declarator;
        }
        return null;
    }
}
