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

import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "pointer-nesting-depth".
 *
 * <p>Detects: the declaration of an object whose type holds more than two
 * levels of pointer indirection.</p>
 *
 * <p>Three levels of indirection are already hard to read, and a fourth
 * level makes the declaration of the pointee impossible to see from the
 * declaration itself. A level of indirection is better expressed by a
 * named type.</p>
 *
 * <p>The declaration is what the rule looks at: the declarator of a
 * declaration holds the pointers of the object, while a type name on its own
 * says nothing about how many levels of indirection it has.</p>
 *
 * <p>A typedef is left alone: it introduces a type name and not an object.
 * A function is left alone as well, because the pointers of its declarator
 * belong to its return type.</p>
 */
public final class PointerNestingDepthChecker extends AbstractStyleCheck {

    /** The number of pointer levels that are still acceptable. */
    private static final int MAX_DEPTH = 2;

    public PointerNestingDepthChecker() {
        super("pointer-nesting-depth", "pointer indirection deeper than two levels",
              REQUIRED, IASTSimpleDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTSimpleDeclaration decl)) return;
        IASTDeclSpecifier spec = decl.getDeclSpecifier();
        if (spec != null && spec.getStorageClass() == IASTDeclSpecifier.sc_typedef) return;
        for (IASTDeclarator declarator : decl.getDeclarators()) {
            // A function is not an object, and the pointers of its
            // declarator belong to its return type.
            if (declarator instanceof IASTFunctionDeclarator) continue;
            int depth = pointerDepth(declarator);
            if (depth <= MAX_DEPTH) continue;
            flag(ctx, declarator, "pointer indirection depth " + depth
                    + " exceeds " + MAX_DEPTH + " levels");
        }
    }

    /**
     * The number of pointer operators in a declarator chain.
     *
     * <p>The chain is walked from the outside in, so the pointer operators
     * of every level are counted.</p>
     */
    private static int pointerDepth(IASTDeclarator declarator) {
        int depth = 0;
        for (IASTDeclarator current = declarator; current != null;
                current = current.getNestedDeclarator()) {
            depth += current.getPointerOperators().length;
        }
        return depth;
    }
}
