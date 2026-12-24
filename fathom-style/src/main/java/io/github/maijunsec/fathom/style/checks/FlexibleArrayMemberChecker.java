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
import org.eclipse.cdt.core.dom.ast.IASTFieldDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "flexible-array-member".
 *
 * <p>Detects: a flexible array member.</p>
 *
 * <p>A flexible array member - a member declared as an array of unknown
 * size - only exists to reserve space for a trailing payload. It cannot be
 * copied, cannot be initialized, and its size cannot be computed from the
 * type, so every use of the structure has to treat the member specially.
 * A pointer to a separately allocated buffer says the same thing without
 * the special case.</p>
 *
 * <p>The member is modelled by CDT as an array declarator with an
 * unspecified bound, so the rule listens for array declarators as well as
 * for field declarators.</p>
 */
public final class FlexibleArrayMemberChecker extends AbstractStyleCheck {

    public FlexibleArrayMemberChecker() {
        super("flexible-array-member", "flexible array member",
              REQUIRED, IASTFieldDeclarator.class, IASTArrayDeclarator.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFieldDeclarator field) {
            if (hasUnspecifiedBound(field)) {
                flag(ctx, node, "flexible array member");
            }
            return;
        }
        if (node instanceof IASTArrayDeclarator array) {
            if (hasUnspecifiedBound(array)) {
                flag(ctx, node, "flexible array member");
            }
        }
    }

    /**
     * Whether the declarator chain contains an array whose bound is not
     * written down.
     */
    private static boolean hasUnspecifiedBound(IASTDeclarator declarator) {
        for (IASTDeclarator current = declarator; current != null;
                current = current.getNestedDeclarator()) {
            if (!(current instanceof IASTArrayDeclarator array)) continue;
            IASTArrayModifier[] modifiers = array.getArrayModifiers();
            if (modifiers.length == 0) return true;
            for (IASTArrayModifier modifier : modifiers) {
                if (modifier.getConstantExpression() == null) return true;
            }
        }
        return false;
    }
}
