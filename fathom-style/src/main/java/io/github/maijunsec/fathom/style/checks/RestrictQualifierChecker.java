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

import java.util.regex.Pattern;

import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTPointerOperator;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTTypeId;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "restrict-qualifier".
 *
 * <p>Detects: the {@code restrict} type qualifier.</p>
 *
 * <p>{@code restrict} tells the compiler that the object is only reached
 * through that pointer. It is a promise the compiler checks nowhere, so a
 * wrong promise turns into a wrong program. The promise is rarely needed
 * and rarely written correctly.</p>
 */
public final class RestrictQualifierChecker extends AbstractStyleCheck {

    /** The {@code restrict} keyword as a word. */
    private static final Pattern RESTRICT = Pattern.compile("\\brestrict\\b");

    public RestrictQualifierChecker() {
        super("restrict-qualifier", "restrict type qualifier",
              REQUIRED, IASTTypeId.class, IASTSimpleDeclSpecifier.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTTypeId typeId) {
            if (typeId.getDeclSpecifier() != null
                    && typeId.getDeclSpecifier().isRestrict()) {
                flag(ctx, node, "restrict type qualifier");
                return;
            }
            if (hasRestrictPointer(typeId.getAbstractDeclarator())) {
                flag(ctx, node, "restrict type qualifier");
            }
            return;
        }
        if (node instanceof IASTSimpleDeclSpecifier spec) {
            if (spec.isRestrict()) {
                flag(ctx, node, "restrict type qualifier");
                return;
            }
            IASTDeclarator declarator = declaratorOf(spec);
            if (declarator != null && hasRestrictPointer(declarator)) {
                flag(ctx, node, "restrict type qualifier");
            }
        }
    }

    /**
     * The declarator whose type the specifier introduces.
     *
     * <p>A specifier belongs either to a declaration or to a parameter;
     * both of them carry the declarator that holds the pointer.</p>
     */
    private static IASTDeclarator declaratorOf(IASTSimpleDeclSpecifier spec) {
        IASTNode parent = spec.getParent();
        if (parent instanceof IASTSimpleDeclaration decl) {
            IASTDeclarator[] declarators = decl.getDeclarators();
            return declarators.length == 0 ? null : declarators[0];
        }
        if (parent instanceof IASTParameterDeclaration parameter) {
            return parameter.getDeclarator();
        }
        return null;
    }

    /**
     * Whether a pointer of the declarator chain carries the qualifier.
     *
     * <p>The qualifier belongs to the pointer operator, which carries it in
     * its own text.</p>
     */
    private static boolean hasRestrictPointer(IASTDeclarator declarator) {
        for (IASTDeclarator current = declarator; current != null;
                current = current.getNestedDeclarator()) {
            for (IASTPointerOperator operator : current.getPointerOperators()) {
                String text = operator.getRawSignature();
                if (text != null && RESTRICT.matcher(text).find()) return true;
            }
        }
        return false;
    }
}
