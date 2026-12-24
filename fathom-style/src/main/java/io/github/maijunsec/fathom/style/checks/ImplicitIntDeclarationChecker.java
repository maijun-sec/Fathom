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
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "implicit-int-declaration".
 *
 * <p>Detects: a declaration without an explicit type.</p>
 *
 * <p>{@code x;} is an implicit {@code int} declaration: the type is not
 * written down, so the reader has to know the rule to know the type at all.
 * The declaration is also removed in C99 and in C++, where a type is
 * mandatory.</p>
 *
 * <p>Only declarations whose type is genuinely unspecified are reported. A
 * declaration whose type is spelled out through a type name - a class, a
 * typedef, an elaborated {@code struct} - carries an explicit type and is
 * not reported.</p>
 */
public final class ImplicitIntDeclarationChecker extends AbstractStyleCheck {

    public ImplicitIntDeclarationChecker() {
        super("implicit-int-declaration", "declaration without an explicit type",
              REQUIRED, IASTSimpleDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTSimpleDeclaration decl)) return;
        IASTDeclSpecifier spec = decl.getDeclSpecifier();
        if (spec == null) {
            flag(ctx, decl, "declaration without an explicit type");
            return;
        }
        if (!(spec instanceof IASTSimpleDeclSpecifier simple)) return;
        if (simple.getType() != IASTSimpleDeclSpecifier.t_unspecified) return;
        flag(ctx, decl, "declaration without an explicit type");
    }
}
