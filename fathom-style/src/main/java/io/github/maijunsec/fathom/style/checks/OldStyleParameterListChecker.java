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

import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;
import org.eclipse.cdt.core.parser.ParserLanguage;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "old-style-parameter-list".
 *
 * <p>Detects: a function declared with an empty parameter list.</p>
 *
 * <p>In C an empty parameter list means "an unspecified number of
 * arguments", so the compiler cannot check the calls and every argument
 * has to be promoted by hand. The list has to be spelled out - {@code (void)}
 * for no argument at all - for the interface to say what it accepts.</p>
 *
 * <p>The rule is reported for C translation units. In C++ an empty
 * parameter list already means "no argument", so there is nothing to
 * report there.</p>
 */
public final class OldStyleParameterListChecker extends AbstractStyleCheck {

    public OldStyleParameterListChecker() {
        super("old-style-parameter-list", "function declared with an empty parameter list",
              REQUIRED, IASTFunctionDefinition.class, IASTFunctionDeclarator.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (ctx.unit() == null || ctx.unit().getParserLanguage() != ParserLanguage.C) return;
        if (node instanceof IASTFunctionDefinition fn) {
            if (isEmptyParameterList(fn.getDeclarator())) {
                flag(ctx, node, "function declared with an empty parameter list");
            }
            return;
        }
        if (node instanceof IASTFunctionDeclarator declarator) {
            // The declarator of a definition is reported through the
            // definition itself, so that a function is reported once.
            if (declarator.getParent() instanceof IASTFunctionDefinition) return;
            if (isEmptyParameterList(declarator)) {
                flag(ctx, node, "function declared with an empty parameter list");
            }
        }
    }

    /** Whether the declarator has no parameter declaration at all. */
    private static boolean isEmptyParameterList(IASTFunctionDeclarator declarator) {
        if (declarator == null) return false;
        if (!(declarator instanceof IASTStandardFunctionDeclarator standard)) return false;
        return standard.getParameters().length == 0;
    }
}
