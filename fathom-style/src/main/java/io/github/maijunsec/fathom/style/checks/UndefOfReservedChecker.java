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

import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorUndefStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "undef-of-reserved".
 *
 * <p>Detects: an {@code #undef} of a reserved identifier - a macro whose
 * name starts with an underscore.</p>
 *
 * <p>Every identifier that starts with an underscore in the global
 * namespace belongs to the implementation, and the standard reserves the
 * right to define it for any purpose. Removing such a definition
 * therefore removes something the program does not own, and the program
 * may stop working with a different implementation of the same
 * standard library.</p>
 */
public final class UndefOfReservedChecker extends AbstractStyleCheck {

    public UndefOfReservedChecker() {
        super("undef-of-reserved", "#undef of a reserved identifier",
              REQUIRED, IASTPreprocessorUndefStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorUndefStatement undef)) return;
        String name = nameOf(undef);
        if (!name.startsWith("_")) return;
        flag(ctx, node, "#undef of the reserved identifier: " + name);
    }

    /** The name of the macro an {@code #undef} removes. */
    private static String nameOf(IASTPreprocessorUndefStatement undef) {
        try {
            return undef.getMacroName() == null ? "" : undef.getMacroName().toString();
        } catch (RuntimeException ex) {
            return "";
        }
    }
}
