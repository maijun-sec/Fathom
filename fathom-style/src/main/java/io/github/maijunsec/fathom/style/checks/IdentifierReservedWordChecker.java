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

import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "identifier-reserved-word".
 *
 * <p>Detects: a declared identifier whose name the language reserves for
 * the implementation.</p>
 *
 * <p>The reserved forms are the ones that start with a double underscore
 * and the ones that start with an underscore followed by an upper case
 * letter; a name that carries a double underscore anywhere is reserved as
 * well. A single underscore followed by a lower case letter is left
 * alone: the language does not reserve it.</p>
 *
 * <p>Only the names that introduce a declaration are reported; a use of
 * an identifier is not a new name.</p>
 */
public final class IdentifierReservedWordChecker extends AbstractStyleCheck {

    public IdentifierReservedWordChecker() {
        super("identifier-reserved-word", "identifier uses a reserved name",
              REQUIRED, IASTName.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTName name)) return;
        if (!(name.getParent() instanceof IASTDeclarator)) return;
        String text = name.toString();
        if (!isReserved(text)) return;
        flag(ctx, name, "identifier uses a reserved name: " + text);
    }

    /** Whether the language reserves the name for the implementation. */
    private static boolean isReserved(String text) {
        if (text == null || text.isEmpty()) return false;
        if (text.startsWith("__")) return true;
        if (text.contains("__")) return true;
        if (text.charAt(0) == '_' && text.length() > 1) {
            char next = text.charAt(1);
            if (next >= 'A' && next <= 'Z') return true;
        }
        return false;
    }
}
