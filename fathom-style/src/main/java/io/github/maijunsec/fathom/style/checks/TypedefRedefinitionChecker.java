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

import java.util.HashMap;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "typedef-redefinition".
 *
 * <p>Detects: a typedef that redefines a name already typedef'd in the same
 * translation unit.</p>
 *
 * <p>A typedef name is an ordinary name in its scope: redefining it makes
 * the meaning of every later use of that name depend on the order of the
 * declarations, which is exactly the kind of order dependence a reader
 * cannot check by eye.</p>
 *
 * <p>The rule keeps the typedef names it has seen so far, so it reports the
 * second and every later declaration of a name. The state is reset for every
 * translation unit.</p>
 */
public final class TypedefRedefinitionChecker extends AbstractStyleCheck {

    /** The typedef names already declared in the current translation unit. */
    private final Map<String, IASTNode> seen = new HashMap<>();

    public TypedefRedefinitionChecker() {
        super("typedef-redefinition", "typedef redefines an existing name",
              REQUIRED, IASTSimpleDeclaration.class);
    }

    @Override
    public void init(StyleContext ctx) {
        seen.clear();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTSimpleDeclaration decl)) return;
        IASTDeclSpecifier spec = decl.getDeclSpecifier();
        if (spec == null) return;
        if (spec.getStorageClass() != IASTDeclSpecifier.sc_typedef) return;
        for (IASTDeclarator declarator : decl.getDeclarators()) {
            String name = nameOf(declarator);
            if (name.isEmpty()) continue;
            if (seen.containsKey(name)) {
                flag(ctx, decl, "typedef redefines '" + name + "'");
            } else {
                seen.put(name, decl);
            }
            break;
        }
    }

    /** The identifier a declarator introduces, without any qualification. */
    private static String nameOf(IASTDeclarator declarator) {
        if (declarator == null) return "";
        IASTName name = declarator.getName();
        if (name == null) return "";
        String text = name.toString();
        if (text == null) return "";
        int colon = text.lastIndexOf("::");
        if (colon >= 0) text = text.substring(colon + 2);
        return text.trim();
    }
}
