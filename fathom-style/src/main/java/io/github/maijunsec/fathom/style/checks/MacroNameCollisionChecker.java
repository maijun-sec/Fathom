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

import java.util.HashSet;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorMacroDefinition;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "macro-name-collision".
 *
 * <p>Detects: a declaration whose name is also the name of a macro of the
 * same translation unit.</p>
 *
 * <p>The macro replaces the name everywhere it appears, so the
 * declaration and the macro fight over one name and the reader has to
 * know which of them wins where.</p>
 *
 * <p>A macro that is defined before the declaration hides the
 * declaration from the parser, because the name is replaced before the
 * declaration is built. The rule therefore reports the declarations a
 * macro does not shadow: a macro that is defined after the declaration,
 * and a macro that the preprocessor leaves inactive.</p>
 */
public final class MacroNameCollisionChecker extends AbstractStyleCheck {

    /** The names of the macros the translation unit defines. */
    private final Set<String> macroNames = new HashSet<>();

    public MacroNameCollisionChecker() {
        super("macro-name-collision", "identifier shares its name with a macro",
              REQUIRED, IASTName.class, IASTPreprocessorMacroDefinition.class);
    }

    @Override
    public void init(StyleContext ctx) {
        macroNames.clear();
        IASTPreprocessorMacroDefinition[] definitions = ctx.unit().getMacroDefinitions();
        if (definitions == null) return;
        for (IASTPreprocessorMacroDefinition definition : definitions) {
            if (definition == null) continue;
            IASTName name = definition.getName();
            if (name == null) continue;
            macroNames.add(name.toString());
        }
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTPreprocessorMacroDefinition definition) {
            IASTName name = definition.getName();
            if (name != null) macroNames.add(name.toString());
            return;
        }
        if (!(node instanceof IASTName name)) return;
        if (!(name.getParent() instanceof IASTDeclarator)) return;
        String text = name.toString();
        if (text == null || !macroNames.contains(text)) return;
        flag(ctx, name, "identifier shares its name with a macro: " + text);
    }
}
