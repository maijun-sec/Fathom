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

import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorFunctionStyleMacroDefinition;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorMacroDefinition;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorObjectStyleMacroDefinition;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "macro-for-type".
 *
 * <p>Detects: a macro that stands in place of a type - a replacement
 * list that is a single type name.</p>
 *
 * <p>A macro that names a type hides the type behind a name, so the
 * reader cannot tell how wide the type is without looking the macro up,
 * and a debugger and a compiler error message show the macro rather than
 * the type. Where the macro adds nothing - a spelling of a type that is
 * already spelled out in the standard headers - it only costs the
 * reader.</p>
 */
public final class MacroForTypeChecker extends AbstractStyleCheck {

    /** The built-in type names. */
    private static final Set<String> BUILT_IN_TYPES = Set.of(
            "void", "char", "short", "int", "long", "float", "double", "bool",
            "signed", "unsigned", "wchar_t", "char8_t", "char16_t", "char32_t");

    public MacroForTypeChecker() {
        super("macro-for-type", "macro used in place of a type",
              ADVISORY,
              IASTPreprocessorObjectStyleMacroDefinition.class,
              IASTPreprocessorFunctionStyleMacroDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorMacroDefinition macro)) return;
        String body = bodyOf(macro).trim();
        if (!isSingleIdentifier(body)) return;
        if (!isTypeName(body)) return;
        flag(ctx, node, "macro used in place of a type: " + body);
    }

    /** The replacement list of the macro. */
    private static String bodyOf(IASTPreprocessorMacroDefinition macro) {
        try {
            String expansion = macro.getExpansion();
            return expansion == null ? "" : expansion;
        } catch (RuntimeException ex) {
            return "";
        }
    }

    /** Whether the text is a single identifier. */
    private static boolean isSingleIdentifier(String text) {
        if (text.isEmpty()) return false;
        char first = text.charAt(0);
        if (!Character.isLetter(first) && first != '_') return false;
        for (int i = 1; i < text.length(); i++) {
            char c = text.charAt(i);
            if (!Character.isLetterOrDigit(c) && c != '_') return false;
        }
        return true;
    }

    /**
     * Whether the name is a type name.
     *
     * <p>A built-in type is a type name. A name that ends in {@code _t}
     * is one as well: that is the spelling the standard integer types
     * and the standard library use for a fixed-width type.</p>
     */
    private static boolean isTypeName(String name) {
        if (BUILT_IN_TYPES.contains(name)) return true;
        return name.endsWith("_t");
    }
}
