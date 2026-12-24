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
 * Content-derived rule id: "macro-named-keyword".
 *
 * <p>Detects: a macro whose name is a keyword of the language.</p>
 *
 * <p>A macro replaces its name everywhere the name appears, including
 * where the name is a keyword. A macro named after a keyword therefore
 * either breaks the code that follows it or - worse - silently rewrites
 * a keyword that was meant to stay a keyword, and the reader has no way
 * of telling from the source which one happened.</p>
 */
public final class MacroNamedKeywordChecker extends AbstractStyleCheck {

    /** The keywords of C and C++. */
    private static final Set<String> KEYWORDS = Set.of(
            "alignas", "alignof", "asm", "auto", "bool", "break", "case",
            "catch", "char", "char8_t", "char16_t", "char32_t", "class",
            "concept", "const", "consteval", "constexpr", "constinit",
            "const_cast", "continue", "co_await", "co_return", "co_yield",
            "decltype", "default", "delete", "do", "double", "dynamic_cast",
            "else", "enum", "explicit", "export", "extern", "false", "float",
            "for", "friend", "goto", "if", "inline", "int", "long",
            "mutable", "namespace", "new", "noexcept", "not", "nullptr",
            "operator", "or", "private", "protected", "public", "register",
            "reinterpret_cast", "requires", "return", "short", "signed",
            "sizeof", "static", "static_assert", "static_cast", "struct",
            "switch", "template", "this", "thread_local", "throw", "true",
            "try", "typedef", "typeid", "typename", "union", "unsigned",
            "using", "virtual", "void", "volatile", "wchar_t", "while",
            "xor");

    public MacroNamedKeywordChecker() {
        super("macro-named-keyword", "macro whose name is a keyword",
              ADVISORY,
              IASTPreprocessorObjectStyleMacroDefinition.class,
              IASTPreprocessorFunctionStyleMacroDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorMacroDefinition macro)) return;
        String name = nameOf(macro);
        if (!KEYWORDS.contains(name)) return;
        flag(ctx, node, "macro named after the keyword '" + name + "'");
    }

    /** The name of the macro. */
    private static String nameOf(IASTPreprocessorMacroDefinition macro) {
        try {
            return macro.getName() == null ? "" : macro.getName().toString();
        } catch (RuntimeException ex) {
            return "";
        }
    }
}
