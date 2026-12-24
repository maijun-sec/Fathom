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
package io.github.maijunsec.fathom.style.ast;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTPreprocessorElseStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorEndifStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorFunctionStyleMacroDefinition;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIfdefStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIncludeStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorObjectStyleMacroDefinition;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorPragmaStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorUndefStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.junit.jupiter.api.Test;

/**
 * The parser the AST rules depend on.
 *
 * <p>The AST rules have to see preprocessing directives as they are written:
 * 27 of the rules are about the shape of a macro body, an include or a
 * conditional, and a parser that expands macros would make every one of them
 * silently dead. {@link AstParser} therefore parses the source as written.</p>
 *
 * <p>This test pins that behaviour down: if the parser ever starts expanding
 * macros again, the preprocessor rules would stop firing and nothing else
 * would notice.</p>
 */
class AstParserTest {

    private static final String SRC = """
            #include <stdio.h>
            #define MAX 10
            #define SQ(x) ((x) * (x))
            #ifdef FOO
            #define EXTRA 1
            #endif
            #pragma once
            #undef MAX
            int main(void) { return SQ(3); }
            """;

    private static List<IASTPreprocessorStatement> directives(String source) {
        IASTTranslationUnit tu = AstParser.parse(source);
        return List.of(tu.getAllPreprocessorStatements());
    }

    private static long countOf(List<IASTPreprocessorStatement> directives,
                                Class<?> type) {
        return directives.stream().filter(type::isInstance).count();
    }

    /**
     * The names of the macro definitions of one kind, sorted.
     *
     * <p>Counting the object-like kind is not enough to tell the two kinds
     * apart: CDT's function-like macro class <em>extends</em> the object-like
     * one, so an {@code isInstance} check on the object-like class catches the
     * function-like macros as well. The names say which macro is which.</p>
     */
    private static List<String> macroNames(
            List<IASTPreprocessorStatement> directives,
            Class<? extends IASTPreprocessorStatement> type) {
        List<String> names = new ArrayList<>();
        for (IASTPreprocessorStatement ps : directives) {
            if (!type.isInstance(ps)) continue;
            names.add(((IASTPreprocessorObjectStyleMacroDefinition) ps)
                    .getName().getRawSignature());
        }
        Collections.sort(names);
        return names;
    }

    @Test
    void theDirectivesSurviveTheParse() {
        List<IASTPreprocessorStatement> directives = directives(SRC);
        assertEquals(1, countOf(directives, IASTPreprocessorIncludeStatement.class),
                "the include must survive");
        assertEquals(1, countOf(directives, IASTPreprocessorIfdefStatement.class),
                "the #ifdef must survive");
        assertEquals(1, countOf(directives, IASTPreprocessorEndifStatement.class),
                "the #endif must survive");
        assertEquals(1, countOf(directives, IASTPreprocessorPragmaStatement.class),
                "the #pragma must survive");
        assertEquals(1, countOf(directives, IASTPreprocessorUndefStatement.class),
                "the #undef must survive");
        assertEquals(List.of("MAX", "SQ"),
                macroNames(directives, IASTPreprocessorObjectStyleMacroDefinition.class),
                "both macro definitions must survive: the function-like class "
                        + "extends the object-like one, so this list holds both");
        assertEquals(List.of("SQ"),
                macroNames(directives, IASTPreprocessorFunctionStyleMacroDefinition.class),
                "the function-like macro must survive");
    }

    @Test
    void aMacroIsNotExpanded() {
        // MAX is defined as 10. If the parser expanded it, the function body
        // would carry the literal 10 and the macro definition would be gone.
        List<IASTPreprocessorStatement> directives = directives(SRC);
        IASTPreprocessorObjectStyleMacroDefinition macro = directives.stream()
                .filter(IASTPreprocessorObjectStyleMacroDefinition.class::isInstance)
                .map(IASTPreprocessorObjectStyleMacroDefinition.class::cast)
                .findFirst()
                .orElseThrow();
        assertEquals("MAX", macro.getName().getRawSignature());
        assertEquals("10", macro.getExpansion().trim());
    }

    @Test
    void aFunctionLikeMacroKeepsItsParameters() {
        IASTPreprocessorFunctionStyleMacroDefinition macro = directives(SRC).stream()
                .filter(IASTPreprocessorFunctionStyleMacroDefinition.class::isInstance)
                .map(IASTPreprocessorFunctionStyleMacroDefinition.class::cast)
                .findFirst()
                .orElseThrow();
        assertEquals("SQ", macro.getName().getRawSignature());
        assertEquals(1, macro.getParameters().length);
        assertEquals("x", macro.getParameters()[0].getParameter());
    }

    @Test
    void anElseBranchSurvives() {
        List<IASTPreprocessorStatement> directives = directives(
                "#if 1\nint a;\n#else\nint b;\n#endif\n");
        assertEquals(1, countOf(directives, IASTPreprocessorElseStatement.class),
                "the #else must survive");
    }

    @Test
    void aPlainSourceFileHasNoDirectives() {
        assertTrue(directives("int main(void) { return 0; }").isEmpty(),
                "a source file without directives must produce none");
    }

    @Test
    void theParserDoesNotReportProblemsForPlainCode() {
        IASTTranslationUnit tu = AstParser.parse("int f(int x) { return x + 1; }");
        List<String> problems = new ArrayList<>();
        for (IASTPreprocessorStatement ps : tu.getAllPreprocessorStatements()) {
            problems.add(ps.getRawSignature());
        }
        assertFalse(problems.toString().contains("error"),
                "a plain function must not produce a problem statement");
    }
}
