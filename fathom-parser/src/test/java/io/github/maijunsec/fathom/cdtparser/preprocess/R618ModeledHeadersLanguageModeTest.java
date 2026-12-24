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
package io.github.maijunsec.fathom.cdtparser.preprocess;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTProblem;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.gnu.cpp.GPPLanguage;
import org.eclipse.cdt.core.model.ILanguage;
import org.eclipse.cdt.core.parser.DefaultLogService;
import org.eclipse.cdt.core.parser.ExtendedScannerInfo;
import org.eclipse.cdt.core.parser.FileContent;
import org.eclipse.cdt.core.parser.IncludeFileContentProvider;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.cdtparser.project.SystemHeadersModel;

import static org.junit.jupiter.api.Assertions.*;

/**
 * R618: the modelled system headers must agree with the parser that
 * consumes them.
 *
 * <p>Two defects are covered here, and they are one causal chain:</p>
 *
 * <ol>
 *   <li><b>The CDT backend parsed as C++ but modelled as C.</b>
 *       CDT 9's legacy scanner is the GNU C++ parser: it parses every
 *       translation unit as C++ and reports {@code __cplusplus ==
 *       201103L}.  The textual preprocessor that merges the modelled
 *       headers into the translation unit had no {@code __cplusplus},
 *       so it selected the <em>C-only</em> branch of the model - and
 *       that branch uses the C keywords {@code _Atomic} and
 *       {@code _Complex}, which the GNU C++ parser rejects.  Every CDT
 *       parse of every file was reported as {@code SYNTAX_ERROR}.</li>
 *
 *   <li><b>An empty-body macro was never expanded.</b>
 *       {@code #define NAME} with no body expands to nothing, but
 *       {@link MacroExpander} dropped such macros entirely, so the
 *       identifier survived into the source text.  The modelled C++
 *       headers spell their C++98 exception specification as an empty
 *       macro, so every {@code size() const MACRO;} in the model became
 *       a syntax error (26 of them).</li>
 * </ol>
 *
 * <p>The gate is behavioural: build the merged text the way
 * {@code CdtProjectParser} does, then hand it to CDT's own parser and
 * require zero syntax errors.  Asserting on the text alone would not
 * have caught either defect.</p>
 */
public class R618ModeledHeadersLanguageModeTest {

    /** The defines {@code CdtProjectParser.buildScannerInfo} installs. */
    private static Map<String, String> cdtDefines() {
        Map<String, String> defines = new HashMap<>(
                io.github.maijunsec.fathom.cdtparser.compiledb.BuiltinMacros.forClang(16, 0, null));
        defines.put("FATHOM_MODELLED_SKIP_WCHAR_T", "1");
        defines.put("FATHOM_MODELLED_CAPS_EXPLICIT", "1");
        if (!defines.containsKey("__cplusplus")) defines.put("__cplusplus", "201103L");
        return defines;
    }

    /** The merged text {@code CdtProjectParser} hands to CDT. */
    private static String mergedText(Map<String, String> defines) {
        String headers = SystemHeadersModel.generate(null);
        return new MacroTextualExpander()
                .expand(headers + "\nint fathom_probe;\n", defines)
                .source();
    }

    /** Parse {@code text} with CDT's GNU C++ parser and count the errors. */
    private static int syntaxErrors(String text) throws Exception {
        ExtendedScannerInfo info = new ExtendedScannerInfo(
                new LinkedHashMap<String, String>(), new String[0], new String[0],
                new String[0], new String[0]);
        FileContent code = FileContent.create("r618-probe.c", text.toCharArray());
        IASTTranslationUnit tu = GPPLanguage.getDefault().getASTTranslationUnit(
                code, info, IncludeFileContentProvider.getEmptyFilesProvider(),
                null, ILanguage.OPTION_IS_SOURCE_UNIT, new DefaultLogService());
        final int[] errors = { 0 };
        org.eclipse.cdt.core.dom.ast.ASTVisitor visitor =
            new org.eclipse.cdt.core.dom.ast.ASTVisitor() {
            @Override
            public int visit(IASTProblem problem) {
                if (problem.isError()) errors[0]++;
                return org.eclipse.cdt.core.dom.ast.ASTVisitor.PROCESS_CONTINUE;
            }
        };
        visitor.shouldVisitProblems = true;
        tu.accept(visitor);
        return errors[0];
    }

    @Test
    void mergedModeledHeadersHaveNoSyntaxErrors() throws Exception {
        String merged = mergedText(cdtDefines());
        int errors = syntaxErrors(merged);
        assertEquals(0, errors,
                "R618: the merged modelled headers must parse cleanly with CDT's "
                        + "own GNU C++ parser");
    }

    @Test
    void cOnlyKeywordsAreNotInTheCxxModel() {
        String merged = mergedText(cdtDefines());
        assertFalse(merged.contains("_Atomic"),
                "R618: _Atomic is a C keyword; the GNU C++ parser rejects it");
        assertFalse(merged.contains("_Complex"),
                "R618: _Complex is a C keyword; the GNU C++ parser rejects it");
    }

    @Test
    void cxxModelIsPresent() {
        String merged = mergedText(cdtDefines());
        assertTrue(merged.contains("namespace std"),
                "R618: CDT parses as C++, so the C++ model has to be in scope");
    }

    @Test
    void noModelMacroSurvivesIntoTheSource() {
        String merged = mergedText(cdtDefines());
        // The model's own `#undef` lines may still name the shims - that
        // is correct C, the operand of an #undef is not expanded.  What
        // must not happen is a macro *use* surviving: the shim has to be
        // expanded away where it is used.
        for (String line : merged.split("\n")) {
            if (line.contains("FATHOM_MODELLED_")) {
                assertTrue(line.trim().startsWith("#undef"),
                        "R618: a modelled macro leaked into the source: " + line);
            }
        }
    }

    @Test
    void emptyBodyMacroExpandsToNothing() {
        String src = "#define EMPTY\n"
                   + "int a = EMPTY 42;\n";
        String out = new MacroTextualExpander()
                .expand(src, Map.of()).source();
        assertFalse(out.contains("EMPTY"),
                "R618: a macro with an empty body expands to nothing");
        assertTrue(out.contains("42"),
                "R618: the rest of the line must survive: " + out);
    }

    @Test
    void emptyBodyMacroIsStillDefinedForIfExpressions() {
        // `#define EMPTY` with no body still *defines* EMPTY, so
        // `#ifdef EMPTY` has to be true.
        String src = "#define EMPTY\n"
                   + "#ifdef EMPTY\n"
                   + "int marker;\n"
                   + "#endif\n";
        String out = new MacroTextualExpander()
                .expand(src, Map.of()).source();
        assertTrue(out.contains("marker"),
                "R618: an empty-body macro is still a defined macro: " + out);
    }
}
