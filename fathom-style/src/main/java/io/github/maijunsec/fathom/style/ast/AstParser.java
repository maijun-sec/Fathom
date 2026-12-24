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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.gnu.c.GCCLanguage;
import org.eclipse.cdt.core.dom.ast.gnu.cpp.GPPLanguage;
import org.eclipse.cdt.core.model.ILanguage;
import org.eclipse.cdt.core.parser.DefaultLogService;
import org.eclipse.cdt.core.parser.FileContent;
import org.eclipse.cdt.core.parser.IParserLogService;
import org.eclipse.cdt.core.parser.IScannerInfo;
import org.eclipse.cdt.core.parser.IncludeFileContentProvider;
import org.eclipse.cdt.core.parser.ScannerInfo;

/**
 * Parses C and C++ source for the AST rule set.
 *
 * <p>The TAC pipeline parses through
 * {@code io.github.maijunsec.fathom.tac.preprocess.MacroAugmentedParser}, which expands the
 * source's own macros and strips the {@code #define} lines before CDT sees
 * the text. That is the right thing for the data-flow engine - the TAC must
 * model the code as it runs - and the wrong thing for an AST rule set: a
 * rule about macro side effects, an include guard, or a conditional
 * compilation block has nothing to look at once the directive is gone.</p>
 *
 * <p>This parser therefore hands the source to CDT as written. CDT's own
 * preprocessor still resolves the directives, so the translation unit is
 * semantically correct, and the directives themselves remain reachable
 * through {@link IASTTranslationUnit#getAllPreprocessorStatements()}.</p>
 *
 * <p>No real include path is used by default: the {@code #include} lines
 * resolve to empty files, which is enough for a syntactic rule set and keeps
 * the parse cheap.</p>
 */
public final class AstParser {

    private AstParser() {}

    /** The predefined macros handed to the scanner for a C++ parse. */
    public static Map<String, String> cppMacros() {
        Map<String, String> macros = new HashMap<>();
        macros.put("__cplusplus", "201703L");
        macros.put("__STDC_HOSTED__", "1");
        return macros;
    }

    /** The predefined macros handed to the scanner for a C parse. */
    public static Map<String, String> cMacros() {
        Map<String, String> macros = new HashMap<>();
        macros.put("__STDC__", "1");
        macros.put("__STDC_HOSTED__", "1");
        return macros;
    }

    /** Parse C++ source. */
    public static IASTTranslationUnit parse(String source) {
        return parse(source, true, List.of(), "<inline>");
    }

    /** Parse C source. */
    public static IASTTranslationUnit parseC(String source) {
        return parse(source, false, List.of(), "<inline>");
    }

    /**
     * Parse source with an explicit language choice and include path.
     *
     * @param source       the source text
     * @param cpp          {@code true} for C++, {@code false} for C
     * @param includePaths the directories to resolve {@code #include} against
     * @param fileName     the name the source is reported under
     */
    public static IASTTranslationUnit parse(String source,
                                            boolean cpp,
                                            List<String> includePaths,
                                            String fileName) {
        String text = source == null ? "" : source;
        Map<String, String> macros = cpp ? cppMacros() : cMacros();
        FileContent code = FileContent.create(fileName, text.toCharArray());
        IScannerInfo scannerInfo = new ScannerInfo(macros,
                includePaths == null ? new String[0] : includePaths.toArray(new String[0]));
        boolean useWorkspace = includePaths != null && !includePaths.isEmpty();
        try {
            return parse(code, scannerInfo, includePaths, cpp, useWorkspace);
        } catch (RuntimeException ex) {
            if (!useWorkspace) {
                throw new IllegalArgumentException("CDT parse failed: "
                        + ex.getMessage(), ex);
            }
            // R310: the saved-files include provider needs an Eclipse
            // workspace, and a standalone JVM has none - the provider
            // throws "Workspace is already closed or not ready yet".  The
            // empty-files provider answers an include with an empty file,
            // which is enough for a syntactic rule set: an unresolved
            // include does not change what the file itself says.  The
            // CDT frontend works the same way (it prepends the modelled
            // system headers to the text instead of resolving them).
            return parse(code, scannerInfo, includePaths, cpp, false);
        }
    }

    /** One parse, with or without the workspace-backed include provider. */
    private static IASTTranslationUnit parse(FileContent code,
                                              IScannerInfo scannerInfo,
                                              List<String> includePaths,
                                              boolean cpp,
                                              boolean useWorkspace) {
        IncludeFileContentProvider includeProvider =
                useWorkspace
                        ? IncludeFileContentProvider.getSavedFilesProvider()
                        : IncludeFileContentProvider.getEmptyFilesProvider();
        IParserLogService log = new DefaultLogService();
        ILanguage language = cpp
                ? GPPLanguage.getDefault()
                : GCCLanguage.getDefault();
        try {
            return language.getASTTranslationUnit(
                    code,
                    scannerInfo,
                    includeProvider,
                    /* index        */ null,
                    /* options      */ ILanguage.OPTION_IS_SOURCE_UNIT,
                    /* parserLog    */ log);
        } catch (org.eclipse.core.runtime.CoreException ex) {
            throw new IllegalArgumentException("CDT parse failed: " + ex.getMessage(), ex);
        }
    }

    /**
     * Parse a source file from disk.
     *
     * <p>The language is chosen from the file extension: {@code .c} is C,
     * everything else is C++.</p>
     */
    public static IASTTranslationUnit parseFile(Path file, List<String> includePaths)
            throws IOException {
        String text = Files.readString(file, StandardCharsets.UTF_8);
        boolean cpp = !file.getFileName().toString().endsWith(".c");
        return parse(text, cpp, includePaths, file.toAbsolutePath().toString());
    }
}
