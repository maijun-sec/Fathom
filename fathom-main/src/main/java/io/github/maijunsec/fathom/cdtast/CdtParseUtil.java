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
package io.github.maijunsec.fathom.cdtast;

import java.util.HashMap;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.gnu.cpp.GPPLanguage;
import org.eclipse.cdt.core.model.ILanguage;
import org.eclipse.cdt.core.parser.DefaultLogService;
import org.eclipse.cdt.core.parser.FileContent;
import org.eclipse.cdt.core.parser.IParserLogService;
import org.eclipse.cdt.core.parser.IScannerInfo;
import org.eclipse.cdt.core.parser.IncludeFileContentProvider;
import org.eclipse.cdt.core.parser.ScannerInfo;

import io.github.maijunsec.fathom.cdtparser.preprocess.MacroTextualExpander;

/**
 * Helper around {@link GPPLanguage} so the module's examples don't have
 * to copy the boilerplate every time.
 *
 * <h3>R86: macro expansion is now applied at every parse call</h3>
 * <p>Eclipse CDT's in-memory preprocessor is unreliable for
 * <em>function-like</em> macros (see the {@code functionLikeMacroDoesNotCrash}
 * test in {@code MacroAugmentedParserTest}). To make every entry point
 * here robust, we run {@link MacroTextualExpander} <em>before</em> CDT
 * sees the source. This:
 * <ul>
 *   <li>strips {@code #define} lines and inlines object-like uses;</li>
 *   <li>expands function-like invocations textually so CDT never has
 *       to handle them;</li>
 *   <li>also expands entries from the supplied {@code scannerInfoMacros}
 *       map (so {@code INT_MAX} / {@code putMacro(...)} entries are
 *       expanded the same way).</li>
 * </ul>
 *
 * <p>The textual expander also runs on a {@code #define}-free source
 * (it's a no-op in that case) so callers don't need to gate the call.</p>
 */
public final class CdtParseUtil {

    private CdtParseUtil() {
    }

    /**
     * Parse a single C++ snippet into a full translation unit.
     *
     * <p>Matches the {@code cdt-parser-demo} setup: C++17, an empty
     * {@link IncludeFileContentProvider}, and no index.</p>
     *
     * <p>R86: {@code source} is textually pre-expanded so that any
     * {@code #define} (object-like or function-like) and any
     * user-supplied {@code scannerInfoMacros} entry is substituted
     * before CDT parses the result.</p>
     */
    public static IASTTranslationUnit parse(String source) throws Exception {
        return parse(source, new HashMap<>());
    }

    /**
     * R86: parse a C++ snippet with a {@code ScannerInfo}-style macro
     * map. All object-like and function-like entries are pre-expanded
     * before CDT sees the source.
     */
    public static IASTTranslationUnit parse(String source,
                                            Map<String, String> scannerInfoMacros)
            throws Exception {
        return parse(source, scannerInfoMacros, new String[0]);
    }

    /**
     * R86: full control over preprocessor configuration.
     *
     * @param source             the C++ source to parse
     * @param scannerInfoMacros  predefined macros (e.g. compiler builtins
     *                           or user {@code putMacro(...)} entries)
     * @param includePaths       search paths for {@code #include}
     */
    public static IASTTranslationUnit parse(String source,
                                            Map<String, String> scannerInfoMacros,
                                            String[] includePaths) throws Exception {
        Map<String, String> macros = scannerInfoMacros == null
                ? new HashMap<>()
                : new HashMap<>(scannerInfoMacros);
        // R86: textual pre-expansion. CDT's in-memory preprocessor is
        // unreliable for function-like macros, so we expand them
        // ourselves first. Object-like macros from #define and from
        // scannerInfoMacros are also handled by the same expander.
        String preExpanded = new MacroTextualExpander()
                .expand(source, macros)
                .source();
        String[] paths = includePaths == null ? new String[0] : includePaths;
        IScannerInfo scannerInfo = new ScannerInfo(macros, paths);
        IParserLogService log = new DefaultLogService();
        IncludeFileContentProvider includeProvider = paths.length == 0
                ? IncludeFileContentProvider.getEmptyFilesProvider()
                : IncludeFileContentProvider.getSavedFilesProvider();
        return GPPLanguage.getDefault().getASTTranslationUnit(
                FileContent.create("<catalog>", preExpanded.toCharArray()),
                scannerInfo,
                includeProvider,
                /* index   */ null,
                /* options */ ILanguage.OPTION_IS_SOURCE_UNIT,
                /* log     */ log);
    }

    /**
     * Parse a snippet in C mode (handy for {@code GCCLanguage} examples).
     *
     * <p>R86: same textual pre-expansion is applied as in
     * {@link #parse(String)}.</p>
     */
    public static IASTTranslationUnit parseC(String source) throws Exception {
        return parseC(source, new HashMap<>());
    }

    /**
     * R86: parse a C snippet with a {@code ScannerInfo}-style macro map.
     */
    public static IASTTranslationUnit parseC(String source,
                                             Map<String, String> scannerInfoMacros)
            throws Exception {
        Map<String, String> macros = scannerInfoMacros == null
                ? new HashMap<>()
                : new HashMap<>(scannerInfoMacros);
        String preExpanded = new MacroTextualExpander()
                .expand(source, macros)
                .source();
        IScannerInfo scannerInfo = new ScannerInfo(macros, new String[0]);
        IParserLogService log = new DefaultLogService();
        return org.eclipse.cdt.core.dom.ast.gnu.c.GCCLanguage.getDefault().getASTTranslationUnit(
                FileContent.create("<catalog-c>", preExpanded.toCharArray()),
                scannerInfo,
                IncludeFileContentProvider.getEmptyFilesProvider(),
                /* index   */ null,
                /* options */ ILanguage.OPTION_IS_SOURCE_UNIT,
                /* log     */ log);
    }
}
