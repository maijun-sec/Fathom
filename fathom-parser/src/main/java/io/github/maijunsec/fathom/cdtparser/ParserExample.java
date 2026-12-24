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
package io.github.maijunsec.fathom.cdtparser;

import java.util.HashMap;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIncludeStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorMacroDefinition;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorStatement;
import org.eclipse.cdt.core.dom.ast.IASTProblem;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.IASTTypeId;
import org.eclipse.cdt.core.dom.ast.gnu.cpp.GPPLanguage;
import org.eclipse.cdt.core.model.ILanguage;
import org.eclipse.cdt.core.parser.DefaultLogService;
import org.eclipse.cdt.core.parser.FileContent;
import org.eclipse.cdt.core.parser.IParserLogService;
import org.eclipse.cdt.core.parser.IScannerInfo;
import org.eclipse.cdt.core.parser.IncludeFileContentProvider;
import org.eclipse.cdt.core.parser.ScannerInfo;

/**
 * Tiny end-to-end example that loads Eclipse CDT and parses a C++ source
 * string into an {@link IASTTranslationUnit}, then walks the AST.
 *
 * <p>All symbols used here are part of the CDT public API. The trick is that
 * CDT core can run inside an ordinary {@code main} method &mdash; we just feed
 * it an in-memory {@link FileContent}, an empty
 * {@link IncludeFileContentProvider} (we have no real headers to resolve) and
 * a {@link ScannerInfo} that supplies the predefined macros such as
 * {@code __cplusplus}.</p>
 *
 * <p>Run it from the parent build via {@code mvn -pl cdt-parser-demo exec:java}
 * or, after packaging, {@code java -jar cdt-parser-demo-*-standalone.jar}.</p>
 */
public final class ParserExample {

    private ParserExample() {
    }

    public static void main(String[] args) {
        String source = String.join("\n",
            "// Demo source for hello-sast/cdt-parser-demo.",
            "#include <iostream>",
            "#define ANSWER 42",
            "",
            "namespace math {",
            "    constexpr double PI = 3.14159;",
            "",
            "    template<typename T>",
            "    T square(T x) { return x * x; }",
            "}",
            "",
            "class Animal {",
            "public:",
            "    virtual ~Animal() = default;",
            "    virtual void speak() = 0;",
            "};",
            "",
            "class Dog : public Animal {",
            "public:",
            "    void speak() override { std::cout << \"Woof!\" << std::endl; }",
            "};",
            "",
            "int main() {",
            "    Dog d;",
            "    d.speak();",
            "    return math::square(2) + ANSWER;",
            "}"
        );

        try {
            IASTTranslationUnit tu = parse(source);

            System.out.println("=== Parse diagnostics ===");
            IASTProblem[] problems = tu.getPreprocessorProblems();
            for (IASTProblem problem : problems) {
                System.out.printf("  [preproc] %s%n", problem.getMessage());
            }
            // Walk the tree once to gather node-level problems (they live on the
            // IASTProblem nodes embedded in the AST).
            java.util.List<IASTProblem> nodeProblems = new java.util.ArrayList<>();
            ASTVisitor problemVisitor = new ASTVisitor() {
                @Override
                public int visit(org.eclipse.cdt.core.dom.ast.IASTProblem p) {
                    nodeProblems.add(p);
                    return ASTVisitor.PROCESS_CONTINUE;
                }
            };
            problemVisitor.shouldVisitProblems = true;
            tu.accept(problemVisitor);
            for (IASTProblem problem : nodeProblems) {
                System.out.printf("  [node]    %s%n", problem.getMessage());
            }

            System.out.println();
            System.out.println("=== Preprocessor statements ===");
            for (IASTPreprocessorStatement stmt : tu.getAllPreprocessorStatements()) {
                if (stmt instanceof IASTPreprocessorIncludeStatement) {
                    IASTPreprocessorIncludeStatement inc = (IASTPreprocessorIncludeStatement) stmt;
                    System.out.printf("  #include %s%n",
                        inc.isSystemInclude() ? "<" + inc.getName() + ">" : "\"" + inc.getName() + "\"");
                } else if (stmt instanceof IASTPreprocessorMacroDefinition) {
                    IASTPreprocessorMacroDefinition macro = (IASTPreprocessorMacroDefinition) stmt;
                    System.out.printf("  #define %s %s%n",
                        macro.getName().getRawSignature(),
                        macro.getExpansion());
                } else {
                    System.out.printf("  %s: %s%n",
                        stmt.getClass().getSimpleName(),
                        stmt.getRawSignature());
                }
            }

            System.out.println();
            System.out.println("=== Declarations ===");
            ASTVisitor declVisitor = new ASTVisitor() {
                @Override
                public int visit(IASTDeclaration declaration) {
                    System.out.printf("  [%s] %s%n",
                        declaration.getClass().getSimpleName(),
                        declaration.getRawSignature().replace("\n", "\\n"));
                    return ASTVisitor.PROCESS_CONTINUE;
                }
            };
            declVisitor.shouldVisitDeclarations = true;
            tu.accept(declVisitor);

            System.out.println();
            System.out.println("=== Names encountered (first 25) ===");
            ASTVisitor nameVisitor = new ASTVisitor() {
                int count;
                @Override
                public int visit(IASTName name) {
                    if (count++ < 25) {
                        String ctxInfo = "";
                        try {
                            ctxInfo = String.format(" line=%d offset=%d",
                                name.getFileLocation().getStartingLineNumber(),
                                name.getFileLocation().getNodeOffset());
                        } catch (UnsupportedOperationException ignored) {
                            // names without file locations (implicit / resolved)
                        }
                        System.out.printf("  %-20s [%s]%s%n",
                            name.getRawSignature(),
                            name.getClass().getSimpleName(),
                            ctxInfo);
                    }
                    return ASTVisitor.PROCESS_CONTINUE;
                }
            };
            nameVisitor.shouldVisitNames = true;
            tu.accept(nameVisitor);

            System.out.println();
            System.out.println("=== Type ids ===");
            ASTVisitor typeIdVisitor = new ASTVisitor() {
                @Override
                public int visit(IASTTypeId typeId) {
                    System.out.printf("  [%s] %s%n",
                        typeId.getClass().getSimpleName(),
                        typeId.getRawSignature());
                    return ASTVisitor.PROCESS_CONTINUE;
                }
            };
            typeIdVisitor.shouldVisitTypeIds = true;
            tu.accept(typeIdVisitor);

        } catch (Exception ex) {
            System.err.println("Parser example failed: " + ex);
            ex.printStackTrace();
            System.exit(1);
        }
    }

    /**
     * Parse the given C++ source into an {@link IASTTranslationUnit}.
     *
     * <p>The configuration used here is intentionally minimal:</p>
     * <ul>
     *   <li>{@code __cplusplus=201703L} tells the preprocessor we are looking
     *       at C++17, which unlocks modern syntax in the demo snippet.</li>
     *   <li>{@link IncludeFileContentProvider#getEmptyFilesProvider()} means
     *       any {@code #include} resolves to an empty file &mdash; we don't
     *       need a real standard library on the path for this demo.</li>
     *   <li>{@code index=null} disables the PDOM cross-file index.</li>
     *   <li>{@code OPTION_IS_SOURCE_UNIT} tells the language we have a full
     *       translation unit (rather than a fragment).</li>
     * </ul>
     */
    static IASTTranslationUnit parse(String source) throws Exception {
        Map<String, String> macros = new HashMap<>();
        macros.put("__cplusplus", "201703L");
        // R86: pre-expand macros from the source's #define lines
        // AND from the scannerInfo's defined-symbols map. CDT's
        // in-memory preprocessor is unreliable for function-like
        // macros, so we expand them ourselves first.
        String preExpanded = new io.github.maijunsec.fathom.cdtparser.preprocess.MacroTextualExpander()
                .expand(source, macros)
                .source();
        FileContent code = FileContent.create("<inline>", preExpanded.toCharArray());

        IScannerInfo scannerInfo = new ScannerInfo(macros, new String[0]);
        IncludeFileContentProvider includeProvider =
                IncludeFileContentProvider.getEmptyFilesProvider();
        IParserLogService log = new DefaultLogService();

        return GPPLanguage.getDefault().getASTTranslationUnit(
                code,
                scannerInfo,
                includeProvider,
                /* index        */ null,
                /* options      */ ILanguage.OPTION_IS_SOURCE_UNIT,
                /* parserLog    */ log);
    }
}