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
package io.github.maijunsec.fathom.cdtparser.compiledb;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIncludeStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorStatement;
import org.eclipse.cdt.core.dom.ast.IASTProblem;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.gnu.cpp.GPPLanguage;
import org.eclipse.cdt.core.model.ILanguage;
import org.eclipse.cdt.core.parser.DefaultLogService;
import org.eclipse.cdt.core.parser.FileContent;
import org.eclipse.cdt.core.parser.IncludeFileContentProvider;
import org.eclipse.cdt.core.parser.IScannerInfo;

/**
 * End-to-end demo: load a {@code compile_commands.json}, pick one entry, and
 * parse it with Eclipse CDT using a filesystem-backed include provider.
 *
 * <p>Run from the parent build:</p>
 * <pre>
 *   mvn -pl cdt-parser-demo exec:java -Dexec.mainClass=io.github.maijunsec.fathom.cdtparser.compiledb.CompileDbParserExample -Dexec.args="path/to/compile_commands.json"
 * </pre>
 *
 * <p>Or invoke {@link #parseFromDatabase} from your own code.</p>
 *
 * <h2>What this demo does</h2>
 * <ol>
 *   <li>Loads compile_commands.json (or an in-memory sample if none is given).</li>
 *   <li>Picks the first entry whose source file exists on disk.</li>
 *   <li>Feeds the entry's {@code arguments} into
 *       {@link CompilationDatabaseLoader#toScannerInfo} along with a best-effort
 *       builtin-macros map ({@link BuiltinMacros#forClang}).</li>
 *   <li>Reads the source file's bytes and wraps them in a
 *       {@link FileContent}.</li>
 *   <li>Calls {@link GPPLanguage#getDefault()#getASTTranslationUnit} with
 *       {@link IncludeFileContentProvider#getSavedFilesProvider()} so headers
 *       are read from disk.</li>
 *   <li>Walks the resulting AST and prints per-node diagnostics.</li>
 * </ol>
 *
 * <h2>What this demo does NOT do</h2>
 * <ul>
 *   <li>It does not build an {@code IIndex} (PDOM). Cross-file binding
 *       resolution ({@code IASTName.resolveBinding()}) only resolves
 *       bindings declared within the same translation unit. See the
 *       package-level JavaDoc for the multi-TU upgrade path.</li>
 *   <li>It does not invoke {@code clang -dM / --print-resource-dir} to discover
 *       real builtin macros / resource directories. You can do so offline and
 *       pass the result via the {@code builtinExtra} parameter.</li>
 * </ul>
 */
public final class CompileDbParserExample {

    private CompileDbParserExample() {}

    public static void main(String[] args) throws Exception {
        // 1. Locate compile_commands.json.
        Path dbPath = resolveDatabasePath(args);

        List<CompilationDatabase.Entry> entries;
        if (dbPath == null) {
            System.out.println("[demo] No compile_commands.json provided —using inline sample.");
            entries = sampleDatabase();
        } else {
            entries = CompilationDatabaseLoader.loadFromFile(dbPath);
            System.out.println("[demo] Loaded " + entries.size() + " entries from " + dbPath);
        }

        // 2. Best-effort builtin macros. Production: replace with output of
        //    `clang -dM -E -x c++ /dev/null -std=c++17` (cl.java as helper).
        Map<String, String> builtins = BuiltinMacros.forClang(
            Integer.parseInt(System.getProperty("clang.major", "16")),
            Integer.parseInt(System.getProperty("clang.minor", "0")),
            System.getProperty("std", "c++17"));

        // 3. Pick first entry whose source file is on disk.
        CompilationDatabase.Entry picked = null;
        for (CompilationDatabase.Entry e : entries) {
            if (e.absoluteFile != null && Files.exists(Path.of(e.absoluteFile))) {
                picked = e;
                break;
            }
        }
        if (picked == null) {
            System.err.println("[demo] No entry in compile_commands.json points at an existing source file.");
            System.exit(1);
        }

        System.out.println("[demo] Parsing " + picked.absoluteFile + " ...");
        System.out.println("[demo] Scanner info includes "
            + picked.arguments.size() + " tokens, defines: " + countDefines(picked, builtins));

        IASTTranslationUnit tu = parseFromDatabase(picked, builtins);
        report(tu);
    }

    /**
     * Parse one compile_commands entry using filesystem-backed include resolution.
     *
     * @param entry          one compile_commands.json entry
     * @param builtinMacros  predefined symbols (output of
     *                       {@code clang -dM -E -x c++ /dev/null -std=...});
     *                       may be {@code null}
     * @return the parsed translation unit, ready to walk
     */
    public static IASTTranslationUnit parseFromDatabase(CompilationDatabase.Entry entry,
                                                          Map<String, String> builtinMacros) throws Exception {
        Path file = Path.of(entry.absoluteFile);
        String srcText = Files.readString(file);
        IScannerInfo scannerInfo = CompilationDatabaseLoader.toScannerInfo(entry, builtinMacros);
        // R86: pre-expand macros from the source's #define lines
        // AND from the scannerInfo's defined-symbols map. CDT's
        // in-memory preprocessor is unreliable for function-like
        // macros, so we expand them ourselves first.
        String preExpanded = new io.github.maijunsec.fathom.cdtparser.preprocess.MacroTextualExpander()
                .expand(srcText, scannerInfo.getDefinedSymbols())
                .source();
        char[] body = preExpanded.toCharArray();
        FileContent code = FileContent.create(file.toString(), body);
        // getSavedFilesProvider() reads header bytes from disk via
        // FileContent.createForExternalFileLocation(path); this is exactly the
        // filesystem-backed behaviour we want for a standalone SAST-style tool.
        IncludeFileContentProvider includeProvider = IncludeFileContentProvider.getSavedFilesProvider();

        return GPPLanguage.getDefault().getASTTranslationUnit(
            code,
            scannerInfo,
            includeProvider,
            /* index   */ null,         // single-TU parse: no PDOM cross-file binding
            /* options */ ILanguage.OPTION_IS_SOURCE_UNIT,
            /* log     */ new DefaultLogService());
    }

    // ---- demo reporting --------------------------------------------------------

    private static void report(IASTTranslationUnit tu) {
        System.out.println("=== Diagnostics ===");
        for (IASTProblem p : tu.getPreprocessorProblems()) {
            System.out.printf("  [preproc] %s%n", p.getMessage());
        }
        List<IASTProblem> nodeProblems = new ArrayList<>();
        ASTVisitor pv = new ASTVisitor() {
            @Override public int visit(IASTProblem p) {
                nodeProblems.add(p);
                return ASTVisitor.PROCESS_CONTINUE;
            }
        };
        pv.shouldVisitProblems = true;
        tu.accept(pv);
        for (IASTProblem p : nodeProblems) {
            System.out.printf("  [node]    %s%n", p.getMessage());
        }

        System.out.println("=== Preprocessor statements ===");
        for (IASTPreprocessorStatement s : tu.getAllPreprocessorStatements()) {
            if (s instanceof IASTPreprocessorIncludeStatement) {
                IASTPreprocessorIncludeStatement inc = (IASTPreprocessorIncludeStatement) s;
                System.out.printf("  #include %s%n",
                    inc.isSystemInclude() ? "<" + inc.getName() + ">" : "\"" + inc.getName() + "\"");
            } else {
                System.out.printf("  %s: %s%n", s.getClass().getSimpleName(), s.getRawSignature());
            }
        }

        System.out.println("=== Declarations ===");
        ASTVisitor dv = new ASTVisitor() {
            @Override public int visit(IASTDeclaration d) {
                System.out.printf("  [%s] %s%n",
                    d.getClass().getSimpleName(),
                    d.getRawSignature().replace("\n", "\\n"));
                return ASTVisitor.PROCESS_CONTINUE;
            }
        };
        dv.shouldVisitDeclarations = true;
        tu.accept(dv);
    }

    private static Path resolveDatabasePath(String[] args) {
        if (args.length >= 1) return Path.of(args[0]);
        String sys = System.getProperty("compile_commands.path");
        if (sys != null && !sys.isEmpty()) return Path.of(sys);
        String env = System.getenv("COMPILE_COMMANDS");
        if (env != null && !env.isEmpty()) return Path.of(env);
        return null;
    }

    private static int countDefines(CompilationDatabase.Entry e, Map<String, String> builtins) {
        IScannerInfo si = CompilationDatabaseLoader.toScannerInfo(e, builtins);
        return si.getDefinedSymbols().size();
    }

    // ---- inline demo data -----------------------------------------------------

    /**
     * Hard-coded minimal compile_commands.json entry pointing at a temp-file
     * source with classic features. Lets the demo run even without a real
     * compilation database on disk.
     */
    private static List<CompilationDatabase.Entry> sampleDatabase() {
        CompilationDatabase.Entry e = new CompilationDatabase.Entry();
        e.directory = System.getProperty("user.dir");
        try {
            Path tmp = Files.createTempFile("hello-sast-cdb-sample-", ".cpp");
            tmp.toFile().deleteOnExit();
            String src = String.join("\n",
                "#include <iostream>",
                "#include <vector>",
                "#include <string>",
                "",
                "namespace math {",
                "    constexpr double PI = 3.14159;",
                "    template<typename T> T square(T x) { return x * x; }",
                "}",
                "",
                "class Animal {",
                "public:",
                "    virtual void speak() = 0;",
                "};",
                "",
                "class Dog : public Animal {",
                "public:",
                "    void speak() override { std::cout << \"Woof!\" << std::endl; }",
                "};",
                "",
                "int main(int argc, char** argv) {",
                "    std::vector<std::string> args(argv, argv + argc);",
                "    Dog d;",
                "    d.speak();",
                "    return math::square(static_cast<int>(args.size())) + static_cast<int>(math::PI);",
                "}");
            Files.writeString(tmp, src);
            e.absoluteFile = tmp.toString();
        } catch (Exception ex) {
            throw new RuntimeException(ex);
        }
        List<String> argv = new ArrayList<>();
        argv.add("/usr/bin/clang++");
        argv.add("-std=c++17");
        argv.add("-I" + e.directory);
        argv.add("-DDEBUG=1");
        argv.add("-DNDEBUG");
        argv.add("-c");
        argv.add(e.absoluteFile);
        e.arguments = argv;
        return List.of(e);
    }
}
