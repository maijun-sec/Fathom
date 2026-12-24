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
package io.github.maijunsec.fathom.tac;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.printer.TacPrinter;
import io.github.maijunsec.fathom.tac.text.TacTextWriter;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * Demo entry point: parse a C/C++ source file (or a snippet), lower it
 * to TAC IR, and print the result.
 *
 * <p>Run via {@code mvn -pl fathom-tac exec:java} or
 * {@code java -cp fathom-tac-1.0.0-SNAPSHOT-standalone.jar io.github.maijunsec.fathom.tac.TacDemo}.</p>
 */
public final class TacDemo {

    private TacDemo() {}

    public static void main(String[] args) throws Exception {
        String source;
        if (args.length == 0) {
            source = "int add(int a, int b) { return a + b; }\n"
                   + "int main() { return add(1, 2); }\n";
        } else {
            source = Files.readString(Path.of(args[0]));
        }

        TacProgram prog = translate(source);
        System.out.println("=== TAC IR ===");
        System.out.println(new TacPrinter().format(prog));

        if (args.length >= 2) {
            Path out = Path.of(args[1]);
            new TacTextWriter().write(prog, out);
            System.out.println("\nWritten " + out.toAbsolutePath());
        }

        System.out.println("\n=== Summary ===");
        System.out.println("Functions: " + prog.functions().size());
        System.out.println("Globals:   " + prog.globals().size());
        for (TacFunction fn : prog.functions()) {
            System.out.println("  fn " + fn.name() + ": "
                    + fn.blockCount() + " blocks, "
                    + fn.parameters().size() + " params");
        }
    }

    /** Parse {@code source} and lower to TAC. */
    public static TacProgram translate(String source) {
        IASTTranslationUnit tu = parse(source);
        return new TacBuilder().build(tu);
    }

    /**
     * Parse {@code source} using Eclipse CDT in an in-memory mode with no
     * real include paths.
     */
    public static IASTTranslationUnit parse(String source) {
        return parse(source, java.util.List.of());
    }

    /**
     * R28: standard macro pipeline moved to
     * {@link io.github.maijunsec.fathom.tac.preprocess.MacroAugmentedParser}, which uses
     * {@link io.github.maijunsec.fathom.tac.preprocess.CompilerBuiltinMacros} (gcc/clang/msvc
     * full coverage) + {@link io.github.maijunsec.fathom.tac.preprocess.MacroExpander}
     * (function-like + object-like from user source) +
     * {@link io.github.maijunsec.fathom.tac.preprocess.HeaderMacroExtractor} (recursive
     * header-directory scan). The pre-R28 hand-rolled map and source-augment
     * helper were removed; behaviour is a strict superset of the old.
     */

    /**
     * v1.1: parse with an explicit include-path list. When
     * {@code includePaths} is non-empty, switches to
     * {@link IncludeFileContentProvider#getSavedFilesProvider()}
     * so the CDT parser can actually read headers off the
     * filesystem. Used by the Juliet test driver to resolve
     * {@code std_testcase.h} and the helpers under
     * {@code testcasesupport/}.
     *
     * <p>Empty or null {@code includePaths} is the legacy code
     * path: the parser falls back to the empty-files provider
     * and #include directives resolve to nothing. Behaviour
     * is identical to {@link #parse(String)}.</p>
     *
     * <p>R28: switched to {@link io.github.maijunsec.fathom.tac.preprocess.MacroAugmentedParser}
     * which now handles the full macro pipeline: builtin defaults (gcc/clang/msvc
     * limits/stdint/etc.), object-like + function-like macros from user source,
     * and optional header-directory scanning. Backward-compatible: any
     * previously-resolved identifier stays resolved.</p>
     */
    public static IASTTranslationUnit parse(String source, java.util.List<String> includePaths) {
        io.github.maijunsec.fathom.tac.preprocess.MacroAugmentedParser.Builder b =
                io.github.maijunsec.fathom.tac.preprocess.MacroAugmentedParser.builder()
                        .withBuiltinDefaults()
                        .withObjectLikeFromSource(source)
                        .withFunctionLikeFromSource(source);
        if (includePaths != null) b.withIncludePaths(includePaths);
        return b.build().parse(source);
    }

    /** Print function list for debugging. */
    public static void listFunctions(TacProgram prog) {
        List<TacFunction> fns = prog.functions();
        for (TacFunction fn : fns) System.out.println(fn);
    }
}