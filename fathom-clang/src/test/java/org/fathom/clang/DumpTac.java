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
package org.fathom.clang;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.fathom.clang.sidecar.ClangRequest;
import org.fathom.tac.ir.TacProgram;
import org.fathom.tac.printer.TacPrinter;

/**
 * Prints the TAC of a source file — used for manual inspection.
 *
 * <pre>{@code
 *   DumpTac <file> [c|c++] [c11|c++17] [-I<dir> ...]
 * }</pre>
 */
public final class DumpTac {
    public static void main(String[] args) throws Exception {
        Path file = Path.of(args[0]);
        String lang = args.length > 1 ? args[1] : "c";
        String std = args.length > 2 ? args[2] : "c11";
        List<String> includes = new java.util.ArrayList<>();
        for (int i = 3; i < args.length; i++) {
            if (args[i].startsWith("-I")) {
                includes.add(args[i].substring(2));
            }
        }
        List<String> args2 = new java.util.ArrayList<>(List.of("-std=" + std));
        // The PyPI libclang ships no builtin headers, so the modeled
        // system headers go on the include path here as well.
        java.nio.file.Path modeled =
                org.fathom.clang.parse.ModeledHeaders.directory(std);
        if (modeled != null) {
            includes.add(modeled.toString());
            args2.add("-nostdinc");
            args2.add("-DFATHOM_MODELLED_SKIP_BOOL");
        }
        try (org.fathom.clang.sidecar.ClangSidecarPool pool =
                     org.fathom.clang.sidecar.ClangSidecarPool.start(1)) {
            org.fathom.clang.ast.AstTranslationUnit tu =
                    pool.parse(new ClangRequest(
                            file.toAbsolutePath().toString(),
                            args2,
                            java.util.Map.of(),
                            includes,
                            lang));
            System.out.println("// decls=" + tu.declarations().size()
                    + " diags=" + tu.diagnostics().size());
            for (org.fathom.clang.ast.AstTranslationUnit.Diagnostic d : tu.diagnostics()) {
                System.out.println("// diag " + d);
            }
            TacProgram program = org.fathom.clang.translate.ClangTranslator.translate(tu);
            System.out.println(new TacPrinter().format(program));
        }
    }
}
