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
package io.github.maijunsec.fathom.clang;

import java.nio.file.Path;
import java.util.List;

import com.google.gson.GsonBuilder;

import io.github.maijunsec.fathom.clang.ast.AstTranslationUnit;
import io.github.maijunsec.fathom.clang.sidecar.ClangRequest;

/**
 * Prints the intermediate AST the Clang sidecar produces — the compact
 * JSON tree that sits between libclang and the TAC.
 *
 * <p>This is the missing half of {@link DumpTac}: the TAC is the last
 * step of the pipeline, but the step before it (libclang &rarr; compact
 * JSON AST &rarr; TAC) was only ever visible inside the sidecar
 * process.</p>
 *
 * <pre>{@code
 *   DumpAst <file> [c|c++] [c11|c++17] [-I<dir> ...]
 * }</pre>
 */
public final class DumpAst {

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
        List<String> clangArgs = new java.util.ArrayList<>(List.of("-std=" + std));
        // The PyPI libclang ships no builtin headers, so the modeled
        // system headers go on the include path here as well.
        java.nio.file.Path modeled =
                io.github.maijunsec.fathom.clang.parse.ModeledHeaders.directory(std);
        if (modeled != null) {
            includes.add(modeled.toString());
            clangArgs.add("-nostdinc");
            clangArgs.add("-DFATHOM_MODELLED_SKIP_BOOL");
        }
        try (io.github.maijunsec.fathom.clang.sidecar.ClangSidecarPool pool =
                     io.github.maijunsec.fathom.clang.sidecar.ClangSidecarPool.start(1)) {
            AstTranslationUnit tu = pool.parse(new ClangRequest(
                    file.toAbsolutePath().toString(),
                    clangArgs,
                    java.util.Map.of(),
                    includes,
                    lang));
            System.out.println(new GsonBuilder()
                    .setPrettyPrinting()
                    .disableHtmlEscaping()
                    // The worker writes explicit nulls ("storage": null);
                    // Gson's default serializer drops null members, which
                    // would make the dump differ from what the sidecar
                    // actually sent. Keep them.
                    .serializeNulls()
                    .create()
                    .toJson(tu.toJson()));
        }
    }
}
