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
import java.util.Map;

import io.github.maijunsec.fathom.clang.ast.AstTranslationUnit;
import io.github.maijunsec.fathom.clang.sidecar.ClangRequest;
import io.github.maijunsec.fathom.clang.sidecar.ClangSidecarPool;
import io.github.maijunsec.fathom.clang.translate.ClangTranslator;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * The Clang TAC frontend: parse a source file with libclang and lower
 * it into the Fathom TAC IR.
 *
 * <p>This is the second TAC generation backend; the first one is the
 * Eclipse CDT backend in {@code fathom-tac}.  Both produce the same
 * {@link TacProgram}, so every downstream analysis works against either
 * one unchanged.</p>
 *
 * <pre>{@code
 *   try (ClangTACFrontend frontend = ClangTACFrontend.create(4)) {
 *       TacProgram program = frontend.build(
 *               ClangRequest.of("C:/src/a.c", "c").withArgs(List.of("-std=c11")));
 *   }
 * }</pre>
 */
public final class ClangTACFrontend implements AutoCloseable {

    private final ClangSidecarPool pool;

    private ClangTACFrontend(ClangSidecarPool pool) {
        this.pool = pool;
    }

    /**
     * Create a frontend backed by {@code parallelism} sidecar processes.
     *
     * @param parallelism number of libclang worker processes; values
     *                    below 1 are clamped to 1
     */
    public static ClangTACFrontend create(int parallelism) {
        return new ClangTACFrontend(ClangSidecarPool.start(parallelism));
    }

    /** Create a frontend on an existing pool (the pool is not closed). */
    public static ClangTACFrontend using(ClangSidecarPool pool) {
        return new ClangTACFrontend(pool);
    }

    /** Number of sidecar processes behind this frontend. */
    public int parallelism() {
        return pool.size();
    }

    /** Parse and lower one translation unit. */
    public TacProgram build(ClangRequest request) {
        return build(pool.parse(request));
    }

    /** Lower an already-parsed translation unit. */
    public TacProgram build(AstTranslationUnit tu) {
        return ClangTranslator.translate(tu);
    }

    /** Parse and lower one file with the given options. */
    public TacProgram buildFile(Path file, String language, List<String> args,
                                 Map<String, String> defines, List<String> includes) {
        ClangRequest request = new ClangRequest(
                file.toAbsolutePath().toString(), args, defines, includes, language);
        return build(request);
    }

    @Override
    public void close() {
        pool.close();
    }
}
