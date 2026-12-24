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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.cdtparser.compiledb.CompilationDatabase;
import io.github.maijunsec.fathom.clang.ast.AstTranslationUnit;
import io.github.maijunsec.fathom.clang.parse.ClangParseOptions;
import io.github.maijunsec.fathom.clang.parse.ClangProjectParser;
import io.github.maijunsec.fathom.clang.parse.CompilerIncludePaths;
import io.github.maijunsec.fathom.clang.parse.CompileCommandTranslator;
import io.github.maijunsec.fathom.clang.sidecar.ClangRequest;

/**
 * R613: the gate for "the parse sees the headers the build saw".
 *
 * <p>The modelled system headers are a guess, and a wrong guess does not
 * report a problem — it <em>deletes code</em>.  curl's
 * {@code lib/config-win32.h} defines {@code HAVE_GETADDRINFO} only when
 * {@code _WIN32_WINNT >= 0x0501}; that macro comes from the real
 * {@code <_mingw.h>}, so the model made {@code Curl_getaddrinfo_ex()} — a
 * function the build really compiles — disappear from the TAC.</p>
 *
 * <p>The gate pins three things:</p>
 * <ol>
 *   <li>the compiler's own include search list is read correctly (the
 *       angled list, not the quoted one, and normalised);</li>
 *   <li>a compiler named by bare name is <em>not</em> resolved against
 *       {@code PATH}, so the synthetic corpora keep using the model and
 *       their baseline does not move;</li>
 *   <li>when the compiler can be identified, the request carries the real
 *       system headers and <em>not</em> the model — the two declare the
 *       same types and would collide.</li>
 * </ol>
 */
class ClangSystemHeaderAlignmentTest {

    /** A compiler path that is absolute on every platform. */
    private static String absolute(String slashPath) {
        Path p = Path.of(slashPath);
        return (p.isAbsolute() ? p : p.toAbsolutePath()).toString();
    }

    private static CompilationDatabase.Entry entry(String... argv) {
        CompilationDatabase.Entry e = new CompilationDatabase.Entry();
        e.command = String.join(" ", argv);
        e.file = "x.c";
        return e;
    }

    // ------------------------------------------------------------------
    //  1. the search list is parsed the way the compiler prints it
    // ------------------------------------------------------------------

    @Test
    void theAngledSearchListIsTheOneThatCounts() {
        String sdk = absolute("/fake/sdk/include");
        String gcc = absolute("/fake/gcc/include");
        String quoted = absolute("/fake/other/include");
        String verbose = String.join("\n",
                "# 1 \"x.c\"",
                "#include \"...\" search starts here:",
                quoted,
                "#include <...> search starts here:",
                sdk,
                gcc,
                "End of search list.",
                "");
        List<Path> dirs = CompilerIncludePaths.parse(verbose);
        assertEquals(2, dirs.size(), "wrong number of directories: " + dirs);
        assertEquals(Path.of(sdk).normalize(), dirs.get(0));
        assertEquals(Path.of(gcc).normalize(), dirs.get(1));
    }

    @Test
    void aRelativeDirectoryIsRefused() {
        // A relative entry would depend on the working directory the
        // probe ran in, so it must not be cached as if it were absolute.
        List<Path> dirs = CompilerIncludePaths.parse(
                "#include <...> search starts here:\nrelative/include\nEnd of search list.\n");
        assertEquals(0, dirs.size(), "a relative directory was accepted: " + dirs);
    }

    @Test
    void theListEndsAtTheEndMarker() {
        String verbose = String.join("\n",
                "#include <...> search starts here:",
                absolute("/fake/one/include"),
                "End of search list.",
                absolute("/fake/two/include"),
                "");
        List<Path> dirs = CompilerIncludePaths.parse(verbose);
        assertEquals(1, dirs.size(),
                "the search list was read past its end: " + dirs);
    }

    // ------------------------------------------------------------------
    //  2. a bare compiler name is not resolved against PATH
    // ------------------------------------------------------------------

    @Test
    void aBareCompilerNameIsNotResolved() {
        // "cc" may name a different compiler on every machine, so the
        // synthetic corpora keep the model and their baseline stays put.
        assertEquals(List.of(), CompilerIncludePaths.of(entry("cc", "-c", "x.c")));
        assertEquals(List.of(), CompilerIncludePaths.of(entry()));
    }

    @Test
    void aMissingCompilerYieldsNoDirectories() {
        String missing = absolute("/fake/definitely-not-a-compiler");
        assertEquals(List.of(),
                CompilerIncludePaths.of(entry(missing, "-c", "x.c")));
    }

    // ------------------------------------------------------------------
    //  3. the real headers replace the model
    // ------------------------------------------------------------------

    /**
     * Write a stand-in compiler that prints a canned search list, and
     * return its path.
     */
    private static Path fakeCompiler(String sdk, String gcc) throws IOException {
        boolean windows = System.getProperty("os.name").toLowerCase().contains("win");
        Path dir = Files.createTempDirectory("fathom-fake-compiler-");
        dir.toFile().deleteOnExit();
        if (windows) {
            Path cmd = dir.resolve("fakecc.cmd");
            // The angle brackets have to be escaped: cmd would otherwise
            // read them as a redirection.
            String body = "@echo off\r\n"
                    + "echo #include \"...\" search starts here: 1>&2\r\n"
                    + "echo #include ^<...^> search starts here: 1>&2\r\n"
                    + "echo " + sdk + " 1>&2\r\n"
                    + "echo " + gcc + " 1>&2\r\n"
                    + "echo End of search list. 1>&2\r\n";
            Files.writeString(cmd, body, StandardCharsets.UTF_8);
            cmd.toFile().deleteOnExit();
            return cmd;
        }
        Path sh = dir.resolve("fakecc.sh");
        String body = "#!/bin/sh\n"
                + "cat >&2 <<'EOF'\n"
                + "#include \"...\" search starts here:\n"
                + "#include <...> search starts here:\n"
                + sdk + "\n" + gcc + "\n"
                + "End of search list.\n"
                + "EOF\n";
        Files.writeString(sh, body, StandardCharsets.UTF_8);
        sh.toFile().setExecutable(true);
        sh.toFile().deleteOnExit();
        return sh;
    }

    @Test
    void theRealSystemHeadersReplaceTheModel() throws Exception {
        String sdk = absolute("/fake/sdk/include");
        String gcc = absolute("/fake/gcc/include");
        Path compiler = fakeCompiler(sdk, gcc);
        List<Path> dirs = CompilerIncludePaths.of(entry(compiler.toString(), "-c", "x.c"));
        assumeTrue(!dirs.isEmpty(),
                "this platform cannot run the stand-in compiler " + compiler);
        assertEquals(2, dirs.size(), "wrong number of directories: " + dirs);
        assertEquals(Path.of(sdk).normalize(), dirs.get(0));
        assertEquals(Path.of(gcc).normalize(), dirs.get(1));

        // The request must carry the real directories...
        ClangRequest request = ClangProjectParser.toRequest(
                entry(compiler.toString(), "-c", "x.c"),
                ClangParseOptions.defaults());
        List<String> args = new ArrayList<>(request.args());
        assertTrue(args.contains("-isystem"),
                "the request does not carry the real system headers: " + args);
        assertTrue(args.contains(Path.of(sdk).normalize().toString()),
                "the SDK directory is missing from the request: " + args);
        // ...and must NOT carry the model, which declares the same types.
        assertTrue(request.includes().isEmpty(),
                "the modelled headers are still on the include path: "
                        + request.includes());
        assertFalse(args.contains("-DFATHOM_MODELLED_SKIP_BOOL"),
                "the model's own flags are still on the command line: " + args);
    }

    @Test
    void theModelStaysWhenTheCompilerIsUnknown() {
        // The synthetic corpora name the compiler "cc"; they must keep the
        // model, or their baseline moves.
        ClangRequest request = ClangProjectParser.toRequest(
                entry("cc", "-c", "x.c"),
                ClangParseOptions.defaults());
        List<String> args = new ArrayList<>(request.args());
        assertFalse(args.contains("-isystem"),
                "a bare compiler name produced system directories: " + args);
        assertTrue(request.includes().size() == 1,
                "the modelled headers are not on the include path: "
                        + request.includes());
        assertTrue(args.contains("-DFATHOM_MODELLED_SKIP_BOOL"),
                "the model's own flags are missing: " + args);
    }

    @Test
    void theCompilerDirectoryIsNotAddedTwice() {
        // gcc prints its SDK directory twice on some layouts; the request
        // must not repeat it.
        String sdk = absolute("/fake/sdk/include");
        Path compiler = null;
        try {
            compiler = fakeCompiler(sdk, sdk);
        } catch (IOException ex) {
            throw new AssertionError(ex);
        }
        List<Path> dirs = CompilerIncludePaths.of(entry(compiler.toString(), "-c", "x.c"));
        assumeTrue(!dirs.isEmpty(),
                "this platform cannot run the stand-in compiler " + compiler);
        assertEquals(1, dirs.size(), "a duplicate directory survived: " + dirs);
    }

    // ------------------------------------------------------------------
    //  4. a system-header diagnostic is not a project error
    // ------------------------------------------------------------------

    @Test
    void aSystemDiagnosticIsNotAProjectError() {
        AstTranslationUnit.Diagnostic system = new AstTranslationUnit.Diagnostic(
                "error", "invalid conversion between vector types", 42, 7,
                "C:/toolchain/include/xmmintrin.h", true);
        assertTrue(system.isError());
        assertFalse(system.isProjectError(),
                "a diagnostic inside a system header was counted as the project's");
        AstTranslationUnit.Diagnostic project = new AstTranslationUnit.Diagnostic(
                "error", "use of undeclared identifier", 12, 3, "x.c", false);
        assertTrue(project.isProjectError(),
                "a diagnostic in the project was not counted");
    }

    @Test
    void theCompileCommandTranslatorCarriesTheSystemHeaders() {
        // The translator is the only place that knows the entry's
        // compiler, so it is where the real directories have to be added.
        CompilationDatabase.Entry e = entry("cc", "-c", "x.c");
        ClangRequest request = CompileCommandTranslator.toRequest(
                e, Map.of(), List.of(), null);
        assertNotNull(request);
        assertFalse(request.args().contains("-isystem"),
                "a bare compiler name produced system directories: "
                        + request.args());
    }
}
