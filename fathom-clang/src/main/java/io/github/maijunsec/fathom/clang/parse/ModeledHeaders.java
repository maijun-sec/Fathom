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
package io.github.maijunsec.fathom.clang.parse;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The modeled system headers, as an include directory for libclang.
 *
 * <p>The PyPI {@code libclang} package ships the shared library but
 * <em>not</em> the compiler's builtin headers, so {@code #include
 * <stdio.h>} cannot be resolved on a machine without a real libc.  The
 * project already bundles a model of the system headers for the CDT
 * backend ({@code modeled_system_headers.h}); this class turns that model
 * into a directory of header files so that libclang resolves the
 * includes against it.</p>
 *
 * <p>The model is a single file with one guard macro, so writing the
 * same content under every header name is safe: the first include pulls
 * the whole model in, and every later one is skipped by the guard.</p>
 *
 * <p>The model is a <em>fallback</em>.  When the compile database names a
 * compiler by absolute path, the backend asks that compiler for its own
 * include search list ({@link CompilerIncludePaths}) and uses those
 * directories instead: the build's real headers are what the build saw, and
 * a model that disagrees with them deletes code rather than reporting a
 * problem.  The model and the real headers must never be on the path at the
 * same time — they declare the same types.</p>
 */
public final class ModeledHeaders {

    private ModeledHeaders() {}

    /**
     * The header names the model covers.
     *
     * <p>R618: the list used to hold only the C header names, so a C++
     * translation unit that included a standard header — which is nearly
     * every real C++ file — could not be parsed at all: libclang
     * reported a fatal "file not found" and the whole unit was dropped.
     * The modelled header file already carries the C++ standard library
     * (behind its {@code __cplusplus} guard), so the fix is to spell the
     * C++ header names here as well.</p>
     */
    private static final List<String> NAMES = List.of(
            "assert.h", "complex.h", "ctype.h", "dirent.h", "errno.h", "fcntl.h",
            "float.h", "fenv.h", "inttypes.h", "io.h", "iso646.h", "limits.h",
            "locale.h", "math.h", "pthread.h", "setjmp.h", "signal.h",
            "stdalign.h", "stdarg.h", "stdbool.h", "stddef.h", "stdint.h",
            "stdio.h", "stdlib.h", "stdnoreturn.h", "string.h", "sys/stat.h",
            "sys/types.h", "sys/time.h", "time.h", "uchar.h", "unistd.h",
            "wchar.h", "wctype.h", "windows.h",
            // C11
            "stdatomic.h", "threads.h",
            // C++ standard library
            "algorithm", "any", "array", "atomic", "barrier", "bit", "bitset",
            "charconv", "chrono", "codecvt", "compare", "concepts",
            "condition_variable", "coroutine", "deque", "exception",
            "execution", "expected", "filesystem", "format", "forward_list",
            "fstream", "functional", "future", "initializer_list", "iomanip",
            "ios", "iosfwd", "iostream", "istream", "iterator", "latch",
            "limits", "list", "locale", "map", "memory", "memory_resource",
            "mutex", "new", "numbers", "numeric", "optional", "ostream",
            "print", "queue", "random", "ranges", "ratio", "regex",
            "scoped_allocator", "semaphore", "set", "shared_mutex",
            "source_location", "span", "sstream", "stack", "stacktrace",
            "stdexcept", "stop_token", "streambuf", "string", "string_view",
            "syncstream", "system_error", "thread", "tuple", "type_traits",
            "typeindex", "typeinfo", "unordered_map", "unordered_set",
            "utility", "valarray", "variant", "vector", "version",
            // C++ wrappers of the C library
            "cassert", "cctype", "cerrno", "cfloat", "cinttypes", "climits",
            "clocale", "cmath", "csetjmp", "csignal", "cstdarg", "cstddef",
            "cstdint", "cstdio", "cstdlib", "cstring", "ctime", "cuchar",
            "cwchar", "cwctype");

    /** Cache: language-standard key -> directory. */
    private static final Map<String, Path> CACHE = new ConcurrentHashMap<>();

    /**
     * The include directory that holds the modeled headers.
     *
     * @param languageStandard informational only — the model covers both
     *                        C and C++ through {@code __cplusplus} gates
     * @return the directory, or {@code null} when the model is not on
     *         the classpath
     */
    public static Path directory(String languageStandard) {
        String key = (languageStandard == null || languageStandard.isEmpty())
                ? "default" : languageStandard;
        return CACHE.computeIfAbsent(key, k -> materialize());
    }

    private static Path materialize() {
        String body;
        try {
            body = io.github.maijunsec.fathom.cdtparser.project.SystemHeadersModel.generate(null);
        } catch (RuntimeException ex) {
            return null;
        }
        try {
            Path dir = Files.createTempDirectory("fathom-clang-modeled-headers-");
            dir.toFile().deleteOnExit();
            for (String name : NAMES) {
                Path file = dir.resolve(name);
                // The nested directories of "sys/stat.h" have to exist.
                Path parent = file.getParent();
                if (parent != null) {
                    Files.createDirectories(parent);
                }
                Files.writeString(file, body, StandardCharsets.UTF_8);
                file.toFile().deleteOnExit();
            }
            // R612: <_mingw.h> is a MinGW-internal header.  A project built
            // with MinGW includes it directly (curl's curl_setup.h does), and
            // the model has to answer that include — otherwise every such
            // translation unit reports a fatal "file not found".
            //
            // It gets its own body (not the shared model) because it must
            // only define the MinGW version macros and nothing else: the
            // version numbers decide which branch of the project source is
            // compiled, so they have to match the toolchain's.
            Path mingw = dir.resolve("_mingw.h");
            Files.writeString(mingw, MINGW_MODEL, StandardCharsets.UTF_8);
            mingw.toFile().deleteOnExit();
            return dir.toAbsolutePath().normalize();
        } catch (IOException ex) {
            throw new UncheckedIOException(
                    "Failed to materialize the modeled system headers", ex);
        }
    }

    /**
     * The model of MinGW's {@code <_mingw.h>}: only the version macros.
     * The values are the ones MinGW-w64 reports (3.11).
     */
    private static final String MINGW_MODEL =
            "/* Model of MinGW's internal <_mingw.h>.\n"
            + " * Only the version macros are modelled; the real header pulls in\n"
            + " * the whole toolchain runtime, which the analyzer does not need.\n"
            + " * The values are MinGW-w64's, because a project uses them to\n"
            + " * choose a branch of its own source. */\n"
            + "#ifndef FATHOM_MODELLED_MINGW_H\n"
            + "#define FATHOM_MODELLED_MINGW_H\n"
            + "#define __MINGW32_MAJOR_VERSION 3\n"
            + "#define __MINGW32_MINOR_VERSION 11\n"
            + "#define __MINGW64_MAJOR_VERSION 3\n"
            + "#define __MINGW64_MINOR_VERSION 11\n"
            + "#endif\n";
}
