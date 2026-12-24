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

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

import io.github.maijunsec.fathom.cdtparser.compiledb.CompilationDatabase;

/**
 * R613: the system include directories of a compile-database entry's
 * compiler.
 *
 * <h3>Why this matters</h3>
 *
 * <p>The Clang backend has to see the same program the build saw.  The
 * <em>macros</em> of that program are covered by {@link TargetTriples}; the
 * <em>headers</em> of that program are what this class provides.</p>
 *
 * <p>Without them the backend falls back on the modelled system headers
 * ({@link ModeledHeaders}), and a model is a guess.  The guess goes wrong
 * in ways that silently delete code:</p>
 *
 * <ul>
 *   <li>curl's {@code lib/config-win32.h} defines {@code HAVE_GETADDRINFO}
 *       only when {@code _WIN32_WINNT >= 0x0501}.  {@code _WIN32_WINNT} is
 *       defined by the <em>real</em> {@code <_mingw.h>}, not by the model,
 *       so the model made the whole {@code Curl_getaddrinfo_ex()} function
 *       disappear from the TAC — a function the build really compiles.</li>
 *   <li>{@code <winsock2.h>} was not in the model at all, so every curl
 *       translation unit ended with a fatal "file not found", which
 *       truncates the rest of the header that included it.</li>
 * </ul>
 *
 * <p>Both are the same defect: the modelled environment is not the build's
 * environment, and the difference is expressed as <em>missing code</em>
 * rather than as a diagnostic.</p>
 *
 * <h3>How the directories are obtained</h3>
 *
 * <p>{@code <cc> -E -Wp,-v -x c <empty.c>} prints the compiler's own
 * include search list on stderr.  That list is what the build actually
 * uses, so passing it to libclang reproduces the build's header
 * environment exactly.</p>
 *
 * <p>Only an <em>absolute</em> compiler path is queried, for the same
 * reason as in {@link TargetTriples}: a bare name such as {@code cc} is
 * resolved against {@code PATH}, which may name a different compiler than
 * the one the database was produced with.  When no compiler can be
 * identified the modelled headers stay in place, which keeps the synthetic
 * corpora (Juliet) byte-for-byte unchanged.</p>
 */
public final class CompilerIncludePaths {

    private CompilerIncludePaths() {}

    /** Cache of the probe result, keyed by the compiler's absolute path. */
    private static final Map<String, List<Path>> CACHE = new ConcurrentHashMap<>();

    /**
     * The system include directories of the entry's compiler.
     *
     * @return the directories in the compiler's own order, or an empty list
     *         when the compiler cannot be identified or does not answer
     */
    public static List<Path> of(CompilationDatabase.Entry entry) {
        if (entry == null) {
            return List.of();
        }
        String compiler = TargetTriples.compilerOf(entry);
        if (compiler == null || compiler.isBlank()) {
            return List.of();
        }
        Path path;
        try {
            path = Path.of(compiler);
        } catch (RuntimeException ex) {
            return List.of();
        }
        // Only an absolute path identifies one specific compiler.
        if (!path.isAbsolute() || !Files.isRegularFile(path)) {
            return List.of();
        }
        return CACHE.computeIfAbsent(path.toString(), CompilerIncludePaths::probe);
    }

    /**
     * Run the compiler and read its include search list.
     *
     * @param compiler absolute path of the compiler
     * @return the directories, never {@code null}
     */
    static List<Path> probe(String compiler) {
        Path probeFile = null;
        try {
            probeFile = Files.createTempFile("fathom-include-probe-", ".c");
            Files.writeString(probeFile, "");
            ProcessBuilder pb = new ProcessBuilder(
                    compiler, "-E", "-Wp,-v", "-x", "c", probeFile.toString());
            pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
            pb.redirectError(ProcessBuilder.Redirect.PIPE);
            Process p = pb.start();
            StringBuilder err = new StringBuilder();
            try (BufferedReader r = new BufferedReader(
                    new InputStreamReader(p.getErrorStream(), StandardCharsets.UTF_8))) {
                String line;
                while (err.length() < 200_000 && (line = r.readLine()) != null) {
                    err.append(line).append('\n');
                }
            }
            if (!p.waitFor(30, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return List.of();
            }
            return parse(err.toString());
        } catch (Exception ex) {
            return List.of();
        } finally {
            if (probeFile != null) {
                try {
                    Files.deleteIfExists(probeFile);
                } catch (Exception ignored) {
                    // A leftover temp file is not worth failing over.
                }
            }
        }
    }

    /**
     * Extract the {@code #include <...>} search list from the compiler's
     * verbose output.
     *
     * <p>The output has two lists — one for quoted includes and one for
     * angled ones — and only the angled one corresponds to the standard
     * system directories:</p>
     *
     * <pre>
     * #include "..." search starts here:
     * #include &lt;...&gt; search starts here:
     *  C:/mingw64/include
     *  C:/mingw64/lib/gcc/.../include
     * End of search list.
     * </pre>
     */
    public static List<Path> parse(String verboseOutput) {
        Set<Path> dirs = new LinkedHashSet<>();
        boolean inAngledList = false;
        for (String raw : verboseOutput.split("\r?\n")) {
            String line = raw.trim();
            if (line.startsWith("#include <...> search starts here:")) {
                inAngledList = true;
                continue;
            }
            if (line.startsWith("#include \"...\" search starts here:")) {
                inAngledList = false;
                continue;
            }
            if (line.startsWith("End of search list.")) {
                inAngledList = false;
                continue;
            }
            if (!inAngledList || line.isEmpty()) {
                continue;
            }
            Path dir = toPath(line);
            if (dir != null) {
                dirs.add(dir);
            }
        }
        return new ArrayList<>(dirs);
    }

    /** Normalise one search-list entry, or return {@code null}. */
    private static Path toPath(String entry) {
        try {
            Path p = Path.of(entry);
            if (!p.isAbsolute()) {
                // A relative entry would depend on the working directory
                // the probe ran in; refusing it keeps the cache honest.
                return null;
            }
            return p.normalize();
        } catch (RuntimeException ex) {
            return null;
        }
    }
}
