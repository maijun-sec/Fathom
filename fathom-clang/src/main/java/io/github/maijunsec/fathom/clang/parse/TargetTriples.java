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
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

import io.github.maijunsec.fathom.cdtparser.compiledb.CompilationDatabase;

/**
 * R612: derives the Clang <em>target triple</em> of a compile-database
 * entry.
 *
 * <h3>Why this matters</h3>
 *
 * <p>libclang always predefines the macros of the <em>host</em> target it
 * was built for. On a Windows host that is the MSVC target, so a project
 * that was built with a different compiler sees a different program than
 * the one the compiler actually sees. The difference is not cosmetic —
 * it changes which branches of the source exist:</p>
 *
 * <table>
 *   <caption>MinGW-w64 gcc 15 vs. the default (MSVC) libclang target</caption>
 *   <tr><th>macro</th><th>MinGW gcc</th><th>libclang default</th></tr>
 *   <tr><td>{@code __MINGW32__} / {@code __MINGW64__}</td><td>defined</td><td><b>not defined</b></td></tr>
 *   <tr><td>{@code __STDC__}</td><td>defined</td><td><b>not defined</b></td></tr>
 *   <tr><td>{@code _MSC_VER}</td><td>not defined</td><td><b>defined</b></td></tr>
 *   <tr><td>{@code __GNUC__}</td><td>defined</td><td>not defined</td></tr>
 * </table>
 *
 * <p>zlib is a concrete example: {@code gzlib.c} guards its
 * Windows-specific code with</p>
 *
 * <pre>
 * #if defined(_WIN32) &amp;&amp; !defined(__BORLANDC__) &amp;&amp; !defined(__MINGW32__)
 * #  include &lt;io.h&gt;
 * #endif
 * </pre>
 *
 * <p>With the default target the condition is <em>true</em> (the project
 * was built with MinGW, so {@code __MINGW32__} must be defined), the
 * {@code <io.h>} include is not in the model, and the parse reports a
 * fatal error.</p>
 *
 * <h3>How the triple is obtained</h3>
 *
 * <ol>
 *   <li>If the entry's own command line already carries
 *       {@code -target} / {@code --target}, that one is kept as-is.</li>
 *   <li>Otherwise the compiler named by {@code argv[0]} is asked:
 *       {@code <cc> -dumpmachine} prints the triple it was built for.
 *       The answer is normalised into the spelling Clang expects.</li>
 * </ol>
 *
 * <p>Only an <em>absolute</em> compiler path is queried: a bare name
 * such as {@code cc} is resolved against {@code PATH}, which may point at
 * a different compiler than the one the database was produced with. A
 * database that names the compiler by bare name therefore keeps the host
 * default, which is the conservative choice.</p>
 */
public final class TargetTriples {

    private TargetTriples() {}

    /** Cache of {@code <compiler> -dumpmachine} answers, keyed by path. */
    private static final Map<String, String> DUMPMACHINE_CACHE =
            new ConcurrentHashMap<>();

    /**
     * The Clang target triple for a compile-database entry, or {@code null}
     * when nothing can be determined.
     */
    public static String infer(CompilationDatabase.Entry entry) {
        if (entry == null) {
            return null;
        }
        String compiler = compilerOf(entry);
        if (compiler == null || compiler.isBlank()) {
            return null;
        }
        Path path;
        try {
            path = Path.of(compiler);
        } catch (RuntimeException ex) {
            return null;
        }
        // Only an absolute path identifies one specific compiler.
        if (!path.isAbsolute() || !Files.isRegularFile(path)) {
            return null;
        }
        return toClangTriple(dumpmachine(path.toString()));
    }

    /**
     * The compiler that produced the entry, or {@code null}.
     *
     * <p>The compile database's {@code compiler} extension field wins
     * over {@code argv[0]}.  The capture tool writes that field when it
     * translates a build's commands into clang commands, and the
     * translation replaces the compiler with clang &mdash; so
     * {@code argv[0]} alone would name clang and the original target
     * would be lost.</p>
     */
    static String compilerOf(CompilationDatabase.Entry entry) {
        if (entry == null) {
            return null;
        }
        if (entry.compiler != null && !entry.compiler.isBlank()) {
            return entry.compiler.trim();
        }
        List<String> raw = CompileCommandTranslator.rawArguments(entry);
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        String first = raw.get(0);
        if (first == null || first.isBlank() || first.startsWith("-")) {
            return null;
        }
        return first;
    }

    /**
     * True when the string looks like a Clang target triple.
     *
     * <p>This guard matters: libclang fails to load a translation unit at
     * all when it is given a malformed {@code -target}, which would turn
     * a typo into "every file in the project has no functions".</p>
     */
    public static boolean isValidTriple(String triple) {
        if (triple == null || triple.isBlank()) {
            return false;
        }
        String t = triple.trim();
        if (t.contains(" ") || t.contains("\t") || t.contains("\n")) {
            return false;
        }
        // arch-vendor-os[-environment]: at least two dash-separated parts.
        String[] parts = t.split("-");
        if (parts.length < 2) {
            return false;
        }
        for (String part : parts) {
            if (part.isEmpty()) {
                return false;
            }
            for (int i = 0; i < part.length(); i++) {
                char c = part.charAt(i);
                boolean ok = Character.isLetterOrDigit(c) || c == '_' || c == '.';
                if (!ok) {
                    return false;
                }
            }
        }
        return true;
    }

    /**
     * The triple to use, or an exception when the caller supplied an
     * unusable one.
     */
    public static String requireValidTriple(String triple) {
        if (!isValidTriple(triple)) {
            throw new IllegalArgumentException(
                    "not a Clang target triple: '" + triple
                            + "' (expected something like x86_64-unknown-linux-gnu)");
        }
        return triple.trim();
    }

    /**
     * Normalise a GCC-style machine triple into the spelling Clang
     * expects, or return {@code null} when the platform is not recognised.
     *
     * <p>The mapping is deliberately conservative: an unrecognised
     * platform yields {@code null} (the host default is kept) rather
     * than a guessed triple, because a wrong triple silently changes
     * which branches of the source exist.</p>
     */
    public static String toClangTriple(String machine) {
        if (machine == null || machine.isBlank()) {
            return null;
        }
        String m = machine.trim().toLowerCase(Locale.ROOT);
        int dash = m.indexOf('-');
        if (dash <= 0) {
            return null;
        }
        String arch = m.substring(0, dash);
        if (m.contains("mingw") || m.contains("msys") || m.contains("cygwin")) {
            // GCC's MinGW targets are x86_64-w64-mingw32 & friends; Clang
            // spells the same platform x86_64-w64-windows-gnu.
            return arch + "-w64-windows-gnu";
        }
        if (m.contains("darwin")) {
            return arch + "-apple-darwin";
        }
        if (m.contains("linux")) {
            return arch + "-unknown-linux-gnu";
        }
        if (m.contains("freebsd")) {
            return arch + "-unknown-freebsd";
        }
        if (m.contains("windows-msvc")) {
            return m;
        }
        return null;
    }

    /**
     * Ask a compiler for its machine triple. The answer is cached, and a
     * compiler that cannot be run yields {@code null} rather than an
     * exception.
     */
    static String dumpmachine(String compiler) {
        String cached = DUMPMACHINE_CACHE.get(compiler);
        if (cached != null) {
            return cached.isEmpty() ? null : cached;
        }
        String answer = "";
        try {
            ProcessBuilder pb = new ProcessBuilder(compiler, "-dumpmachine");
            pb.redirectErrorStream(true);
            Process p = pb.start();
            StringBuilder out = new StringBuilder();
            try (BufferedReader r = new BufferedReader(
                    new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) {
                    if (out.length() > 0) out.append(' ');
                    out.append(line.trim());
                }
            }
            if (p.waitFor(10, TimeUnit.SECONDS)) {
                answer = out.toString().trim();
            } else {
                p.destroyForcibly();
            }
        } catch (Exception ex) {
            answer = "";
        }
        DUMPMACHINE_CACHE.put(compiler, answer);
        return answer.isEmpty() ? null : answer;
    }
}
