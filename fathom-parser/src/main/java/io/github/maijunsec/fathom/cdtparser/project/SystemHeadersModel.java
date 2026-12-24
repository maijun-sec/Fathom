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
package io.github.maijunsec.fathom.cdtparser.project;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory generator and on-disk materializer for the modeled-system-headers
 * file shipped as a classpath resource.
 *
 * <p>The modeled headers cover the C / C++ standard library, POSIX / Linux
 * primitives and a small Win32 subset. The goal is <em>just enough
 * declarations</em> for the parser to produce a clean AST when real headers
 * are missing &mdash; not a complete reimplementation of libc / libc++.</p>
 *
 * <p>The full content is bundled as a single classpath resource
 * {@code /io/github/maijunsec/fathom/cdtparser/project/modeled_system_headers.h}. It is read
 * once per JVM and materialised to a temp file the first time
 * {@link #materialize(String)} is called for a given language standard. The
 * path is then cached so subsequent calls are O(1).</p>
 *
 * <h2>How callers use it</h2>
 * <pre>{@code
 *   Path headersFile = SystemHeadersModel.materialize("c++17");
 *   ExtendedScannerInfo info = new ExtendedScannerInfo(
 *       defines,
 *       includePaths,           // user-discovered -I dirs
 *       new String[]{ headersFile.toString() },  // forced include
 *       new String[0],          // macroFiles
 *       new String[0]);         // localIncludePaths
 * }</pre>
 *
 * <p>See <code>cdt-parser-demo/docs/project-parser-design.md</code> §3.1 for
 * the design rationale.</p>
 */
public final class SystemHeadersModel {

    private SystemHeadersModel() {}

    /** Classpath location of the bundled modeled headers file. */
    public static final String RESOURCE_PATH =
            "/io/github/maijunsec/fathom/cdtparser/project/modeled_system_headers.h";

    /** Cache: language-standard key —?temp-file path. */
    private static final Map<String, Path> MATERIALIZED_CACHE = new ConcurrentHashMap<>();

    /** Default language standard when callers don't pick one. Matches BuiltinMacros. */
    public static final String DEFAULT_LANGUAGE_STANDARD = "c++17";

    /**
     * Returns the full modeled-headers content as a String.
     *
     * <p>The result is the same for every invocation &mdash; the underlying
     * resource is immutable. Callers that need a {@link Path} should use
     * {@link #materialize(String)} instead, which writes the content to a
     * temp file that CDT's filesystem-backed include provider can read.</p>
     *
     * @param languageStandard informational only; the bundled model is
     *                          language-standard-agnostic (it covers both
     *                          C and C++ via {@code __cplusplus} gates).
     *                          Pass {@code null} for the default.
     * @return the modeled headers file content
     */
    public static String generate(String languageStandard) {
        try (InputStream in = SystemHeadersModel.class.getResourceAsStream(RESOURCE_PATH)) {
            if (in == null) {
                throw new IllegalStateException(
                    "Modeled system headers resource not found on classpath: "
                        + RESOURCE_PATH
                        + ". Did you forget to put it under src/main/resources/?");
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException ex) {
            throw new UncheckedIOException(
                "Failed to read modeled system headers from " + RESOURCE_PATH, ex);
        }
    }

    /**
     * Materialise the modeled headers into a temporary file and return its
     * absolute path. The file is created on the first call for a given
     * language standard and reused on subsequent calls (cached).
     *
     * <p>The file is registered for deletion on JVM exit; callers do not need
     * to clean it up.</p>
     *
     * @param languageStandard cache key (use {@code null} or empty string
     *                          for the default).
     * @return absolute path to the on-disk modeled-headers file
     */
    public static Path materialize(String languageStandard) throws IOException {
        String key = (languageStandard == null || languageStandard.isEmpty())
            ? DEFAULT_LANGUAGE_STANDARD
            : languageStandard;
        return MATERIALIZED_CACHE.computeIfAbsent(key, SystemHeadersModel::writeToTemp);
    }

    /**
     * Invalidate the cache. Useful in tests or when language-standard has
     * changed at runtime (e.g. mid-session CLI flag change).
     */
    public static void clearCache() {
        // Note: we deliberately do NOT delete the cached files —?they're
        // registered for JVM-exit cleanup, and deleting mid-session could
        // race with CDT still reading them.
        MATERIALIZED_CACHE.clear();
    }

    /** Bytes of the modeled-headers file (useful for tests / diagnostics). */
    public static int sizeBytes(String languageStandard) {
        return generate(languageStandard).getBytes(StandardCharsets.UTF_8).length;
    }

    // --- internals ----------------------------------------------------------

    private static Path writeToTemp(String key) {
        try {
            String body = generate(key);
            Path dir = Files.createTempDirectory("hello-sast-modelled-headers-");
            dir.toFile().deleteOnExit();
            Path file = dir.resolve("modeled_system_headers.h");
            Files.writeString(file, body, StandardCharsets.UTF_8);
            file.toFile().deleteOnExit();
            return file.toAbsolutePath().normalize();
        } catch (IOException ex) {
            throw new UncheckedIOException(
                "Failed to materialize modeled system headers to temp file", ex);
        }
    }
}