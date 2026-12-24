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

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;

/**
 * Builds an ordered list of include-search paths ("-I" arguments) from a
 * project root and the headers that live under it.
 *
 * <p>Strategy (greedy, no smart project-layout guessing):</p>
 * <ol>
 *   <li>Add the project root itself (lets any TU reference headers via
 *       paths relative to root, the simplest possible layout).</li>
 *   <li>Add every unique parent directory of any header file found
 *       (covers typical layout where each module has its own
 *       {@code include/} folder).</li>
 *   <li>Add standard "include-looking" directory names when present
 *       under root ({@code include/}, {@code inc/}, {@code headers/},
 *       {@code src/}, {@code public/}).</li>
 * </ol>
 *
 * <p>Output is a {@link LinkedHashSet}-backed list: deterministic order
 * (root →header parents →conventional include dirs), no duplicates.</p>
 */
public final class HeaderSearchBuilder {

    private HeaderSearchBuilder() {}

    /** Conventional include-style directory names we always promote to -I if present. */
    public static final List<String> CONVENTIONAL_INCLUDE_DIRS = List.of(
        "include", "includes", "inc", "headers", "public", "src"
    );

    /**
     * Build a list of include paths for a project rooted at {@code root}.
     *
     * @param root    the project root (used as the base "-I")
     * @param headers all header files found under root; their parent
     *                directories are promoted to -I.
     * @return ordered, deduplicated list of absolute paths
     */
    public static List<String> buildIncludePaths(Path root, List<Path> headers) {
        LinkedHashSet<String> out = new LinkedHashSet<>();
        Path absRoot = root.toAbsolutePath().normalize();

        // (1) Root itself.
        out.add(absRoot.toString());

        // (2) Each header's parent directory.
        if (headers != null) {
            for (Path h : headers) {
                Path parent = h.getParent();
                if (parent != null) {
                    out.add(parent.toAbsolutePath().normalize().toString());
                }
            }
        }

        // (3) Conventional include-style subdirectories under root.
        for (String name : CONVENTIONAL_INCLUDE_DIRS) {
            Path candidate = absRoot.resolve(name);
            if (java.nio.file.Files.isDirectory(candidate)) {
                out.add(candidate.toString());
                // Also accept /include/<subdir>/ if any subdirectory has headers.
                // Conservative: do not recurse here —HeaderSearchBuilder is
                // meant to be cheap. FolderScanner can be run again at
                // greater depth for finer promotion.
            }
        }

        return new ArrayList<>(out);
    }

    /**
     * As {@link #buildIncludePaths(Path, List)} but starting from a string.
     * Useful for the CLI facade.
     */
    public static List<String> buildIncludePaths(String root, List<Path> headers) {
        return buildIncludePaths(Paths.get(root), headers);
    }

    /**
     * Add extra user-supplied include paths (e.g. {@code -I} flags the user
     * types on the CLI, or paths extracted from CMake) to a previously built
     * list. Already-present entries are not duplicated (compared after
     * absolute normalisation).
     */
    public static List<String> appendUserPaths(List<String> base, List<String> extras) {
        if (extras == null || extras.isEmpty()) {
            return base;
        }
        LinkedHashSet<String> set = new LinkedHashSet<>();
        for (String b : base) {
            if (b != null && !b.isEmpty()) {
                set.add(Paths.get(b).toAbsolutePath().normalize().toString());
            }
        }
        for (String e : extras) {
            if (e != null && !e.isEmpty()) {
                set.add(Paths.get(e).toAbsolutePath().normalize().toString());
            }
        }
        return new ArrayList<>(set);
    }

    // ------------------------------------------------------------------
    // Diagnostics helpers
    // ------------------------------------------------------------------

    /** Pretty-print a list of include paths, useful for CLI output. */
    public static String summarise(List<String> paths) {
        if (paths == null || paths.isEmpty()) return "(none)";
        StringBuilder sb = new StringBuilder();
        sb.append('[').append(paths.size()).append(" path(s)]");
        int show = Math.min(paths.size(), 5);
        for (int i = 0; i < show; i++) {
            sb.append("\n  - ").append(paths.get(i));
        }
        if (paths.size() > show) {
            sb.append("\n  - ... ").append(paths.size() - show).append(" more");
        }
        return sb.toString();
    }

    // keep the locale import alive in case future code uses it
    @SuppressWarnings("unused")
    private static final Locale KEEP_LOCALE_IMPORT = Locale.ROOT;
}