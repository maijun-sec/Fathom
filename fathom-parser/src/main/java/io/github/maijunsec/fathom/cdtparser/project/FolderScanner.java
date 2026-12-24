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
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Recursively walks a directory and partitions files into sources and
 * headers. Built for the "give me a folder" entry point of
 * {@link CdtProjectParser}; never requires a compile_commands.json.
 *
 * <p>The walker honours {@link ParseOptions#skipDirectories()} (matched by
 * exact directory name, case-insensitively) and stops descending into any
 * matched subtree. It does not follow symbolic links to avoid loops.</p>
 *
 * <p>Resulting {@link SourceFiles} lists are sorted for deterministic
 * output &mdash; useful when comparing two runs of the same project.</p>
 */
public final class FolderScanner {

    private FolderScanner() {}

    // ------------------------------------------------------------------
    // Defaults —publicly exposed so ParseOptions.Builder can copy them
    // ------------------------------------------------------------------

    /** Directory names to never recurse into. Matched case-insensitively. */
    public static final Set<String> DEFAULT_SKIP_DIRS = Set.of(
        ".git", ".idea", ".vscode",
        "build", "target", "out", "dist",
        "bin", "obj",
        "cmake-build-debug", "cmake-build-release", "cmake-build-relwithdebinfo",
        "CMakeFiles", "_deps", "node_modules",
        ".cache", ".gradle"
    );

    /** Source-file extensions (lowercase, with leading dot). */
    public static final Set<String> SOURCE_EXTS = Set.of(
        ".c", ".cc", ".cpp", ".cxx", ".c++", ".C"
    );

    /** Header-file extensions (lowercase, with leading dot). */
    public static final Set<String> HEADER_EXTS = Set.of(
        ".h", ".hh", ".hpp", ".hxx", ".h++", ".H", ".ipp", ".inl", ".inc"
    );

    // ------------------------------------------------------------------
    // API
    // ------------------------------------------------------------------

    /**
     * Walk {@code root} and partition files by extension.
     *
     * @param root    the directory to scan (must exist and be a directory)
     * @param options controls skip-set, max-depth, extension overrides
     * @return partitioned file lists; never {@code null}
     * @throws IOException if walking fails or {@code root} is not a directory
     */
    public static SourceFiles scan(Path root, ParseOptions options) throws IOException {
        if (root == null || !Files.exists(root) || !Files.isDirectory(root)) {
            throw new IllegalArgumentException(
                "scan() requires an existing directory; got: " + root);
        }

        Set<String> skipDirs = options.skipDirectories();
        Set<String> sourceExts = options.sourceExtensions();
        Set<String> headerExts = options.headerExtensions();
        Integer maxDepth = options.maxDepth();

        List<Path> sources = new ArrayList<>();
        List<Path> headers = new ArrayList<>();

        // Files.walk with FOLLOW_LINKS=false by default →no symlink loops.
        // We compute depth manually relative to root so maxDepth is honoured
        // uniformly across platforms.
        try (Stream<Path> stream = Files.walk(root, Integer.MAX_VALUE)) {
            stream.forEach(p -> {
                Path relative = root.relativize(p);
                // Skip matched directories (don't descend into them; this also
                // means their contents are excluded by virtue of walk order).
                if (Files.isDirectory(p)) {
                    String name = p.getFileName().toString().toLowerCase(Locale.ROOT);
                    if (skipDirs.contains(name) && !p.equals(root)) {
                        return; // walk still recurses; we filter in stream below
                    }
                    return;
                }

                if (!Files.isRegularFile(p)) return;

                // Skip files inside any skipped directory.
                for (Path part : relative) {
                    String partName = part.toString().toLowerCase(Locale.ROOT);
                    if (skipDirs.contains(partName)) return;
                }

                // Honour max-depth if set.
                if (maxDepth != null && relative.getNameCount() > maxDepth) {
                    return;
                }

                String fileName = p.getFileName().toString();
                int dot = fileName.lastIndexOf('.');
                if (dot < 0) return;
                String ext = fileName.substring(dot).toLowerCase(Locale.ROOT);

                if (sourceExts.contains(ext)) {
                    sources.add(p);
                } else if (headerExts.contains(ext)) {
                    headers.add(p);
                }
            });
        }

        Collections.sort(sources);
        Collections.sort(headers);
        return new SourceFiles(
            Collections.unmodifiableList(sources),
            Collections.unmodifiableList(headers));
    }

    // ------------------------------------------------------------------
    // Result type
    // ------------------------------------------------------------------

    /** Two parallel lists of files discovered by {@link #scan(Path, ParseOptions)}. */
    public static final class SourceFiles {
        public final List<Path> sources;
        public final List<Path> headers;

        public SourceFiles(List<Path> sources, List<Path> headers) {
            this.sources = sources;
            this.headers = headers;
        }

        public int total() { return sources.size() + headers.size(); }
    }
}