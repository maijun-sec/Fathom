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
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Walks a project folder, locates every {@code CMakeLists.txt} and
 * {@code *.cmake} file, and aggregates the include / define /
 * language-standard information they declare into a single
 * {@link BuildConfig}.
 *
 * <h2>Algorithm</h2>
 * <ol>
 *   <li>Queue: every {@code CMakeLists.txt} and {@code *.cmake} under the
 *       root, plus files referenced by {@code add_subdirectory()} /
 *       {@code include()} commands encountered while parsing.</li>
 *   <li>Parse each script with {@link CmakeScriptParser}.</li>
 *   <li>Merge extracted entries into a shared {@link BuildConfig.Builder};
 *       propagate variable updates so subsequent scripts see them.</li>
 *   <li>Skip already-visited files (cycle protection).</li>
 * </ol>
 *
 * <p>The scanner does NOT execute CMake. Generator expressions, custom
 * {@code function()} / {@code macro()} calls, and {@code find_package()}
 * results are simply not represented in the output.</p>
 */
public final class CmakeScanner {

    private CmakeScanner() {}

    /** File names we treat as CMake root scripts. */
    public static final String ROOT_FILE = "CMakeLists.txt";

    /** File suffixes we treat as CMake modules. */
    public static final List<String> MODULE_SUFFIXES = List.of(".cmake", ".cmake.in");

    /** Sub-directories we never descend into (build artefacts, etc.). */
    public static final Set<String> SKIP_DIRS = Set.of(
        ".git", ".idea", ".vscode", "build", "cmake-build-debug",
        "cmake-build-release", "cmake-build-relwithdebinfo",
        "CMakeFiles", "_deps", "node_modules", "target", ".gradle"
    );

    /**
     * Scan {@code root} and return the aggregated {@link BuildConfig}.
     *
     * @param root    the project root (must exist, must be a directory)
     * @param options controls which paths are visited (skip dirs, etc.)
     */
    public static BuildConfig scan(Path root, ParseOptions options) throws IOException {
        if (root == null || !Files.isDirectory(root)) {
            throw new IllegalArgumentException(
                "CmakeScanner.scan() requires an existing directory: " + root);
        }
        Set<String> skipDirs = options.skipDirectories();

        // BFS queue: absolute paths to script files.
        Deque<Path> queue = new ArrayDeque<>();
        Set<Path> queued = new HashSet<>();

        // Step 1 —enqueue every CMakeLists.txt and *.cmake under root.
        try (var stream = Files.walk(root, Integer.MAX_VALUE)) {
            stream.forEach(p -> {
                if (p.equals(root)) return;
                Path rel = root.relativize(p);
                // Skip any sub-tree whose path contains a skipped directory name.
                for (Path part : rel) {
                    String partName = part.toString().toLowerCase(Locale.ROOT);
                    if (skipDirs.contains(partName)) return;
                }
                if (!Files.isRegularFile(p)) return;
                String name = p.getFileName().toString();
                if (name.equals(ROOT_FILE)
                    || MODULE_SUFFIXES.stream().anyMatch(name::endsWith)) {
                    if (queued.add(p.toAbsolutePath().normalize())) {
                        queue.add(p);
                    }
                }
            });
        }

        // Step 2 —parse each script. Re-enqueue add_subdirectory / include targets.
        BuildConfig.Builder builder = BuildConfig.builder();
        Map<String, String> variables = CmakeScriptParser.freshVariables();
        Set<Path> visited = new HashSet<>();

        while (!queue.isEmpty()) {
            Path script = queue.removeFirst();
            Path normalized = script.toAbsolutePath().normalize();
            if (!visited.add(normalized)) continue;
            if (!Files.isRegularFile(normalized)) continue;

            String content;
            try {
                content = Files.readString(normalized);
            } catch (IOException ex) {
                continue;  // skip unreadable files
            }

            CmakeScriptParser parser = new CmakeScriptParser(
                normalized,
                normalized.getParent() != null ? normalized.getParent() : root);
            parser.parseInto(content, builder, variables, /*captureSets*/ true);

            // Re-enqueue add_subdirectory / include directives we find by
            //  simple string scanning (full re-parse would be redundant).
            enqueueReferencedScripts(normalized, content, queue, queued, root, skipDirs);
        }

        BuildConfig config = builder.build();
        return config;
    }

    /**
     * Lightweight scan of a single script to find {@code add_subdirectory()}
     * and {@code include()} directives; enqueue the referenced files.
     *
     * <p>Best-effort only &mdash; paths that contain unexpanded
     * {@code ${VAR}} tokens are silently skipped, since we cannot tell
     * at this stage what they will resolve to. The {@code set(VAR ...)}
     * based file-system navigation is handled inside the parser's full
     * walk in {@link CmakeScriptParser}.</p>
     */
    private static void enqueueReferencedScripts(Path thisScript,
                                                 String content,
                                                 Deque<Path> queue,
                                                 Set<Path> queued,
                                                 Path root,
                                                 Set<String> skipDirs) {
        Path baseDir = thisScript.getParent();
        if (baseDir == null) return;
        for (String line : content.split("\\r?\\n")) {
            String trimmed = line.trim();
            Matcher m = ADD_SUBDIR_PAT.matcher(trimmed);
            if (m.matches()) {
                String rel = m.group(1);
                Path target;
                try {
                    target = baseDir.resolve(rel).resolve(ROOT_FILE).normalize();
                } catch (Exception ex) {
                    continue;  // path contains unexpanded ${VAR}; skip
                }
                if (isUnderRoot(target, root) && queued.add(target)) {
                    queue.addLast(target);
                }
                continue;
            }
            Matcher m2 = INCLUDE_PAT.matcher(trimmed);
            if (m2.matches()) {
                String rel = m2.group(1);
                Path target;
                try {
                    target = baseDir.resolve(rel).normalize();
                } catch (Exception ex) {
                    continue;
                }
                if (isUnderRoot(target, root) && Files.isRegularFile(target)
                    && queued.add(target)) {
                    queue.addLast(target);
                }
            }
        }
    }

    private static boolean isUnderRoot(Path p, Path root) {
        try {
            return p.startsWith(root);
        } catch (Exception ignored) {
            return false;
        }
    }

    private static final Pattern ADD_SUBDIR_PAT =
        Pattern.compile("^add_subdirectory\\s*\\(\\s*([^)\\s]+)\\s*(?:[^)]*)\\)$");
    private static final Pattern INCLUDE_PAT =
        Pattern.compile("^include\\s*\\(\\s*([^)\\s]+)\\s*(?:[^)]*)\\)$");
}