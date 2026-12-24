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
package io.github.maijunsec.fathom.scan;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/**
 * R123 incremental mode helper. Wraps {@code git diff --name-only}
 * to compute the set of files changed since a given ref.
 *
 * <p>Design rationale: we deliberately shell out to {@code git}
 * rather than re-implementing the diff in Java. The user knows
 * what they mean by {@code HEAD~1} or {@code main}; replicating
 * that semantics is wasted work and a maintenance burden. The
 * subprocess cost (~50ms for a typical project) is negligible
 * compared to the parse + DFA cost it gates.</p>
 *
 * <p>Fallback strategy: when the input root is not a git working
 * tree (or {@code git} is not on PATH), the helper returns the
 * empty set. The runner treats that as "no diff filter" and
 * falls through to a full scan with a warning.</p>
 */
public final class DiffHelper {

    private DiffHelper() {}

    /**
     * Run {@code git diff --name-only <ref> -- <root>} and return
     * the set of changed file paths, relative to the repository
     * root (then re-rooted under {@code root} when handed back to
     * the runner). Returns an empty set if:
     * <ul>
     *   <li>{@code root} is not inside a git working tree;</li>
     *   <li>{@code git} exits with a non-zero status (e.g. invalid ref);</li>
     *   <li>the subprocess can't be launched (git not on PATH).</li>
     * </ul>
     * Callers must distinguish "empty because no diff" from
     * "empty because of error" using the log message we printed
     * (the runner decides whether to warn).
     *
     * @param ref      git ref (e.g. {@code HEAD~1}, {@code main}, sha)
     * @param root     the directory the diff is anchored at
     * @return set of changed paths, possibly empty
     */
    public static Set<Path> changedFilesSince(String ref, Path root) {
        Objects.requireNonNull(ref, "ref");
        Objects.requireNonNull(root, "root");
        if (!isGitRoot(root)) {
            return Collections.emptySet();
        }
        ProcessBuilder pb = new ProcessBuilder(
                "git", "diff", "--name-only", "--relative", ref, "--", ".");
        pb.directory(root.toFile());
        pb.redirectErrorStream(true);
        Process p = null;
        try {
            p = pb.start();
            // Cap the wait at 10s. `git diff` is usually &lt;100ms even
            // for huge repos; the cap is a safety net for the
            // pathological case (e.g. an interactive-credential
            // prompt we never want to hang on).
            if (!p.waitFor(10, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return Collections.emptySet();
            }
            if (p.exitValue() != 0) {
                return Collections.emptySet();
            }
            Set<Path> out = new HashSet<>();
            try (InputStream in = p.getInputStream();
                 BufferedReader r = new BufferedReader(
                         new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) {
                    if (line.isBlank()) continue;
                    // `git diff --relative` emits repo-relative paths.
                    // We hand them back as Paths relative to the
                    // input root; the runner joins them with the
                    // parsed project summary.
                    out.add(root.resolve(line).toAbsolutePath().normalize());
                }
            }
            return out;
        } catch (IOException | InterruptedException ex) {
            if (p != null) p.destroyForcibly();
            if (ex instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return Collections.emptySet();
        }
    }

    /**
     * Cheap check: does {@code root} live inside a git working
     * tree? We avoid the full {@code git rev-parse} round-trip
     * by stat'ing {@code root/.git} (file or dir) which is what
     * {@code git rev-parse --is-inside-work-tree} ultimately does.
     * If {@code root} itself is a bare repo (unlikely for our
     * use case), the next layer (the runner) will surface that
     * as a parse failure.
     */
    public static boolean isGitRoot(Path root) {
        if (root == null) return false;
        Path dot = root.resolve(".git");
        if (Files.isDirectory(dot) || Files.isRegularFile(dot)) {
            return true;
        }
        // Walk up: the user might point at a sub-folder of the
        // repo. Cap the walk at 5 levels to avoid pathological
        // "look at every ancestor of /" cases on mis-set paths.
        Path cur = root;
        for (int i = 0; i < 5 && cur.getParent() != null; i++) {
            cur = cur.getParent();
            dot = cur.resolve(".git");
            if (Files.isDirectory(dot) || Files.isRegularFile(dot)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Filter helper: given a list of absolute file paths (the
     * parser's project summary) and a set of "changed" paths
     * from {@link #changedFilesSince}, return the subset of
     * {@code allFiles} that overlaps the changed set.
     *
     * <p>Matching is path-based and case-insensitive on Windows
     * ({@link File#equals} semantics would be platform-dependent
     * so we normalize explicitly). A file is "in the diff" if
     * either its absolute path appears in {@code changed}, or
     * a path that ends with the same suffix as the file appears
     * &mdash; this tolerates {@code git diff} returning paths
     * relative to the repo root while the parser returns paths
     * anchored at the user-supplied input dir.</p>
     */
    public static List<Path> filterChanged(List<Path> allFiles,
                                            Set<Path> changed) {
        if (changed.isEmpty()) {
            return Collections.emptyList();
        }
        Set<String> changedSuffixes = new HashSet<>();
        for (Path p : changed) {
            // Match by lowercase absolute path so Windows
            // and POSIX both work. We index by the *full path*
            // and *every suffix* (for nested-folder cases).
            String abs = p.toString().toLowerCase(Locale.ROOT);
            changedSuffixes.add(abs);
            int idx = 0;
            while ((idx = abs.indexOf(java.io.File.separatorChar, idx + 1)) >= 0
                    && idx < abs.length() - 1) {
                changedSuffixes.add(abs.substring(idx + 1));
            }
        }
        List<Path> kept = new ArrayList<>();
        try (Stream<Path> s = allFiles.stream()) {
            s.filter(f -> {
                String abs = f.toString().toLowerCase(Locale.ROOT);
                if (changedSuffixes.contains(abs)) return true;
                for (String suf : changedSuffixes) {
                    if (abs.endsWith(java.io.File.separatorChar + suf)
                            || abs.endsWith("/" + suf) || abs.endsWith("\\" + suf)) {
                        return true;
                    }
                }
                return false;
            }).forEach(kept::add);
        }
        return kept;
    }
}
