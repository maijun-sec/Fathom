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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * R123 diff-mode tests. Most of these set up a small git
 * repo on disk; the helper shells out to {@code git} so the
 * tests require a {@code git} binary on PATH. Each test is
 * self-contained: it creates its own scratch repo, runs the
 * diff, and asserts the result.
 */
class DiffHelperTest {

    @Test
    void isGitRootRecognisesRepoAndSubfolder(@TempDir Path tmp) throws Exception {
        // Lay out a fake repo: tmp/.git + a marker file.
        Files.createDirectory(tmp.resolve(".git"));
        Files.writeString(tmp.resolve("README"), "hello");
        assertTrue(DiffHelper.isGitRoot(tmp),
                "isGitRoot should accept a directory with .git/");
        // A sub-folder should still resolve upward.
        Path sub = Files.createDirectory(tmp.resolve("src"));
        assertTrue(DiffHelper.isGitRoot(sub),
                "isGitRoot should walk up to find a .git/");
        // A sibling directory (NOT a sub-folder of the repo)
        // must not be classified as a git root. The 5-level
        // walk-up only follows parent links, so a true
        // unrelated dir returns false even when it shares a
        // grandparent with a git repo.
        Path siblingRoot = Files.createTempDirectory("fathom-not-a-repo-");
        try {
            assertFalse(DiffHelper.isGitRoot(siblingRoot),
                    "isGitRoot must not match an unrelated directory");
        } finally {
            // Best-effort cleanup; the @TempDir's tmp will
            // also be removed by JUnit, and we don't want
            // a TestRule dance just for this.
            try { Files.deleteIfExists(siblingRoot); }
            catch (java.io.IOException ignored) {}
        }
    }

    @Test
    void changedFilesSinceReturnsEmptyWhenNotGitRepo(@TempDir Path tmp) throws Exception {
        // Use a sibling @TempDir so the diff walk-up can't
        // accidentally find the test repo created by other
        // tests in the same JVM (Junit shares TempDirs within
        // a run).
        Path target = Files.createTempDirectory("fathom-not-a-repo-");
        try {
            Files.writeString(target.resolve("foo.c"), "int main(){return 0;}");
            Set<Path> result = DiffHelper.changedFilesSince("HEAD~1", target);
            assertTrue(result.isEmpty(),
                    "non-git roots must produce an empty diff (caller falls through"
                            + " to a full scan)");
        } finally {
            try { Files.deleteIfExists(target); }
            catch (java.io.IOException ignored) {}
        }
    }

    @Test
    void changedFilesSinceOnRealGitDiff(@TempDir Path tmp) throws Exception {
        // Create a real git repo: `git init`, commit a baseline
        // file, modify it, ask for "since HEAD~1".
        initGitRepo(tmp);
        // Initial commit: foo.c with content v1.
        Path foo = tmp.resolve("foo.c");
        Files.writeString(foo, "int main(){return 0;}\n");
        git(tmp, "add", ".");
        git(tmp, "commit", "-m", "initial");
        // Modify foo.c; add a new bar.c.
        Files.writeString(foo, "int main(){return 1;}\n");
        Path bar = tmp.resolve("bar.c");
        Files.writeString(bar, "int bar(){return 42;}\n");
        git(tmp, "add", ".");
        git(tmp, "commit", "-m", "second");
        // Now `git diff --name-only HEAD~1` should report both.
        Set<Path> changed = DiffHelper.changedFilesSince("HEAD~1", tmp);
        assertNotNull(changed);
        // The exact path forms may differ across git versions
        // (some normalise, some don't); we use endsWith + the
        // set-membership check.
        assertTrue(changed.stream().anyMatch(p -> p.toString().endsWith("foo.c")),
                "expected foo.c in diff, got: " + changed);
        assertTrue(changed.stream().anyMatch(p -> p.toString().endsWith("bar.c")),
                "expected bar.c in diff, got: " + changed);
    }

    @Test
    void filterChangedReturnsOnlyChangedFiles(@TempDir Path tmp) throws Exception {
        // Populate the "allFiles" list as if it were the parser
        // output, then run the filter against a hand-built
        // changed set. This avoids needing an actual git repo
        // for the path-suffix matcher.
        Path root = tmp;
        Path a = root.resolve("a.c");
        Path b = root.resolve("sub/b.c");
        Path c = root.resolve("sub/nested/c.c");
        Path d = root.resolve("untouched.c");
        for (Path p : new Path[] { a, b, c, d }) {
            Files.createDirectories(p.getParent());
            Files.writeString(p, "/* dummy */\n");
        }
        Set<Path> changed = new HashSet<>();
        changed.add(a.toAbsolutePath().normalize());
        changed.add(c.toAbsolutePath().normalize());
        List<Path> kept = DiffHelper.filterChanged(
                List.of(a, b, c, d), changed);
        assertEquals(2, kept.size(),
                "filterChanged should keep a.c and nested/c.c, got: " + kept);
        assertTrue(kept.contains(a));
        assertTrue(kept.contains(c));
        assertFalse(kept.contains(b),
                "sub/b.c was not in the diff and must not be kept");
        assertFalse(kept.contains(d),
                "untouched.c was not in the diff and must not be kept");
    }

    // ──────────────────── git plumbing ────────────────────

    private static void initGitRepo(Path repo) throws IOException, InterruptedException {
        // -c init.defaultBranch=main avoids the "hint: Using
        // 'master'..." line in newer git versions; it's a
        // reasonable default for new test repos too.
        runGit(repo, "init", "-q", "-b", "main");
        // Configure committer identity; some CI environments
        // don't have one set, which would block `git commit`.
        runGit(repo, "config", "user.email", "fathom-test@example.com");
        runGit(repo, "config", "user.name", "Fathom Test");
        // Initial empty commit so HEAD~1 works on a single-commit
        // history.
        runGit(repo, "config", "commit.gpgsign", "false");
        runGit(repo, "commit", "--allow-empty", "-m", "init");
    }

    private static void git(Path repo, String... args)
            throws IOException, InterruptedException {
        runGit(repo, args);
    }

    private static void runGit(Path repo, String... args)
            throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder(argsAsList(args));
        pb.directory(repo.toFile());
        pb.redirectErrorStream(true);
        Process p = pb.start();
        // Drain stdout to keep the pipe from filling.
        byte[] out;
        try (var in = p.getInputStream()) {
            out = in.readAllBytes();
        }
        if (!p.waitFor(20, java.util.concurrent.TimeUnit.SECONDS)) {
            p.destroyForcibly();
            throw new IOException("git " + String.join(" ", args)
                    + " timed out");
        }
        if (p.exitValue() != 0) {
            throw new IOException("git " + String.join(" ", args)
                    + " failed: " + new String(out, java.nio.charset.StandardCharsets.UTF_8));
        }
    }

    private static List<String> argsAsList(String[] args) {
        java.util.List<String> out = new java.util.ArrayList<>();
        out.add("git");
        for (String a : args) out.add(a);
        return out;
    }
}
