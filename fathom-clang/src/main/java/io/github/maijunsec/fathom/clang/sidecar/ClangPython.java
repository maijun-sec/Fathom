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
package io.github.maijunsec.fathom.clang.sidecar;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Locates the Python interpreter that runs the Clang sidecar.
 *
 * <p>Resolution order:</p>
 * <ol>
 *   <li>the {@code FATHOM_CLANG_PYTHON} environment variable;</li>
 *   <li>the {@code fathom.clang.python} system property;</li>
 *   <li>a project-local {@code .venv-clang} next to the working
 *       directory (the virtual environment this repository's own
 *       development setup uses);</li>
 *   <li>{@code python} / {@code python3} on the {@code PATH}.</li>
 * </ol>
 *
 * <p>When nothing is found the caller gets a hard failure with the
 * install instructions — the Clang backend never silently falls back to
 * the CDT backend.</p>
 */
public final class ClangPython {

    /** Environment variable that overrides the interpreter. */
    public static final String ENV_PYTHON = "FATHOM_CLANG_PYTHON";

    /** System property that overrides the interpreter. */
    public static final String PROP_PYTHON = "fathom.clang.python";

    private ClangPython() {}

    /** The interpreter to use, or {@code null} when none was found. */
    public static Path discover() {
        for (Path p : candidates()) {
            if (p != null && Files.isRegularFile(p)) {
                return p;
            }
        }
        return null;
    }

    /** The interpreter to use, or a hard failure explaining how to fix it. */
    public static Path require() {
        Path python = discover();
        if (python == null) {
            throw new ClangUnavailableException(
                    "no Python interpreter found for the Clang backend.\n"
                            + "Set " + ENV_PYTHON + " to a python that has the libclang"
                            + " binding installed (`python -m pip install libclang`),"
                            + " or pass --clang-python <path>.");
        }
        return python;
    }

    private static List<Path> candidates() {
        List<Path> out = new ArrayList<>();
        String env = System.getenv(ENV_PYTHON);
        if (env != null && !env.isBlank()) {
            out.add(Paths.get(env.trim()));
        }
        String prop = System.getProperty(PROP_PYTHON);
        if (prop != null && !prop.isBlank()) {
            out.add(Paths.get(prop.trim()));
        }
        out.add(projectVirtualEnv());
        String path = System.getenv("PATH");
        if (path != null) {
            for (String dir : path.split(java.io.File.pathSeparator)) {
                if (dir.isBlank()) {
                    continue;
                }
                Path base = Paths.get(dir);
                out.add(base.resolve("python"));
                out.add(base.resolve("python3"));
                out.add(base.resolve("python.exe"));
            }
        }
        return out;
    }

    /**
     * The {@code .venv-clang} virtual environment of the current
     * working directory (or of one of its parents), when it exists.
     * This is the environment the repository's own end-to-end checks
     * use.
     */
    private static Path projectVirtualEnv() {
        try {
            Path dir = Paths.get("").toAbsolutePath();
            for (int depth = 0; depth < 4 && dir != null; depth++) {
                Path venv = dir.resolve(".venv-clang");
                if (Files.isDirectory(venv)) {
                    String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
                    if (os.contains("win")) {
                        Path exe = venv.resolve("Scripts").resolve("python.exe");
                        if (Files.isRegularFile(exe)) {
                            return exe;
                        }
                    } else {
                        Path exe = venv.resolve("bin").resolve("python");
                        if (Files.isRegularFile(exe)) {
                            return exe;
                        }
                    }
                }
                dir = dir.getParent();
            }
            return null;
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /** True when the interpreter can import {@code clang.cindex}. */
    public static boolean hasLibclang(Path python) {
        if (python == null) {
            return false;
        }
        try {
            ProcessBuilder pb = new ProcessBuilder(
                    python.toString(), "-c",
                    "import clang.cindex, sys; sys.exit(0)");
            pb.redirectErrorStream(true);
            Process p = pb.start();
            boolean finished = p.waitFor(60, java.util.concurrent.TimeUnit.SECONDS);
            if (!finished) {
                p.destroyForcibly();
                return false;
            }
            return p.exitValue() == 0;
        } catch (IOException | InterruptedException ex) {
            if (ex instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return false;
        }
    }
}
