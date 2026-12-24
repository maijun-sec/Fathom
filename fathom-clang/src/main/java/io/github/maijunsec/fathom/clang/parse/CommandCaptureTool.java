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
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

/**
 * The compile-command capture tool.
 *
 * <p>Capturing the build's compile commands and turning them into a
 * clang-style compilation database is the job of the CommandCapture
 * tool, and this class is the handle on it.  The tool is a separate
 * program because it has to do two things this frontend cannot:</p>
 *
 * <ul>
 *   <li><b>capture</b> &mdash; run the build and record every compile
 *       command it spawns, including the ones that come from a
 *       generator script;</li>
 *   <li><b>translate</b> &mdash; rewrite each recorded command into a
 *       clang command, through a switch table that knows which options
 *       change the meaning of a translation unit (the include paths,
 *       the macros, the language standard, the target triple) and which
 *       ones are only about code generation.</li>
 * </ul>
 *
 * <p>Doing the second job here instead would mean keeping a second,
 * smaller copy of that switch table in this repository, and a second
 * copy is a second set of bugs: the hand-written MSVC translation that
 * used to live in {@link CompileCommandTranslator} dropped the value of
 * a separated {@code /D NAME} and lost a separated {@code /I dir}
 * outright.  The tool's table is the one that is tested.</p>
 *
 * <h3>Where the tool is found</h3>
 * <ol>
 *   <li>the {@value #ENV_CCAP} environment variable;</li>
 *   <li>the {@value #PROP_CCAP} system property;</li>
 *   <li>{@code ccap} / {@code ccap.exe} on the {@code PATH};</li>
 *   <li>the development checkout listed in {@link #DEFAULT_LOCATIONS}.</li>
 * </ol>
 */
public final class CommandCaptureTool {

    /** Environment variable that overrides the executable's location. */
    public static final String ENV_CCAP = "FATHOM_CCAP";

    /** System property that overrides the executable's location. */
    public static final String PROP_CCAP = "fathom.clang.ccap";

    /**
     * The checkouts this repository is developed against.
     *
     * <p>They are a fallback, not the way to configure the tool: the
     * environment variable and the system property are the ways, and
     * they come first.  A path is only used when it names an existing
     * file, so a machine that never had the tool installed simply does
     * not find it here.</p>
     */
    private static final List<Path> DEFAULT_LOCATIONS = List.of(
            Paths.get("D:/work/workspace/visualstudio/CommandCapture",
                    "build", "Release", "ccap.exe"),
            Paths.get("D:/work/workspace/visualstudio/CommandCapture",
                    "build", "Release", "ccap"),
            Paths.get("D:/work/workspace/visualstudio/CommandCapture",
                    "build-ninja", "ccap.exe"),
            Paths.get("D:/work/workspace/visualstudio/CommandCapture",
                    "build-ninja", "ccap"));

    /** The default time a capture is allowed to take. */
    private static final long DEFAULT_TIMEOUT_MINUTES = 30;

    private final Path executable;

    private CommandCaptureTool(Path executable) {
        this.executable = executable;
    }

    /**
     * The tool, or {@code null} when it cannot be found.
     *
     * <p>A {@code null} answer is not an error: the caller decides
     * whether the capture is required (it is, when the compile
     * database has to be translated) or optional.</p>
     */
    public static CommandCaptureTool discover() {
        for (Path p : candidates()) {
            if (p != null && Files.isRegularFile(p)) {
                return new CommandCaptureTool(p.toAbsolutePath());
            }
        }
        return null;
    }

    /**
     * The tool, or a failure that says how to provide it.
     */
    public static CommandCaptureTool require() {
        CommandCaptureTool tool = discover();
        if (tool == null) {
            throw new IllegalStateException(
                    "the compile-command capture tool was not found.\n"
                            + "Set " + ENV_CCAP + " to the ccap executable, or pass "
                            + "--ccap <path>.");
        }
        return tool;
    }

    /** The tool for a specific executable. */
    public static CommandCaptureTool at(Path executable) {
        if (executable == null) {
            throw new IllegalArgumentException("executable");
        }
        return new CommandCaptureTool(executable.toAbsolutePath());
    }

    /** The path of the executable. */
    public Path executable() {
        return executable;
    }

    private static List<Path> candidates() {
        List<Path> out = new ArrayList<>();
        String env = System.getenv(ENV_CCAP);
        if (env != null && !env.isBlank()) {
            out.add(Paths.get(env.trim()));
        }
        String prop = System.getProperty(PROP_CCAP);
        if (prop != null && !prop.isBlank()) {
            out.add(Paths.get(prop.trim()));
        }
        String path = System.getenv("PATH");
        if (path != null) {
            for (String dir : path.split(java.io.File.pathSeparator)) {
                if (dir.isBlank()) {
                    continue;
                }
                Path base = Paths.get(dir);
                out.add(base.resolve("ccap"));
                out.add(base.resolve("ccap.exe"));
            }
        }
        out.addAll(DEFAULT_LOCATIONS);
        return out;
    }

    /**
     * Run the tool.
     *
     * @param arguments        the arguments, without the executable
     * @param workingDirectory the directory to run in, or {@code null}
     *                         for the current one
     * @return the exit code and the two output streams
     */
    public Result run(List<String> arguments, Path workingDirectory)
            throws IOException {
        return run(arguments, workingDirectory, DEFAULT_TIMEOUT_MINUTES);
    }

    /**
     * Run the tool.
     *
     * @param arguments        the arguments, without the executable
     * @param workingDirectory the directory to run in, or {@code null}
     *                         for the current one
     * @param timeoutMinutes   how long the tool may run
     * @return the exit code and the two output streams
     */
    public Result run(List<String> arguments, Path workingDirectory,
                      long timeoutMinutes) throws IOException {
        List<String> command = new ArrayList<>(arguments.size() + 1);
        command.add(executable.toString());
        command.addAll(arguments);

        ProcessBuilder pb = new ProcessBuilder(command);
        if (workingDirectory != null) {
            pb.directory(workingDirectory.toFile());
        }
        // The tool writes its own progress to stderr; merging the
        // streams would put the build's output into the JSON the
        // caller has to parse.
        pb.redirectErrorStream(false);

        Process p = pb.start();
        String stdout;
        String stderr;
        try {
            stdout = read(p.getInputStream());
            stderr = read(p.getErrorStream());
            if (!p.waitFor(timeoutMinutes, TimeUnit.MINUTES)) {
                p.destroyForcibly();
                throw new IOException("the compile-command capture tool did not "
                        + "finish within " + timeoutMinutes + " minutes");
            }
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            p.destroyForcibly();
            throw new IOException("interrupted while running the compile-command "
                    + "capture tool", ex);
        } finally {
            p.destroy();
        }
        return new Result(p.exitValue(), stdout, stderr);
    }

    private static String read(InputStream in) throws IOException {
        try (InputStream stream = in) {
            return new String(stream.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    /**
     * The outcome of one run.
     *
     * @param exitCode the tool's exit code
     * @param stdout   everything the tool wrote to stdout
     * @param stderr   everything the tool wrote to stderr
     */
    public record Result(int exitCode, String stdout, String stderr) {

        /** True when the tool reported success. */
        public boolean ok() {
            return exitCode == 0;
        }

        /** A one-line summary for an error message. */
        public String summary() {
            String detail = stderr == null ? "" : stderr.strip();
            if (detail.isEmpty()) {
                detail = stdout == null ? "" : stdout.strip();
            }
            if (detail.length() > 2000) {
                detail = detail.substring(0, 2000) + "...";
            }
            return "exit " + exitCode + (detail.isEmpty() ? "" : ": " + detail);
        }
    }

    /** The executable's file name, lower-cased, for diagnostics. */
    public String name() {
        String n = executable.getFileName().toString();
        return n.toLowerCase(Locale.ROOT);
    }
}
