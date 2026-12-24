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
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import io.github.maijunsec.fathom.cdtparser.compiledb.CompilationDatabase;

/**
 * The capture-and-convert pipeline.
 *
 * <p>Two things have to happen before this frontend can parse a
 * project, and both of them are the capture tool's job:</p>
 *
 * <ol>
 *   <li><b>capture</b> &mdash; run the build and record the compile
 *       commands it spawns;</li>
 *   <li><b>convert</b> &mdash; rewrite every recorded command into a
 *       clang command, so that the result is a compilation database
 *       whose entries can be handed to libclang.</li>
 * </ol>
 *
 * <p>The result is a JSON compilation database in the
 * {@code clang-db} shape: the working directory and the compilation
 * unit of each entry are the ones the build used, and the arguments
 * are clang's.</p>
 *
 * <h3>Why the conversion is not optional</h3>
 *
 * <p>A database in the original compiler's spelling cannot be handed
 * to libclang: {@code /I}, {@code /D} and {@code /std:c++17} are not
 * clang options.  The alternative &mdash; translating them here &mdash;
 * is what this frontend used to do, and it was a second, smaller copy
 * of the capture tool's switch table.  Two copies of a table means two
 * sets of bugs, and the ones it had were the worst kind: a separated
 * {@code /D NAME} lost its value, a separated {@code /I dir} lost its
 * directory, and a forced include was mistaken for a source file, so
 * the database named the <em>header</em> as the translation unit.</p>
 */
public final class CompileDatabaseCapture {

    /** The output format that produces a clang-style database. */
    public static final String OUTPUT_FORMAT = "clang-db";

    /**
     * The retention level.
     *
     * <p>{@code ast} keeps the arguments a correct AST needs &mdash; the
     * include paths, the macros, the language standard, the target
     * triple, the forced includes &mdash; and drops the ones that only
     * affect code generation.</p>
     */
    public static final String LEVEL = "ast";

    private final CommandCaptureTool tool;

    public CompileDatabaseCapture(CommandCaptureTool tool) {
        if (tool == null) {
            throw new IllegalArgumentException("tool");
        }
        this.tool = tool;
    }

    /** The pipeline over the discovered tool, or {@code null}. */
    public static CompileDatabaseCapture discover() {
        CommandCaptureTool tool = CommandCaptureTool.discover();
        return tool == null ? null : new CompileDatabaseCapture(tool);
    }

    /** The pipeline over the discovered tool, or a failure. */
    public static CompileDatabaseCapture require() {
        return new CompileDatabaseCapture(CommandCaptureTool.require());
    }

    /** The tool this pipeline drives. */
    public CommandCaptureTool tool() {
        return tool;
    }

    /**
     * Convert an existing compilation database or build log into a
     * clang-style one.
     *
     * @param input  a {@code compile_commands.json}, a build log, or a
     *                file with one compile command per line
     * @param output where the clang-style database is written
     * @return the output path
     */
    public Path translate(Path input, Path output) throws IOException {
        List<String> args = new ArrayList<>();
        args.add("compdb");
        args.add("export");
        args.add(input.toAbsolutePath().toString());
        args.add("--output-format");
        args.add(OUTPUT_FORMAT);
        args.add("--level");
        args.add(LEVEL);
        args.add("--output");
        args.add(output.toAbsolutePath().toString());
        return run(args, input.toAbsolutePath().getParent(), output);
    }

    /**
     * Run a build under capture and produce a clang-style database.
     *
     * @param buildCommand    the build command and its arguments
     * @param workingDirectory the directory to run the build in
     * @param output          where the clang-style database is written
     * @return the output path
     */
    public Path capture(List<String> buildCommand, Path workingDirectory,
                        Path output) throws IOException {
        if (buildCommand == null || buildCommand.isEmpty()) {
            throw new IllegalArgumentException("the build command is empty");
        }
        List<String> args = new ArrayList<>();
        args.add("build");
        // The tool's own options come first, and the build command
        // after a "--".  The tool consumes the options it knows wherever
        // they appear, so a build command that has an option of the same
        // name ("--level" is a common one) would lose it otherwise.
        args.add("--build-output");
        args.add(output.toAbsolutePath().toString());
        args.add("--build-format");
        args.add(OUTPUT_FORMAT);
        args.add("--level");
        args.add(LEVEL);
        args.add("--");
        args.addAll(buildCommand);
        return run(args, workingDirectory, output);
    }

    private Path run(List<String> args, Path workingDirectory, Path output)
            throws IOException {
        Path parent = output.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        CommandCaptureTool.Result result = tool.run(args, workingDirectory);
        if (!result.ok()) {
            throw new IOException("the compile-command capture tool failed ("
                    + result.summary() + ")");
        }
        if (!Files.isRegularFile(output)) {
            throw new IOException("the compile-command capture tool wrote no "
                    + "database to " + output);
        }
        return output;
    }

    /**
     * True when the database's entries already carry clang arguments.
     *
     * <p>A database that does is used as it is: there is nothing to
     * translate, and running the capture tool over it would only
     * rewrite what is already right.</p>
     *
     * <p>An empty database counts as clang-style: there is nothing in
     * it that could need translating.</p>
     */
    public static boolean isClangStyle(List<CompilationDatabase.Entry> entries) {
        if (entries == null || entries.isEmpty()) {
            return true;
        }
        for (CompilationDatabase.Entry entry : entries) {
            List<String> raw = CompileCommandTranslator.rawArguments(entry);
            if (raw == null || raw.isEmpty()) {
                continue;
            }
            String driver = raw.get(0);
            if (driver == null) {
                continue;
            }
            String base = driver.toLowerCase(Locale.ROOT);
            if (base.startsWith("clang") || base.startsWith("g++")
                    || base.startsWith("clang++")) {
                continue;
            }
            return false;
        }
        return true;
    }
}
