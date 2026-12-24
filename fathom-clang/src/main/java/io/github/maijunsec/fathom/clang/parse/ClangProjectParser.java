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
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import io.github.maijunsec.fathom.cdtparser.compiledb.CompilationDatabase;
import io.github.maijunsec.fathom.cdtparser.compiledb.CompilationDatabaseLoader;
import io.github.maijunsec.fathom.clang.ast.AstTranslationUnit;
import io.github.maijunsec.fathom.clang.sidecar.ClangRequest;
import io.github.maijunsec.fathom.clang.sidecar.ClangSidecarPool;

/**
 * Parses a whole project with the Clang backend.
 *
 * <p>The input is a JSON compilation database ({@code compile_commands.json})
 * — either the file itself or a directory that contains one.  A single
 * source file is also accepted: a one-entry database is synthesized for
 * it, mirroring what the CDT backend does.</p>
 */
public final class ClangProjectParser {

    private ClangProjectParser() {}

    /**
     * Parse every translation unit of the project.
     *
     * @param input  a {@code compile_commands.json}, a directory that
     *               contains one, or a single source file
     * @param options parse options
     */
    public static List<ClangParseResult> parse(Path input, ClangParseOptions options)
            throws IOException {
        Path db = resolveDatabase(input);
        List<CompilationDatabase.Entry> entries =
                CompilationDatabaseLoader.loadFromFile(db);
        return parseEntries(entries, options);
    }

    /** Parse a set of already-loaded compile-database entries. */
    public static List<ClangParseResult> parseEntries(
            List<CompilationDatabase.Entry> entries, ClangParseOptions options) {
        List<ClangParseResult> results = new ArrayList<>(entries.size());
        if (entries.isEmpty()) {
            return results;
        }
        List<ClangRequest> requests = new ArrayList<>(entries.size());
        for (CompilationDatabase.Entry entry : entries) {
            requests.add(toRequest(entry, options));
        }
        try (ClangSidecarPool pool = ClangSidecarPool.start(options.parallelism())) {
            ExecutorService workers = Executors.newFixedThreadPool(
                    Math.min(options.parallelism(), Math.max(1, requests.size())),
                    r -> {
                        Thread t = new Thread(r, "fathom-clang-parse");
                        t.setDaemon(true);
                        return t;
                    });
            try {
                List<Future<ClangParseResult>> futures = new ArrayList<>(requests.size());
                for (int i = 0; i < requests.size(); i++) {
                    ClangRequest request = requests.get(i);
                    futures.add(workers.submit(() -> parseOne(pool, request)));
                }
                for (Future<ClangParseResult> f : futures) {
                    try {
                        results.add(f.get());
                    } catch (Exception ex) {
                        results.add(new ClangParseResult(
                                Path.of("<unknown>"), ClangParseResult.Status.EXCEPTION,
                                null, List.of(), ex, 0L));
                    }
                }
            } finally {
                workers.shutdown();
                try {
                    workers.awaitTermination(1, TimeUnit.HOURS);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                }
            }
        }
        return results;
    }

    private static ClangParseResult parseOne(ClangSidecarPool pool, ClangRequest request) {
        long start = System.nanoTime();
        Path file;
        try {
            file = Path.of(request.file());
        } catch (RuntimeException ex) {
            file = Path.of("<unknown>");
        }
        try {
            AstTranslationUnit tu = pool.parse(request);
            long nanos = System.nanoTime() - start;
            List<ClangParseResult.Diagnostic> diagnostics = new ArrayList<>();
            boolean error = false;
            boolean unresolvedInclude = false;
            for (AstTranslationUnit.Diagnostic d : tu.diagnostics()) {
                diagnostics.add(new ClangParseResult.Diagnostic(
                        d.severity(), d.message(), d.line(), d.column(),
                        d.file(), d.system()));
                // R613: an error inside a system header is a property of the
                // build environment, not of the analysed project.  The
                // compiler's own intrinsics headers, for example, make clang
                // complain about every intrinsic call in them, and that has
                // nothing to do with the code under analysis.
                if (d.isProjectError()) {
                    error = true;
                }
                if (!d.system() && d.message() != null
                        && d.message().contains("file not found")) {
                    unresolvedInclude = true;
                }
            }
            ClangParseResult.Status status;
            if (error) {
                status = unresolvedInclude
                        ? ClangParseResult.Status.UNRESOLVED_INCLUDES
                        : ClangParseResult.Status.SYNTAX_ERROR;
            } else {
                status = ClangParseResult.Status.OK;
            }
            return new ClangParseResult(file, status, tu, diagnostics, null, nanos);
        } catch (Throwable ex) {
            return new ClangParseResult(file, ClangParseResult.Status.EXCEPTION,
                    null, List.of(), ex, System.nanoTime() - start);
        }
    }

    /** Build the request for one entry, applying the extra options. */
    public static ClangRequest toRequest(CompilationDatabase.Entry entry,
                                          ClangParseOptions options) {
        ClangRequest request = CompileCommandTranslator.toRequest(
                entry, options.defines(), options.includes(), options.target());
        if (options.languageStandard() != null
                && !options.languageStandard().isBlank()) {
            List<String> args = new ArrayList<>(request.args());
            args.removeIf(a -> a.startsWith("-std="));
            args.add("-std=" + options.languageStandard());
            request = request.withArgs(args);
        }
        if (options.useBuiltinHeaders()) {
            // R613: the modelled system headers are a *fallback*, not the
            // primary source.  When the entry's compiler can be
            // identified, its own header directories are used instead —
            // they are already on the request as -isystem — and the model
            // is left out entirely, because a model and the real headers
            // declare the same types and would collide.  A model that
            // disagrees with the build does not report a problem, it
            // deletes code (see CompilerIncludePaths).
            if (!CompilerIncludePaths.of(entry).isEmpty()) {
                // Only the directories the compiler named and the ones the
                // database names are searched, so the parse environment is
                // the build's environment and not whatever libclang would
                // have guessed on this host.
                List<String> args = new ArrayList<>(request.args());
                args.add("-nostdinc");
                // R613: never stop parsing because of too many errors.
                // The compiler's own intrinsics headers are gcc-specific
                // and clang reports an error for every intrinsic call in
                // them (2991 of them for one curl translation unit); the
                // default error limit of 20 turns that into a *fatal*
                // "too many errors emitted, stopping now", which ends the
                // parse and silently loses the rest of the file.
                args.add("-ferror-limit=0");
                request = request.withArgs(args);
            } else {
                // The PyPI libclang package ships no builtin headers, so
                // `#include <stdio.h>` cannot be resolved without a model.
                Path modeled = ModeledHeaders.directory(options.languageStandard());
                if (modeled != null) {
                    request = request.withIncludes(List.of(modeled.toString()));
                    List<String> args = new ArrayList<>(request.args());
                    // The standard system include directories are switched
                    // off, so the model is the only source of the system
                    // declarations.  The CDT backend does the same thing with
                    // its empty include provider, and it keeps the two
                    // backends comparable.
                    args.add("-nostdinc");
                    // Clang treats `_Bool` as a keyword, so the model must
                    // not declare it again.  `size_t` is *not* skipped: it is
                    // a built-in only for some target families (the MSVC one),
                    // and the model derives it from `__SIZE_TYPE__`, which is
                    // the type the target actually uses.
                    args.add("-DFATHOM_MODELLED_SKIP_BOOL");
                    request = request.withArgs(args);
                }
            }
        }
        return request;
    }

    /**
     * Prepare a compilation database for the Clang backend.
     *
     * <p>The backend needs a database whose entries carry clang
     * arguments, because those are the arguments libclang understands.
     * The conversion is the capture tool's job (see
     * {@link CompileDatabaseCapture}), so this method runs it &mdash;
     * unless the database is already in clang's spelling, in which case
     * there is nothing to translate and it is used as it is.</p>
     *
     * @param input  a {@code compile_commands.json}, a directory that
     *               contains one, or a single source file
     * @param tool   the capture tool, or {@code null} to use the
     *               discovered one
     * @param scratch a directory for the converted database; the file is
     *               written there and deleted when the JVM exits
     * @return the database to parse
     * @throws IOException when the database cannot be read or the
     *                     conversion fails
     */
    public static Path prepareDatabase(Path input, CommandCaptureTool tool,
                                       Path scratch) throws IOException {
        Path db = resolveDatabase(input);
        List<CompilationDatabase.Entry> entries =
                CompilationDatabaseLoader.loadFromFile(db);
        if (CompileDatabaseCapture.isClangStyle(entries)) {
            return db;
        }
        CommandCaptureTool t = tool != null ? tool : CommandCaptureTool.require();
        Path out = scratch == null
                ? db.resolveSibling(db.getFileName() + ".clang.json")
                : scratch.resolve("compile_commands.clang.json");
        new CompileDatabaseCapture(t).translate(db, out);
        out.toFile().deleteOnExit();
        return out;
    }

    /**
     * Resolve the input to a compile database file.  A single source
     * file gets a one-entry database synthesized for it.
     */
    public static Path resolveDatabase(Path input) throws IOException {
        if (Files.isRegularFile(input)) {
            String name = input.getFileName().toString();
            if (name.equals("compile_commands.json") || name.equals("compile_commands.json.gz")) {
                return input;
            }
            // A file that **is** a compilation database is used as it is,
            // whatever it is called.  The name check above is a
            // convenience, not the definition: the capture tool's
            // output is written under a name of its own, and treating
            // that file as a *source file* would ask libclang to parse a
            // JSON document as C -- which succeeds, produces no
            // functions, and makes the whole scan silently empty.
            if (isCompilationDatabase(input)) {
                return input;
            }
            // A single source file: synthesize a one-entry database.
            Path dir = Files.createTempDirectory("fathom-clang-db-");
            dir.toFile().deleteOnExit();
            Path db = dir.resolve("compile_commands.json");
            String content = "[\n  {\n"
                    + "    \"directory\": \"" + escape(input.getParent() == null
                            ? Path.of(".").toAbsolutePath().toString()
                            : input.getParent().toAbsolutePath().toString()) + "\",\n"
                    + "    \"command\": \"cc -c " + escape(input.getFileName().toString()) + "\",\n"
                    + "    \"file\": \"" + escape(input.toAbsolutePath().toString()) + "\"\n"
                    + "  }\n]\n";
            Files.writeString(db, content);
            db.toFile().deleteOnExit();
            return db;
        }
        if (Files.isDirectory(input)) {
            Path db = input.resolve("compile_commands.json");
            if (Files.isRegularFile(db)) {
                return db;
            }
            throw new IOException("no compile_commands.json in " + input
                    + " — the Clang backend needs a compilation database");
        }
        throw new IOException("cannot use " + input + " as a Clang project input");
    }

    /**
     * True when the file is a JSON compilation database.
     *
     * <p>The test is deliberately cheap: the first non-whitespace
     * character of a compilation database is the {@code [} that opens
     * the array of entries.  A source file never starts with one
     * &mdash; a C file cannot, and a header cannot either.</p>
     */
    private static boolean isCompilationDatabase(Path file) {
        try (java.io.InputStream in = Files.newInputStream(file)) {
            byte[] buf = new byte[64];
            int n = in.read(buf);
            for (int i = 0; i < n; i++) {
                char c = (char) (buf[i] & 0xFF);
                if (Character.isWhitespace(c)) {
                    continue;
                }
                return c == '[';
            }
            return false;
        } catch (IOException | RuntimeException ex) {
            return false;
        }
    }

    private static String escape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    /** Extra macros as an unmodifiable map (helper for the CLI). */
    public static Map<String, String> definesOf(Map<String, String> macros) {
        return macros == null ? Map.of() : Map.copyOf(macros);
    }
}
