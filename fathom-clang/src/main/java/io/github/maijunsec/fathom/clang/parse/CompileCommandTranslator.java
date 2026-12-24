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

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import io.github.maijunsec.fathom.cdtparser.compiledb.CompilationDatabase;
import io.github.maijunsec.fathom.clang.sidecar.ClangRequest;
import io.github.maijunsec.fathom.tac.ir.SourceLanguage;

/**
 * Turns a compile-database entry into the argument list libclang expects.
 *
 * <h3>The database is already in clang's spelling</h3>
 *
 * <p>The entry this class reads comes from a compilation database that
 * the compile-command capture tool has already translated: its
 * arguments are clang arguments, produced by that tool's switch table
 * rather than by a second copy of it here.  That is the whole point of
 * the arrangement &mdash; a second, hand-written translation of the
 * compiler's option syntax is a second set of bugs, and the bugs it
 * had were silent ones: a separated {@code /D NAME} lost its value, a
 * separated {@code /I dir} lost its directory.</p>
 *
 * <p>So this class no longer translates anything.  What it does is the
 * part that is about <em>libclang</em> rather than about compilers:</p>
 *
 * <ul>
 *   <li>drop the options a parse-only run does not want ({@code -o},
 *       the dependency-file options, {@code -E} ...);</li>
 *   <li>drop the source file, because libclang is given the
 *       translation unit separately and a second one makes it load a
 *       second unit;</li>
 *   <li>pass the entry's working directory on as
 *       {@code -working-directory}, so that a relative include path
 *       resolves against the directory the compiler was invoked in
 *       rather than against whatever directory the JVM happens to run
 *       in;</li>
 *   <li>pin the target triple (see {@link TargetTriples});</li>
 *   <li>work out whether the translation unit is C or C++.</li>
 * </ul>
 *
 * <h3>C and C++ are two languages</h3>
 *
 * <p>The language is decided by the <b>driver</b> the translated
 * command names, because the driver is the compiler's own statement
 * about the translation unit: {@code clang} compiles C, {@code clang++}
 * compiles C++.  A forced language ({@code -x c++}) overrides it, and
 * the file name is the last resort.</p>
 */
public final class CompileCommandTranslator {

    private CompileCommandTranslator() {}

    /** Arguments that take a separate value. */
    private static final List<String> VALUE_FLAGS = List.of(
            "-I", "-isystem", "-iquote", "-idirafter", "-include",
            "-imacros", "-D", "-U", "-x", "-target", "-Xclang",
            "--sysroot", "-resource-dir", "-isysroot", "-F",
            "-iframework", "-B", "-L");

    /**
     * Flags that are meaningless (or harmful) for a parse-only run.
     *
     * <p>{@code -E} is the harmful one: it asks for the preprocessed
     * output, and libclang would then produce no AST at all.  The
     * dependency-file options ask for a file listing, not a
     * translation unit.</p>
     */
    private static final List<String> DROPPED = List.of(
            "-c", "-S", "-E", "-M", "-MM", "-MD", "-MMD", "-MP",
            "-fdiagnostics-color", "-fno-color-diagnostics",
            "--serialize-diagnostics");

    /** Flags whose value is dropped together with the flag. */
    private static final List<String> VALUE_DROPPED = List.of(
            "-o", "-MF", "-MT", "-MQ", "-dumpbase", "-aux-info");

    /**
     * Build a request for one compile-database entry.
     *
     * @param entry        the compile-database entry
     * @param extraDefines macros added on top of the entry's own
     * @param extraIncludes include directories added on top of the entry's
     */
    public static ClangRequest toRequest(CompilationDatabase.Entry entry,
                                          Map<String, String> extraDefines,
                                          List<Path> extraIncludes) {
        return toRequest(entry, extraDefines, extraIncludes, null);
    }

    /**
     * Build a request for one compile-database entry.
     *
     * @param entry        the compile-database entry
     * @param extraDefines macros added on top of the entry's own
     * @param extraIncludes include directories added on top of the entry's
     * @param targetOverride the Clang target triple to force, or {@code null}
     *                       to derive it from the entry's compiler
     */
    public static ClangRequest toRequest(CompilationDatabase.Entry entry,
                                          Map<String, String> extraDefines,
                                          List<Path> extraIncludes,
                                          String targetOverride) {
        List<String> raw = rawArguments(entry);
        List<String> args = new ArrayList<>();
        Map<String, String> defines = new LinkedHashMap<>();
        SourceLanguage language = null;

        String directory = entry.directory;
        if (directory != null && !directory.isBlank()) {
            args.add("-working-directory");
            args.add(directory);
        }

        for (int i = 0; i < raw.size(); i++) {
            String arg = raw.get(i);
            if (arg == null || arg.isEmpty()) {
                continue;
            }
            // argv[0] is the compiler.  It is not an argument for
            // libclang, but it is the compiler's own statement about
            // the language of the translation unit.
            if (i == 0 && !arg.startsWith("-")) {
                language = SourceLanguage.fromDriver(arg);
                continue;
            }
            // The source file is passed separately by libclang.  It
            // may be spelled relative to the entry's working
            // directory, so it cannot be matched by string equality
            // alone — passing it as an argument makes libclang try to
            // load a second translation unit and fail.
            if (!arg.startsWith("-") && isSourceFile(arg, entry)) {
                continue;
            }
            if (DROPPED.contains(arg)) {
                continue;
            }
            if (VALUE_DROPPED.contains(arg)) {
                i++; // skip the value too
                continue;
            }
            if (arg.startsWith("-o") && arg.length() > 2) {
                continue;
            }
            if (arg.startsWith("-D")) {
                // The macro stays in the argument list, in its own
                // place.  Moving it into a map would put every
                // definition at the end, and the order matters: a
                // "-D X -U X" leaves X undefined, while a "-D X -U X
                // -D X" leaves it defined.
                args.add(arg);
                continue;
            }
            if (arg.startsWith("-U")) {
                args.add(arg);
                continue;
            }
            if (arg.equals("-x")) {
                if (i + 1 < raw.size()) {
                    // A forced language is the compiler's own
                    // statement about the translation unit, so it
                    // overrides what the driver says.
                    language = SourceLanguage.fromForcedLanguage(raw.get(i + 1));
                    args.add(arg);
                    args.add(raw.get(i + 1));
                    i++;
                }
                continue;
            }
            if (VALUE_FLAGS.contains(arg)) {
                if (i + 1 < raw.size()) {
                    String value = raw.get(i + 1);
                    args.add(arg);
                    args.add(value);
                    i++;
                }
                continue;
            }
            args.add(arg);
        }

        if (extraDefines != null) {
            defines.putAll(extraDefines);
        }
        List<String> includes = new ArrayList<>();
        if (extraIncludes != null) {
            for (Path p : extraIncludes) {
                includes.add(p.toAbsolutePath().toString());
            }
        }

        // R612: pin the target triple.  libclang otherwise predefines the
        // macros of the host it was built for, which makes the parse see a
        // different program than the compiler that produced the database
        // saw (see TargetTriples for the details).  An entry that already
        // names a target keeps it.
        String target = targetOverride;
        if (target == null || target.isBlank()) {
            // An entry that already names a target keeps it; asking the
            // compiler would be wasted work.
            if (!hasTarget(args)) {
                target = TargetTriples.infer(entry);
            }
        } else {
            // An explicit override is the user's word: a malformed triple
            // makes libclang drop the whole translation unit, so it is
            // rejected here instead of silently emptying the analysis.
            target = TargetTriples.requireValidTriple(target);
        }
        if (target != null && !target.isBlank() && !hasTarget(args)) {
            args.add("-target");
            args.add(target);
        }

        // R613: reproduce the build's *header* environment.  The compiler's
        // own system include directories are handed to libclang as
        // -isystem, so the parse sees the headers the build saw.  Without
        // them the backend falls back on the modelled headers, and a model
        // that disagrees with the build deletes code instead of reporting a
        // problem (see CompilerIncludePaths for the curl example).
        for (Path dir : CompilerIncludePaths.of(entry)) {
            args.add("-isystem");
            args.add(dir.toString());
        }

        String file = entry.absoluteFile != null ? entry.absoluteFile : entry.file;
        if (language == null) {
            language = SourceLanguage.fromFileName(file);
        }
        return new ClangRequest(file, args, defines, includes, language.id());
    }

    /**
     * True when an argument names the translation unit's source file.
     *
     * <p>The argument may be absolute, relative to the entry's working
     * directory, or just the file name; all three spellings are
     * recognised.</p>
     */
    static boolean isSourceFile(String arg, CompilationDatabase.Entry entry) {
        String file = entry.absoluteFile != null ? entry.absoluteFile : entry.file;
        if (file == null) {
            return false;
        }
        Path target = normalize(file, entry.directory);
        Path candidate = normalize(arg, entry.directory);
        if (target != null && target.equals(candidate)) {
            return true;
        }
        // Same file name in a different directory is still the source file
        // for the common "compile from the source directory" layout.
        Path fileName = target == null ? null : target.getFileName();
        Path argName = candidate == null ? null : candidate.getFileName();
        return fileName != null && fileName.equals(argName)
                && candidate != null && candidate.getParent() != null
                && target != null && target.getParent() != null
                && candidate.getParent().equals(target.getParent());
    }

    /** Resolve a path against a working directory, tolerating nulls. */
    private static Path normalize(String path, String directory) {
        if (path == null || path.isBlank()) {
            return null;
        }
        try {
            Path p = Path.of(path);
            if (!p.isAbsolute() && directory != null && !directory.isBlank()) {
                p = Path.of(directory).resolve(p);
            }
            return p.normalize().toAbsolutePath();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /** The raw argv of an entry, from {@code arguments} or {@code command}. */
    public static List<String> rawArguments(CompilationDatabase.Entry entry) {
        if (entry.arguments != null && !entry.arguments.isEmpty()) {
            return entry.arguments;
        }
        if (entry.command != null && !entry.command.isBlank()) {
            return tokenize(entry.command);
        }
        return List.of();
    }

    /** True when the argument list already pins a target triple. */
    static boolean hasTarget(List<String> args) {
        if (args == null) {
            return false;
        }
        for (String a : args) {
            if (a == null) {
                continue;
            }
            if (a.equals("-target") || a.equals("--target")
                    || a.startsWith("-target=") || a.startsWith("--target=")) {
                return true;
            }
        }
        return false;
    }

    /** Split a shell-ish command string into argv, honouring quotes. */
    static List<String> tokenize(String command) {
        List<String> out = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        boolean inToken = false;
        char quote = 0;
        for (int i = 0; i < command.length(); i++) {
            char c = command.charAt(i);
            if (quote != 0) {
                if (c == quote) {
                    quote = 0;
                } else {
                    current.append(c);
                }
                continue;
            }
            if (c == '"' || c == '\'') {
                quote = c;
                inToken = true;
                continue;
            }
            if (Character.isWhitespace(c)) {
                if (inToken) {
                    out.add(current.toString());
                    current.setLength(0);
                    inToken = false;
                }
                continue;
            }
            current.append(c);
            inToken = true;
        }
        if (inToken) {
            out.add(current.toString());
        }
        return out;
    }

    /** The TAC language of a {@code -x} value. */
    static String languageOf(String xValue) {
        return SourceLanguage.fromForcedLanguage(xValue).id();
    }

    /** The TAC language implied by a file name. */
    public static String languageOfFile(String file) {
        return SourceLanguage.fromFileName(file).id();
    }

    /** The file name of a path, lower-cased, for diagnostics. */
    static String baseName(String file) {
        if (file == null) {
            return "";
        }
        return Paths.get(file).getFileName().toString().toLowerCase(Locale.ROOT);
    }
}
