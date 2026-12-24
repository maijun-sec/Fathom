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
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Result of parsing one translation unit with the Clang backend.
 */
public final class ClangParseResult {

    /** Coarse classification of a parse result. */
    public enum Status {
        /** No issues at all. */
        OK,
        /** Preprocessor-only issues (unresolved include); the AST is still usable. */
        UNRESOLVED_INCLUDES,
        /** Hard syntax / semantic error; the AST is incomplete. */
        SYNTAX_ERROR,
        /** The parse threw an exception (e.g. the file is unreadable). */
        EXCEPTION
    }

    /**
     * One Clang diagnostic.
     *
     * @param severity {@code ignored}, {@code note}, {@code warning},
     *                 {@code error} or {@code fatal}
     * @param message  the diagnostic text
     * @param line     1-based line, or {@code -1}
     * @param column   1-based column, or {@code -1}
     * @param file     the file the diagnostic is about, or {@code ""}
     * @param system   true when the diagnostic comes from a system include
     *                 directory, i.e. from the build environment rather than
     *                 from the analysed project
     */
    public record Diagnostic(String severity, String message, int line, int column,
                             String file, boolean system) {
        /** The four-component form, kept for callers that predate the file. */
        public Diagnostic(String severity, String message, int line, int column) {
            this(severity, message, line, column, "", false);
        }

        @Override
        public String toString() {
            return "[" + severity + "] " + line + ":" + column + " " + message;
        }
    }

    private final Path sourceFile;
    private final Status status;
    private final io.github.maijunsec.fathom.clang.ast.AstTranslationUnit translationUnit;
    private final List<Diagnostic> diagnostics;
    private final Throwable exception;
    private final long parseNanos;

    public ClangParseResult(Path sourceFile,
                            Status status,
                            io.github.maijunsec.fathom.clang.ast.AstTranslationUnit translationUnit,
                            List<Diagnostic> diagnostics,
                            Throwable exception,
                            long parseNanos) {
        this.sourceFile = sourceFile;
        this.status = status;
        this.translationUnit = translationUnit;
        this.diagnostics = diagnostics == null
                ? List.of() : Collections.unmodifiableList(new ArrayList<>(diagnostics));
        this.exception = exception;
        this.parseNanos = parseNanos;
    }

    /** The parsed source file. */
    public Path sourceFile() {
        return sourceFile;
    }

    /** The coarse parse status. */
    public Status status() {
        return status;
    }

    /** The parsed translation unit, or {@code null} after an exception. */
    public io.github.maijunsec.fathom.clang.ast.AstTranslationUnit translationUnit() {
        return translationUnit;
    }

    /** The diagnostics Clang reported. */
    public List<Diagnostic> diagnostics() {
        return diagnostics;
    }

    /** The exception that killed the parse, or {@code null}. */
    public Throwable exception() {
        return exception;
    }

    /** Wall-clock parse time in nanoseconds. */
    public long parseNanos() {
        return parseNanos;
    }

    @Override
    public String toString() {
        return "ClangParseResult(" + sourceFile + ", " + status + ")";
    }
}
