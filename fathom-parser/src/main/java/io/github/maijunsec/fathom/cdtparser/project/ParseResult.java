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

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

import org.eclipse.cdt.core.dom.ast.IASTProblem;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

/**
 * Result of parsing one translation unit: the resulting AST, all collected
 * diagnostics, and a coarse {@link Status} classification.
 *
 * <p>Diagnostics are collected from two sources:</p>
 * <ol>
 *   <li>{@link IASTTranslationUnit#getPreprocessorProblems()} --
 *       problems reported during preprocessing (e.g. unresolved
 *       {@code #include}).</li>
 *   <li>A {@link org.eclipse.cdt.core.dom.ast.ASTVisitor} that walks the
 *       AST, collecting {@link IASTProblem} nodes embedded in the tree
 *       (e.g. syntax errors in expressions / declarations).</li>
 * </ol>
 *
 * <p>A translation unit is considered {@link Status#OK} when neither source
 * has any problem; otherwise its {@link Status} reflects whether the failure
 * is a hard parse error or just unresolved includes (non-fatal when modeled
 * system headers are in use).</p>
 */
public final class ParseResult {

    /** Coarse classification of a parse result. */
    public enum Status {
        /** No issues at all. */
        OK,
        /** Preprocessor-only issues (unresolved include); AST is still usable. */
        UNRESOLVED_INCLUDES,
        /** Hard syntax / semantic error; AST is incomplete. */
        SYNTAX_ERROR,
        /** Parse threw an exception (e.g. file unreadable). */
        EXCEPTION
    }

    /** A single diagnostic (preprocessor or AST node problem). */
    public static final class Diagnostic {
        public final Kind kind;
        public final String message;
        public final String file;       // may be null for preprocessor problems
        public final int line;
        public final int column;

        public enum Kind { PREPROCESSOR, NODE }

        public Diagnostic(Kind kind, String message, String file, int line, int column) {
            this.kind = kind;
            this.message = message;
            this.file = file;
            this.line = line;
            this.column = column;
        }

        @Override
        public String toString() {
            String loc = (file != null ? file : "<unknown>");
            return String.format("[%s] %s:%d:%d: %s", kind, loc, line, column, message);
        }
    }

    public final Path sourceFile;
    public final Status status;
    public final IASTTranslationUnit translationUnit;  // may be null on EXCEPTION
    public final List<Diagnostic> diagnostics;
    public final Throwable exception;                  // null unless status == EXCEPTION
    public final long parseNanos;

    public ParseResult(Path sourceFile,
                       Status status,
                       IASTTranslationUnit tu,
                       List<Diagnostic> diagnostics,
                       Throwable exception,
                       long parseNanos) {
        this.sourceFile = Objects.requireNonNull(sourceFile);
        this.status = Objects.requireNonNull(status);
        this.translationUnit = tu;
        this.diagnostics = diagnostics == null
            ? Collections.emptyList()
            : Collections.unmodifiableList(new ArrayList<>(diagnostics));
        this.exception = exception;
        this.parseNanos = parseNanos;
    }

    /** Convenience: a synthetic "skip" result with no diagnostics. */
    public static ParseResult ok(Path file, IASTTranslationUnit tu, long nanos) {
        return new ParseResult(file, Status.OK, tu, Collections.emptyList(), null, nanos);
    }

    public boolean isUsable() {
        return status == Status.OK || status == Status.UNRESOLVED_INCLUDES;
    }

    public int diagnosticCount() { return diagnostics.size(); }

    public long parseMillis() { return parseNanos / 1_000_000L; }

    /** Pull a flat list of diagnostics from the TU's preprocessor + AST walks. */
    public static List<Diagnostic> collect(IASTTranslationUnit tu) {
        List<Diagnostic> out = new ArrayList<>();
        if (tu == null) return out;
        for (IASTProblem p : tu.getPreprocessorProblems()) {
            int line = safeGet(() -> p.getSourceLineNumber(), -1);
            out.add(new Diagnostic(
                Diagnostic.Kind.PREPROCESSOR,
                p.getMessage(),
                safeGet(() -> {
                    var loc = p.getFileLocation();
                    return loc == null ? null : loc.getFileName();
                }, null),
                line,
                -1));
        }
        // AST node-level problems (collected via a throwaway visitor).
        org.eclipse.cdt.core.dom.ast.ASTVisitor v =
            new org.eclipse.cdt.core.dom.ast.ASTVisitor() {
                @Override
                public int visit(IASTProblem p) {
                    int line = safeGet(() -> p.getSourceLineNumber(), -1);
                    String file = safeGet(() -> {
                        var loc = p.getFileLocation();
                        return loc == null ? null : loc.getFileName();
                    }, null);
                    out.add(new Diagnostic(
                        Diagnostic.Kind.NODE, p.getMessage(), file, line, -1));
                    return org.eclipse.cdt.core.dom.ast.ASTVisitor.PROCESS_CONTINUE;
                }
            };
        v.shouldVisitProblems = true;
        tu.accept(v);
        return out;
    }

    private static <T> T safeGet(java.util.function.Supplier<T> s, T fallback) {
        try { return s.get(); } catch (Throwable ignored) { return fallback; }
    }
}
