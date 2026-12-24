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
package io.github.maijunsec.fathom.style.checks;

import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIncludeStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "include-not-at-top".
 *
 * <p>Detects: an include directive that is preceded by code - an
 * {@code #include} that does not sit in the block of directives and
 * comments at the top of the file.</p>
 *
 * <p>Covers MISRA C++:2023 rule 19.0.3: an {@code #include} shall only be
 * preceded by preprocessor directives or comments. An include in the
 * middle of the file changes the declarations the rest of the file sees,
 * so the reader has to know the header to understand the code that
 * follows it.</p>
 */
public final class IncludeNotAtTopChecker extends AbstractStyleCheck {

    /** The includes that are preceded by code. */
    private final Set<IASTNode> misplaced = Collections.newSetFromMap(
            new IdentityHashMap<>());

    public IncludeNotAtTopChecker() {
        super("include-not-at-top",
              "include directive that is not preceded only by directives or comments",
              ADVISORY, IASTPreprocessorIncludeStatement.class);
    }

    @Override
    public void init(StyleContext ctx) {
        misplaced.clear();
        int[] codeBefore = codeLineCounts(sourceOf(ctx));
        for (IASTPreprocessorStatement ps : ordered(ctx.unit())) {
            if (!(ps instanceof IASTPreprocessorIncludeStatement)) continue;
            int line = lineOf(ps);
            if (line >= 1 && line - 1 < codeBefore.length && codeBefore[line - 1] > 0) {
                misplaced.add(ps);
            }
        }
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!misplaced.contains(node)) return;
        flag(ctx, node, "include directive is preceded by code: "
                + StyleContext.textOf(node));
    }

    /**
     * The raw source of the unit.
     *
     * <p>The context carries the source when the caller supplied it; the
     * translation unit is the fallback for the callers that do not.</p>
     */
    private static String sourceOf(StyleContext ctx) {
        String source = ctx.source();
        if (source != null && !source.isEmpty()) return source;
        try {
            String raw = ctx.unit() == null ? null : ctx.unit().getRawSignature();
            return raw == null ? "" : raw;
        } catch (RuntimeException ex) {
            return "";
        }
    }

    /**
     * The number of code lines before each line of the source.
     *
     * <p>Entry {@code i} holds the number of lines that carry code among
     * the lines {@code 1} to {@code i}. A line carries code when it holds
     * something that is neither a preprocessor directive nor a comment nor
     * a literal. The scan walks the source once and keeps track of the
     * line comments, the block comments, the string literals and the
     * character literals it is inside, so a hash inside a comment does
     * not start a directive and a semicolon inside a string is not code.</p>
     */
    private static int[] codeLineCounts(String source) {
        int lines = 1;
        for (int i = 0; i < source.length(); i++) {
            if (source.charAt(i) == '\n') lines++;
        }
        int[] counts = new int[lines + 1];
        boolean[] code = new boolean[lines];
        int line = 1;
        int i = 0;
        int n = source.length();
        boolean atLineStart = true;
        boolean inDirective = false;
        boolean directiveContinues = false;
        while (i < n) {
            char c = source.charAt(i);
            if (c == '\n') {
                if (line <= lines) {
                    counts[line] = counts[line - 1] + (code[line - 1] ? 1 : 0);
                }
                line++;
                i++;
                atLineStart = true;
                if (!directiveContinues) {
                    inDirective = false;
                } else {
                    directiveContinues = false;
                }
                continue;
            }
            if (c == '\r' || c == ' ' || c == '\t' || c == '\f') {
                i++;
                continue;
            }
            if (inDirective) {
                if (c == '\\') {
                    directiveContinues = true;
                }
                i++;
                continue;
            }
            if (c == '/' && i + 1 < n && source.charAt(i + 1) == '/') {
                while (i < n && source.charAt(i) != '\n') i++;
                continue;
            }
            if (c == '/' && i + 1 < n && source.charAt(i + 1) == '*') {
                atLineStart = false;
                i += 2;
                while (i + 1 < n
                        && !(source.charAt(i) == '*' && source.charAt(i + 1) == '/')) {
                    if (source.charAt(i) == '\n') {
                        if (line <= lines) {
                            counts[line] = counts[line - 1] + (code[line - 1] ? 1 : 0);
                        }
                        line++;
                    }
                    i++;
                }
                i = Math.min(i + 2, n);
                continue;
            }
            if (c == '"' || c == '\'') {
                char quote = c;
                atLineStart = false;
                i++;
                while (i < n) {
                    char d = source.charAt(i);
                    if (d == '\\') {
                        i += 2;
                        continue;
                    }
                    if (d == quote) {
                        i++;
                        break;
                    }
                    if (d == '\n') {
                        if (line <= lines) {
                            counts[line] = counts[line - 1] + (code[line - 1] ? 1 : 0);
                        }
                        line++;
                        break;
                    }
                    i++;
                }
                continue;
            }
            if (atLineStart && c == '#') {
                inDirective = true;
                i++;
                continue;
            }
            atLineStart = false;
            code[line - 1] = true;
            i++;
        }
        if (line <= lines) {
            counts[line] = counts[line - 1] + (code[line - 1] ? 1 : 0);
        }
        return counts;
    }

    /** The preprocessor statements of the unit, in source order. */
    private static List<IASTPreprocessorStatement> ordered(IASTTranslationUnit unit) {
        IASTPreprocessorStatement[] all =
                unit == null ? null : unit.getAllPreprocessorStatements();
        if (all == null) return List.of();
        List<IASTPreprocessorStatement> out = new ArrayList<>(all.length);
        for (IASTPreprocessorStatement ps : all) {
            if (ps != null) out.add(ps);
        }
        out.sort((a, b) -> Integer.compare(lineOf(a), lineOf(b)));
        return out;
    }

    /** The line the node starts on, or 0 when it has no location. */
    private static int lineOf(IASTNode node) {
        try {
            IASTFileLocation location = node.getFileLocation();
            return location == null ? 0 : location.getStartingLineNumber();
        } catch (UnsupportedOperationException ex) {
            return 0;
        }
    }
}
