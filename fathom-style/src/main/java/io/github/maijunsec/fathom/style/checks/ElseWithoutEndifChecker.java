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
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorElseStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorEndifStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIfdefStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIfndefStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;
import io.github.maijunsec.fathom.tac.ir.SourceLocation;

/**
 * Content-derived rule id: "else-without-endif".
 *
 * <p>Detects: a conditional-compilation branch that is not closed in the
 * file that opens it - an {@code #else} whose group never reaches an
 * {@code #endif}, and an {@code #endif} that closes a group opened in
 * another file.</p>
 *
 * <p>Covers MISRA C++:2023 rule 19.1.2: the {@code #else}, {@code #elif}
 * and {@code #endif} directives belong to the same file as the
 * {@code #if} they belong to. A group that spans two files makes the
 * meaning of the file depend on the order in which the files are read,
 * and a group that is never closed at all is a preprocessor error.</p>
 */
public final class ElseWithoutEndifChecker extends AbstractStyleCheck {

    /** The lines of the {@code #else} directives whose group is never closed. */
    private final Set<Integer> unclosedElseLines = new LinkedHashSet<>();

    /** The lines of the {@code #endif} directives that close no local group. */
    private final List<Integer> strayEndifLines = new ArrayList<>();

    public ElseWithoutEndifChecker() {
        super("else-without-endif", "#else without a matching #endif",
              REQUIRED,
              IASTPreprocessorElseStatement.class,
              IASTPreprocessorEndifStatement.class);
    }

    @Override
    public void init(StyleContext ctx) {
        unclosedElseLines.clear();
        strayEndifLines.clear();

        // The groups that the parser recorded but never closed.
        List<List<IASTPreprocessorStatement>> stack = new ArrayList<>();
        for (IASTPreprocessorStatement ps : ordered(ctx.unit())) {
            if (isOpen(ps)) {
                stack.add(new ArrayList<>());
            }
            if (!stack.isEmpty()) {
                stack.get(stack.size() - 1).add(ps);
            }
            if (ps instanceof IASTPreprocessorEndifStatement && !stack.isEmpty()) {
                stack.remove(stack.size() - 1);
            }
        }
        for (List<IASTPreprocessorStatement> group : stack) {
            for (IASTPreprocessorStatement ps : group) {
                if (ps instanceof IASTPreprocessorElseStatement) {
                    unclosedElseLines.add(lineOf(ps));
                }
            }
        }

        // The #endif directives that close a group opened in another file.
        // The parser drops those, so they are only visible in the text.
        int depth = 0;
        for (Directive directive : directives(sourceOf(ctx))) {
            if (isOpenKeyword(directive.keyword())) {
                depth++;
            } else if ("endif".equals(directive.keyword())) {
                if (depth == 0) {
                    strayEndifLines.add(directive.line());
                } else {
                    depth--;
                }
            }
        }
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorElseStatement)) return;
        if (!unclosedElseLines.contains(lineOf(node))) return;
        flag(ctx, node, "#else without a matching #endif: "
                + StyleContext.textOf(node));
    }

    /**
     * The {@code #endif} directives that close no local group.
     *
     * <p>The parser does not record an unbalanced {@code #endif} as a
     * statement, so this half of the rule can only be reported once the
     * walk over the statements is done.</p>
     */
    @Override
    public void finish(StyleContext ctx) {
        for (Integer line : strayEndifLines) {
            report(ctx, line, "#endif without a matching #if in this file");
        }
    }

    /** Record a finding on a line the source carries. */
    private void report(StyleContext ctx, int line, String message) {
        SourceLocation location = new SourceLocation.Builder(ctx.file(), line, 1)
                .end(line, 2).build();
        ctx.report(new Finding(kind(), severity(), message,
                /* function */ null,
                /* atInstruction */ null,
                location,
                /* counterexample */ null,
                ruleId()));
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

    /** Whether the statement opens a conditional-compilation group. */
    private static boolean isOpen(IASTPreprocessorStatement ps) {
        return ps instanceof IASTPreprocessorIfStatement
                || ps instanceof IASTPreprocessorIfdefStatement
                || ps instanceof IASTPreprocessorIfndefStatement;
    }

    /** Whether the directive keyword opens a conditional-compilation group. */
    private static boolean isOpenKeyword(String keyword) {
        return "if".equals(keyword) || "ifdef".equals(keyword)
                || "ifndef".equals(keyword);
    }

    /** One directive line of the source. */
    private record Directive(String keyword, int line) {}

    /**
     * The directive lines of the source, in order.
     *
     * <p>A directive is a line whose first non-blank character is a hash.
     * A line that ends in a backslash continues the directive, so the
     * continuation lines are skipped.</p>
     */
    private static List<Directive> directives(String source) {
        List<Directive> out = new ArrayList<>();
        if (source == null) return out;
        String[] lines = source.split("\r\n|\n|\r", -1);
        boolean continuing = false;
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            if (continuing) {
                continuing = line.endsWith("\\");
                continue;
            }
            String trimmed = line.trim();
            if (!trimmed.startsWith("#")) continue;
            String rest = trimmed.substring(1).trim();
            int start = 0;
            while (start < rest.length() && !Character.isLetter(rest.charAt(start))) {
                start++;
            }
            int end = start;
            while (end < rest.length() && Character.isLetter(rest.charAt(end))) {
                end++;
            }
            continuing = trimmed.endsWith("\\");
            out.add(new Directive(rest.substring(start, end), i + 1));
        }
        return out;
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
        out.sort(Comparator.comparingInt(ElseWithoutEndifChecker::lineOf));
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
