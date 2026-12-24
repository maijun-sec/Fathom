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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorElifStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorElseStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;
import io.github.maijunsec.fathom.tac.ir.SourceLocation;

/**
 * Content-derived rule id: "else-after-else".
 *
 * <p>Detects: a conditional-compilation branch whose group was opened in
 * another file - an {@code #else} or an {@code #elif} that no {@code #if}
 * of this file opens.</p>
 *
 * <p>Covers MISRA C++:2023 rule 19.1.2: the {@code #else}, {@code #elif}
 * and {@code #endif} directives belong to the same file as the {@code #if}
 * they belong to. A group that spans two files makes the meaning of the
 * file depend on the order in which the files are read.</p>
 *
 * <p>The rule reads the directives from the text of the file, because the
 * parser does not record a branch whose group was opened elsewhere. The
 * mirror half of the clause - a branch whose group is never closed in this
 * file - belongs to the else-without-endif rule.</p>
 */
public final class ElseAfterElseChecker extends AbstractStyleCheck {

    /** The lines of the branches whose group was opened in another file. */
    private final Set<Integer> foreignBranches = new LinkedHashSet<>();

    /** The lines of the branches the parser recorded. */
    private final Set<Integer> recordedLines = new LinkedHashSet<>();

    public ElseAfterElseChecker() {
        super("else-after-else", "#else or #elif of a group opened in another file",
              REQUIRED, IASTPreprocessorElseStatement.class,
              IASTPreprocessorElifStatement.class);
    }

    @Override
    public void init(StyleContext ctx) {
        foreignBranches.clear();
        recordedLines.clear();
        for (IASTPreprocessorStatement ps : statements(ctx.unit())) {
            if (ps == null) continue;
            int line = lineOf(ps);
            if (line > 0) recordedLines.add(line);
        }
        int depth = 0;
        for (Directive directive : directives(sourceOf(ctx))) {
            if (isOpenKeyword(directive.keyword())) {
                depth++;
                continue;
            }
            if ("endif".equals(directive.keyword())) {
                if (depth > 0) depth--;
                continue;
            }
            if (!"else".equals(directive.keyword())
                    && !"elif".equals(directive.keyword())) {
                continue;
            }
            // no group of this file is open, so the branch belongs to a
            // group that another file opened
            if (depth == 0) foreignBranches.add(directive.line());
        }
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorElseStatement)
                && !(node instanceof IASTPreprocessorElifStatement)) {
            return;
        }
        int line = lineOf(node);
        if (!foreignBranches.contains(line)) return;
        flag(ctx, node, "#else or #elif of a group opened in another file");
    }

    /**
     * The branches the parser did not record.
     *
     * <p>An unbalanced {@code #else} is not a statement of the tree, so it
     * can only be reported once the walk over the statements is done.</p>
     */
    @Override
    public void finish(StyleContext ctx) {
        for (Integer line : foreignBranches) {
            if (recordedLines.contains(line)) continue;
            report(ctx, line, "#else or #elif of a group opened in another file");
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

    /** The preprocessor statements of the unit. */
    private static List<IASTPreprocessorStatement> statements(IASTTranslationUnit unit) {
        IASTPreprocessorStatement[] all =
                unit == null ? null : unit.getAllPreprocessorStatements();
        if (all == null) return List.of();
        List<IASTPreprocessorStatement> out = new ArrayList<>(all.length);
        for (IASTPreprocessorStatement ps : all) {
            if (ps != null) out.add(ps);
        }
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
