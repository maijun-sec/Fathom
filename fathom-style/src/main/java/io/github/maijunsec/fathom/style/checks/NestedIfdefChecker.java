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
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorEndifStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIfdefStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIfndefStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "nested-ifdef".
 *
 * <p>Detects: a conditional-compilation directive that sits inside
 * another conditional-compilation directive.</p>
 *
 * <p>One level of conditional compilation is a decision the reader can
 * follow. A second level inside it means the code that is compiled
 * depends on two independent switches at once, and the reader has to
 * hold both of them in their head to know which branch is live.</p>
 *
 * <p>Every conditional directive that is inside another one is reported,
 * so a group of three nested directives produces two findings - the two
 * that are nested.</p>
 */
public final class NestedIfdefChecker extends AbstractStyleCheck {

    /** The nesting depth of each conditional directive of the current file. */
    private final Map<IASTNode, Integer> depths = new IdentityHashMap<>();

    public NestedIfdefChecker() {
        super("nested-ifdef", "nested conditional compilation",
              ADVISORY,
              IASTPreprocessorIfdefStatement.class,
              IASTPreprocessorIfndefStatement.class,
              IASTPreprocessorIfStatement.class);
    }

    @Override
    public void init(StyleContext ctx) {
        depths.clear();
        int depth = 0;
        for (IASTPreprocessorStatement ps : ordered(ctx.unit())) {
            if (isOpen(ps)) {
                depths.put(ps, depth);
                depth++;
            } else if (ps instanceof IASTPreprocessorEndifStatement) {
                if (depth > 0) depth--;
            }
        }
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        Integer depth = depths.get(node);
        if (depth == null || depth <= 0) return;
        flag(ctx, node, "conditional compilation nested " + depth
                + " level(s) deep: " + StyleContext.textOf(node));
    }

    /** Whether the statement opens a conditional-compilation group. */
    private static boolean isOpen(IASTPreprocessorStatement ps) {
        return ps instanceof IASTPreprocessorIfStatement
                || ps instanceof IASTPreprocessorIfdefStatement
                || ps instanceof IASTPreprocessorIfndefStatement;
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
        out.sort(Comparator.comparingInt(NestedIfdefChecker::lineOf));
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
