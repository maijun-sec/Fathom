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

import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "inconsistent-tab-indent".
 *
 * <p>Detects: a file that mixes tab and space indentation.</p>
 *
 * <p>Two files that are indented the same way look the same; a file that
 * uses tabs in one place and spaces in another does not, and the editor
 * shows it differently than the author sees it. The rule looks at the
 * leading whitespace of every line: a file has to indent with tabs
 * throughout or with spaces throughout.</p>
 *
 * <p>The finding is reported on the first line whose indentation differs
 * from the indentation of the first indented line. When no node of the tree
 * starts on that line, the translation unit itself carries the finding.</p>
 */
public final class InconsistentIndentChecker extends AbstractStyleCheck {

    public InconsistentIndentChecker() {
        super("inconsistent-tab-indent", "file mixes tab and space indentation",
              ADVISORY, IASTNode.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        // The indentation is read from the source text in finish.
    }

    @Override
    public void finish(StyleContext ctx) {
        List<String> lines = ctx.sourceLines();
        if (lines.isEmpty()) return;
        char reference = 0;
        char other = 0;
        int otherLine = 0;
        for (int i = 0; i < lines.size(); i++) {
            char kind = indentKind(lines.get(i));
            if (kind == 0) continue;
            if (reference == 0) {
                reference = kind;
            } else if (kind != reference && other == 0) {
                other = kind;
                otherLine = i + 1;
            }
        }
        if (other == 0) return;
        IASTNode node = nodeOnLine(ctx.unit(), otherLine);
        flag(ctx, node, "inconsistent indentation on line " + otherLine
                + ": the file mixes tab and space indentation");
    }

    /**
     * The kind of the leading whitespace of a line: a tab, a space, or
     * nothing at all when the line is not indented.
     */
    private static char indentKind(String line) {
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '\t') return '\t';
            if (c == ' ') return ' ';
            return 0;
        }
        return 0;
    }

    /** The first node of the tree that starts on the given line. */
    private static IASTNode nodeOnLine(IASTNode root, int line) {
        IASTNode[] children;
        try {
            children = root.getChildren();
        } catch (RuntimeException ex) {
            return root;
        }
        if (children == null) return root;
        for (IASTNode child : children) {
            if (child == null) continue;
            if (startsOn(child, line)) return child;
        }
        return root;
    }

    /** True when the node starts on the given line. */
    private static boolean startsOn(IASTNode node, int line) {
        try {
            IASTFileLocation location = node.getFileLocation();
            if (location == null) return false;
            return location.getStartingLineNumber() == line;
        } catch (RuntimeException ex) {
            return false;
        }
    }
}
