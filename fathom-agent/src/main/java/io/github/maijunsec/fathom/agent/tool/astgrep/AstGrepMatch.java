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
package io.github.maijunsec.fathom.agent.tool.astgrep;

import org.eclipse.cdt.core.dom.ast.IASTNode;

import java.nio.file.Path;

/**
 * One match emitted by {@link AstGrepTool}. Mirrors the opencode
 * ast-grep {@code Match} shape (file / range / text).
 *
 * <p>Coordinates are 1-based line numbers. CDT's
 * {@code IASTFileLocation} only carries offsets and line numbers;
 * column counts are not exposed cheaply, so the column fields are
 * set to 0 unless the tool computed them. Consumers should treat
 * column 0 as "match starts at the start of the source range".</p>
 */
public record AstGrepMatch(
        Path file,
        int startLine,
        int endLine,
        String matchedText,
        String enclosingKind) {

    public AstGrepMatch {
        if (matchedText == null) matchedText = "";
        if (enclosingKind == null) enclosingKind = "";
        if (startLine < 1) startLine = 1;
        if (endLine   < startLine) endLine = startLine;
    }

    /** Pretty form: {@code "file:startLine (enclosingKind) text"}. */
    @Override
    public String toString() {
        return file + ":" + startLine + " (" + enclosingKind + ") " + matchedText;
    }

    /**
     * Build from a CDT AST node — extracts file + line range + raw
     * text. The line range comes from
     * {@link org.eclipse.cdt.core.dom.ast.IASTFileLocation}.
     */
    public static AstGrepMatch fromNode(Path file, IASTNode node, String kind) {
        int startLine;
        int endLine;
        try {
            startLine = node.getFileLocation().getStartingLineNumber();
            endLine   = Math.max(startLine,
                    node.getFileLocation().getEndingLineNumber());
        } catch (RuntimeException re) {
            startLine = 1;
            endLine = 1;
        }
        return new AstGrepMatch(
                file,
                startLine,
                endLine,
                node.getRawSignature(),
                kind);
    }
}
