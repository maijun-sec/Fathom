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

import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;
import io.github.maijunsec.fathom.tac.ir.SourceLocation;

/**
 * Content-derived rule id: "trigraph".
 *
 * <p>Detects: a trigraph sequence in the source, that is two question
 * marks followed by one of the characters that the language replaces.</p>
 *
 * <p>The replacement happens before the source is parsed, so a trigraph
 * that was meant as text turns into a punctuator: {@code ??=} becomes a
 * hash, {@code ??(} becomes an opening bracket. C++17 removed the
 * trigraphs, but a source file that still carries them says something the
 * reader does not see.</p>
 *
 * <p>The rule reads the source as it was written and skips the comments
 * and the literals, so a trigraph that only appears inside a string or a
 * comment is not reported.</p>
 */
public final class TrigraphChecker extends AbstractStyleCheck {

    /** The characters that turn a double question mark into a trigraph. */
    private static final String TRIGRAPH_TAILS = "=/'()!<>-";

    public TrigraphChecker() {
        super("trigraph", "trigraph sequence in the source",
              ADVISORY, IASTNode.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTTranslationUnit unit)) return;
        String source = unit.getRawSignature();
        if (source == null) return;
        scan(source, ctx);
    }

    /** Walk the source and report every trigraph that is not in a comment or a literal. */
    private void scan(String source, StyleContext ctx) {
        int line = 1;
        int i = 0;
        int length = source.length();
        while (i < length) {
            char c = source.charAt(i);
            if (c == '\n') {
                line++;
                i++;
                continue;
            }
            if (c == '/' && i + 1 < length && source.charAt(i + 1) == '/') {
                i = endOfLineComment(source, i);
                continue;
            }
            if (c == '/' && i + 1 < length && source.charAt(i + 1) == '*') {
                i = endOfBlockComment(source, i);
                continue;
            }
            if (c == '"' || c == '\'') {
                i = endOfLiteral(source, i);
                continue;
            }
            if (c == '?' && i + 2 < length && source.charAt(i + 1) == '?'
                    && TRIGRAPH_TAILS.indexOf(source.charAt(i + 2)) >= 0) {
                report(ctx, line, source.substring(i, i + 3));
                i += 3;
                continue;
            }
            i++;
        }
    }

    /** The offset just after the line comment that starts at {@code start}. */
    private static int endOfLineComment(String source, int start) {
        int i = start + 2;
        while (i < source.length() && source.charAt(i) != '\n') i++;
        return i;
    }

    /** The offset just after the block comment that starts at {@code start}. */
    private static int endOfBlockComment(String source, int start) {
        int i = start + 2;
        while (i + 1 < source.length()) {
            if (source.charAt(i) == '*' && source.charAt(i + 1) == '/') return i + 2;
            i++;
        }
        return source.length();
    }

    /** The offset just after the literal that starts at {@code start}. */
    private static int endOfLiteral(String source, int start) {
        char quote = source.charAt(start);
        int i = start + 1;
        while (i < source.length()) {
            char c = source.charAt(i);
            if (c == '\\' && i + 1 < source.length()) {
                i += 2;
                continue;
            }
            if (c == quote) return i + 1;
            if (c == '\n') return i;
            i++;
        }
        return source.length();
    }

    /** Record a finding on the line the trigraph stands on. */
    private void report(StyleContext ctx, int line, String text) {
        SourceLocation location = new SourceLocation.Builder(ctx.file(), line, 1)
                .end(line, 2).build();
        ctx.report(new Finding(kind(), severity(), "trigraph sequence: " + text,
                /* function */ null,
                /* atInstruction */ null,
                location,
                /* counterexample */ null,
                ruleId()));
    }
}
