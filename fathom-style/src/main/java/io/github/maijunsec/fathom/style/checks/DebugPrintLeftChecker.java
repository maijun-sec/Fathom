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
import java.util.Set;
import java.util.regex.Pattern;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpressionStatement;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "debug-print-left".
 *
 * <p>Detects: a print statement that carries a debug marker and was left in
 * the source.</p>
 *
 * <p>The rule fires on a call to a C print function ({@code printf},
 * {@code puts}, {@code fprintf}, {@code perror}) or on a write to a standard
 * stream ({@code std::cout}, {@code std::cerr}, {@code std::clog}) whose
 * text carries a debug marker: {@code DEBUG}, {@code TRACE}, {@code TODO},
 * {@code XXX}, {@code dbg} or {@code HACK}.</p>
 *
 * <p>The marker is what separates a debug print from an ordinary log
 * message - without it the rule would report every line the program prints.
 * The markers are matched case-insensitively on word boundaries.</p>
 */
public final class DebugPrintLeftChecker extends AbstractStyleCheck {

    /** The C print functions the rule watches. */
    private static final Set<String> PRINT_FUNCTIONS = Set.of(
            "printf", "puts", "fprintf", "perror");

    /** The standard streams the rule watches. */
    private static final Set<String> STREAMS = Set.of(
            "std::cout", "cout", "std::cerr", "cerr", "std::clog", "clog");

    /** The debug markers. */
    private static final List<String> MARKERS = List.of(
            "DEBUG", "TRACE", "TODO", "XXX", "dbg", "HACK");

    public DebugPrintLeftChecker() {
        super("debug-print-left", "debug print statement left in the source",
              ADVISORY, IASTExpressionStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTExpressionStatement statement)) return;
        IASTExpression expression = statement.getExpression();
        if (expression == null) return;
        if (expression instanceof IASTFunctionCallExpression call) {
            checkCall(ctx, statement, call);
            return;
        }
        if (expression instanceof IASTBinaryExpression binary) {
            checkStreamWrite(ctx, statement, binary);
        }
    }

    /** A call to one of the C print functions. */
    private void checkCall(StyleContext ctx, IASTExpressionStatement statement,
                                  IASTFunctionCallExpression call) {
        IASTExpression callee = call.getFunctionNameExpression();
        if (callee == null) return;
        String name = calleeName(callee);
        if (name == null || !PRINT_FUNCTIONS.contains(name)) return;
        for (IASTInitializerClause argument : call.getArguments()) {
            String text = stringText(argument);
            if (text == null) continue;
            String marker = markerIn(text);
            if (marker != null) {
                flag(ctx, statement, "debug print left in the source ("
                        + marker + "): " + text);
                return;
            }
        }
    }

    /** A write to one of the standard streams. */
    private void checkStreamWrite(StyleContext ctx,
                                         IASTExpressionStatement statement,
                                         IASTBinaryExpression binary) {
        if (binary.getOperator() != IASTBinaryExpression.op_shiftLeft) return;
        IASTExpression leftmost = binary;
        while (leftmost instanceof IASTBinaryExpression chain
                && chain.getOperator() == IASTBinaryExpression.op_shiftLeft) {
            leftmost = chain.getOperand1();
        }
        String stream = calleeName(leftmost);
        if (stream == null || !STREAMS.contains(stream)) return;
        String text = stringText(binary.getOperand2());
        if (text == null) return;
        String marker = markerIn(text);
        if (marker != null) {
            flag(ctx, statement, "debug print left in the source ("
                    + marker + "): " + text);
        }
    }

    /** The name of an identifier expression, or {@code null}. */
    private static String calleeName(IASTExpression expression) {
        if (!(expression instanceof IASTIdExpression id)) return null;
        IASTName name = id.getName();
        return name == null ? null : name.getRawSignature();
    }

    /** The text of a string literal argument, or {@code null}. */
    private static String stringText(IASTInitializerClause clause) {
        if (!(clause instanceof IASTLiteralExpression literal)) return null;
        if (literal.getKind() != IASTLiteralExpression.lk_string_literal) return null;
        String raw = literal.getRawSignature();
        if (raw == null) return null;
        String text = raw.trim();
        if (text.startsWith("\"")) text = text.substring(1);
        if (text.endsWith("\"")) text = text.substring(0, text.length() - 1);
        return text;
    }

    /** The first marker the text carries, or {@code null}. */
    private static String markerIn(String text) {
        for (String marker : MARKERS) {
            if (Pattern.compile("(?i)\\b" + Pattern.quote(marker) + "\\b")
                    .matcher(text)
                    .find()) {
                return marker;
            }
        }
        return null;
    }
}
