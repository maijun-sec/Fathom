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

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "relative-path".
 *
 * <p>Detects: a path built by concatenating a path fragment with a
 * variable.</p>
 *
 * <p>A path that is assembled at run time from a directory and a name
 * follows whatever the directory turns out to be. When the directory comes
 * from the environment, from a configuration file or from the working
 * directory of the process, the path points wherever the attacker who
 * controls that directory wants it to point - which is how a path that
 * names a data file ends up naming an executable, or a file outside the
 * directory the program meant to use.</p>
 *
 * <p>The predicate: a {@code +} concatenation whose one side is a string
 * literal that holds a path separator and whose other side is an
 * identifier.</p>
 */
public final class RelativePathChecker extends AbstractStyleCheck {

    public RelativePathChecker() {
        super("relative-path", "path built from a variable",
              REQUIRED, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTBinaryExpression binary)) return;
        if (binary.getOperator() != IASTBinaryExpression.op_plus) return;
        IASTExpression left = binary.getOperand1();
        IASTExpression right = binary.getOperand2();
        if (isPathLiteral(left) && isIdentifier(right)) {
            flag(ctx, binary, "path built from a variable: " + StyleContext.textOf(binary));
            return;
        }
        if (isPathLiteral(right) && isIdentifier(left)) {
            flag(ctx, binary, "path built from a variable: " + StyleContext.textOf(binary));
        }
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Whether the expression is a string literal that holds a separator. */
    private static boolean isPathLiteral(IASTExpression expression) {
        if (!(expression instanceof IASTLiteralExpression literal)) return false;
        if (literal.getKind() != IASTLiteralExpression.lk_string_literal) return false;
        String raw = literal.getRawSignature();
        if (raw == null) return false;
        return raw.contains("/") || raw.contains("\\");
    }

    /** Whether the expression is a plain identifier. */
    private static boolean isIdentifier(IASTExpression expression) {
        if (!(expression instanceof IASTIdExpression id)) return false;
        IASTName name = id.getName();
        return name != null && name.getRawSignature() != null;
    }
}
