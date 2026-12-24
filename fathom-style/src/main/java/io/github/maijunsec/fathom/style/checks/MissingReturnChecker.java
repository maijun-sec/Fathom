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

import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTLabelStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IASTStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "missing-return".
 *
 * <p>Detects: a function that does not return a value on every path.</p>
 *
 * <p>The rule is deliberately conservative: it reports a function whose
 * body can reach its end. A body that ends with a return, with an if-else
 * whose two branches return, or with a label that ends in a return, is
 * accepted. A void function is never reported.</p>
 */
public final class MissingReturnChecker extends AbstractStyleCheck {

    public MissingReturnChecker() {
        super("missing-return", "non-void function without a return on every path",
              REQUIRED, IASTFunctionDefinition.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition function)) return;
        if (isVoid(function)) return;
        IASTStatement body = function.getBody();
        if (body == null) return;
        if (endsWithReturn(body)) return;
        flag(ctx, function, "function can reach its end without returning a value");
    }

    /** True when the function returns nothing. */
    private static boolean isVoid(IASTFunctionDefinition function) {
        IASTNode specifier = function.getDeclSpecifier();
        if (specifier == null) return false;
        String name = specifier.getRawSignature();
        return name != null && "void".equals(name.trim());
    }

    /** True when the statement cannot fall through to its successor. */
    private static boolean endsWithReturn(IASTStatement statement) {
        if (statement == null) return false;
        if (statement instanceof IASTReturnStatement) return true;
        if (statement instanceof IASTCompoundStatement block) {
            IASTStatement[] statements = block.getStatements();
            return statements.length > 0 && endsWithReturn(statements[statements.length - 1]);
        }
        if (statement instanceof IASTIfStatement branch) {
            IASTStatement elseBranch = branch.getElseClause();
            if (elseBranch == null) return false;
            return endsWithReturn(branch.getThenClause()) && endsWithReturn(elseBranch);
        }
        if (statement instanceof IASTLabelStatement label) {
            return endsWithReturn(label.getNestedStatement());
        }
        return false;
    }
}
