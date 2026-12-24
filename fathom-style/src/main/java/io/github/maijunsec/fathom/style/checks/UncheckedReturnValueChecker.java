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

import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTExpressionStatement;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "unchecked-return-value".
 *
 * <p>Detects: a call to a routine whose result has to be checked, used as
 * the whole of an expression statement - the result is discarded.</p>
 *
 * <p>The routines in the table - {@code write}, {@code close}, {@code fclose},
 * {@code remove}, {@code unlink}, {@code chmod}, {@code pthread_mutex_lock},
 * {@code pthread_mutex_unlock}, {@code rename} and {@code ftruncate} - all
 * report a failure through their result, so a discarded result is a failure
 * that goes unnoticed.</p>
 *
 * <p>Covered by MISRA C++:2023 rule 0.1.2 (Required): the value returned by
 * a function has to be used.</p>
 *
 * <p>The finding is reported on the expression statement that discards the
 * result.</p>
 */
public final class UncheckedReturnValueChecker extends AbstractStyleCheck {

    /** The routines whose result has to be checked. */
    private static final Set<String> MUST_CHECK = Set.of(
            "write", "close", "fclose", "remove", "unlink", "chmod",
            "pthread_mutex_lock", "pthread_mutex_unlock",
            "rename", "ftruncate");

    public UncheckedReturnValueChecker() {
        super("unchecked-return-value", "return value of a function that must be checked is discarded",
              REQUIRED, IASTExpressionStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTExpressionStatement statement)) return;
        if (!(statement.getExpression() instanceof IASTFunctionCallExpression call)) return;
        if (!LibraryRuleSupport.callsAny(call, MUST_CHECK)) return;
        flag(ctx, statement, "result of " + LibraryRuleSupport.calleeSimpleName(call)
                + "() is discarded: the routine reports a failure through it");
    }
}
