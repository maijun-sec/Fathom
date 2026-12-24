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

import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "file-not-freed".
 *
 * <p>Detects: a local file handle that is opened with {@code fopen} and is
 * neither passed to {@code fclose} nor returned before the function
 * returns.</p>
 *
 * <p>The handle keeps the file open for as long as the process lives, so the
 * resource is lost for the rest of the run.</p>
 *
 * <p>The rule works on the function's own subtree, so a handle that is
 * closed in another function is not covered; a handle that is returned
 * transfers the ownership to the caller and is not a leak.</p>
 *
 * <p>The finding is reported on the {@code fopen} call that opens the
 * handle.</p>
 */
public final class FileNotFreedChecker extends AbstractStyleCheck {

    public FileNotFreedChecker() {
        super("file-not-freed", "file handle that is never closed",
              REQUIRED, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition function)) return;

        for (LibraryRuleSupport.Local local : LibraryRuleSupport.localVariables(function)) {
            if (LibraryRuleSupport.originOf(local.initializer())
                    != LibraryRuleSupport.Origin.FILE) {
                continue;
            }
            if (isClosed(function, local.name())) continue;
            if (isReturned(function, local.name())) continue;
            IASTFunctionCallExpression open = findOpenCall(local.initializer());
            if (open == null) continue;
            flag(ctx, open, "the file handle '" + local.name()
                    + "' is never closed");
        }
    }

    /** The fopen call that produced the handle. */
    private static IASTFunctionCallExpression findOpenCall(IASTExpression initializer) {
        for (IASTFunctionCallExpression call
                : LibraryRuleSupport.collect(initializer, IASTFunctionCallExpression.class)) {
            if (LibraryRuleSupport.calls(call, "fopen")) return call;
        }
        return null;
    }

    /** True when the handle is passed to fclose in the function. */
    private static boolean isClosed(IASTFunctionDefinition function, String name) {
        for (IASTFunctionCallExpression call
                : LibraryRuleSupport.collect(function, IASTFunctionCallExpression.class)) {
            if (!LibraryRuleSupport.calls(call, "fclose")) continue;
            for (IASTExpression argument : LibraryRuleSupport.callArguments(call)) {
                if (name.equals(LibraryRuleSupport.idName(argument))) return true;
            }
        }
        return false;
    }

    /** True when the handle is handed back to the caller. */
    private static boolean isReturned(IASTFunctionDefinition function, String name) {
        for (IASTReturnStatement statement
                : LibraryRuleSupport.collect(function, IASTReturnStatement.class)) {
            if (LibraryRuleSupport.mentions(statement.getReturnValue(), name)) return true;
        }
        return false;
    }
}
