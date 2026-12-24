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

import java.util.HashSet;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "double-free".
 *
 * <p>Detects: a local pointer that is passed to {@code free()} twice in the
 * same function.</p>
 *
 * <p>Covered by MISRA C++:2023 rule 21.6.2 (Required): the second release
 * of a block that is not there any more corrupts the allocator's state.</p>
 *
 * <p>The predicate is the count of the releases of one local pointer within
 * one function; the finding is reported on the second release.</p>
 */
public final class DoubleFreeChecker extends AbstractStyleCheck {

    public DoubleFreeChecker() {
        super("double-free", "the same pointer freed twice",
              REQUIRED, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition function)) return;

        Set<String> locals = new HashSet<>();
        for (LibraryRuleSupport.Local local : LibraryRuleSupport.localVariables(function)) {
            locals.add(local.name());
        }

        Set<String> alreadyFreed = new HashSet<>();
        for (IASTFunctionCallExpression call
                : LibraryRuleSupport.collect(function, IASTFunctionCallExpression.class)) {
            if (!LibraryRuleSupport.calls(call, "free")) continue;
            for (IASTExpression argument : LibraryRuleSupport.callArguments(call)) {
                String name = LibraryRuleSupport.idName(argument);
                if (name.isEmpty() || !locals.contains(name)) continue;
                if (!alreadyFreed.add(name)) {
                    flag(ctx, call, "'" + name + "' is freed a second time: "
                            + "the block is not there any more");
                }
            }
        }
    }
}
