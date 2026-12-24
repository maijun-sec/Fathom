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

import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "setlocale-multithreaded".
 *
 * <p>Detects: a call to {@code setlocale} ({@code setlocale} or
 * {@code std::setlocale}).</p>
 *
 * <p>Covered by MISRA C++:2023 rule 25.5.1 (Required): the function changes
 * a locale that belongs to the whole process, so a program that runs more
 * than one thread changes the locale under the other threads.</p>
 *
 * <p>The predicate is the callee's name, so a member function called
 * {@code setlocale} on some object of the program is not reported.</p>
 */
public final class SetlocaleMultithreadedChecker extends AbstractStyleCheck {

    public SetlocaleMultithreadedChecker() {
        super("setlocale-multithreaded", "call to setlocale / std::setlocale",
              REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        if (!LibraryRuleSupport.calls(call, "setlocale")) return;
        flag(ctx, call, "call to setlocale(): the locale belongs to the whole "
                + "process and is not thread safe");
    }
}
