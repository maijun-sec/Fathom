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

import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "time-functions-used".
 *
 * <p>Detects: a call to a standard library time or date routine -
 * {@code time}, {@code clock}, {@code difftime}, {@code mktime},
 * {@code localtime}, {@code gmtime}, {@code strftime}, {@code asctime} or
 * {@code ctime}.</p>
 *
 * <p>The routines that return a pointer ({@code localtime}, {@code gmtime},
 * {@code ctime}, {@code asctime}) return a pointer to a static object that
 * the next call overwrites, and the calendar time they report is a value of
 * the environment rather than of the program.</p>
 *
 * <p>The predicate is the callee's name, so a member function that happens
 * to share a name with a library function is not reported.</p>
 */
public final class TimeFunctionsUsedChecker extends AbstractStyleCheck {

    /** The time and date routines the rule reports. */
    private static final Set<String> TIME_FUNCTIONS = Set.of(
            "time", "clock", "difftime", "mktime",
            "localtime", "gmtime", "strftime", "asctime", "ctime");

    public TimeFunctionsUsedChecker() {
        super("time-functions-used", "standard library time or date routine used",
              ADVISORY, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        if (!LibraryRuleSupport.callsAny(call, TIME_FUNCTIONS)) return;
        flag(ctx, call, "standard library time routine used: "
                + LibraryRuleSupport.calleeSimpleName(call) + "()");
    }
}
