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
 * Content-derived rule id: "atoi-family-call".
 *
 * <p>Detects: a call to one of the integer string conversions
 * {@code atoi}, {@code atol} or {@code atoll} (with or without the
 * {@code std::} qualification).</p>
 *
 * <p>Covered by MISRA C++:2023 rule 21.2.1 (Required): the conversion
 * reports overflow and an invalid argument through the return value only, so
 * the caller cannot tell a failed conversion from a valid one.</p>
 *
 * <p>The predicate is the callee's name, so a member function called
 * {@code atoi} on some object of the program is not reported.</p>
 */
public final class AtoiFamilyCallChecker extends AbstractStyleCheck {

    /** The conversions the rule reports. */
    private static final Set<String> FAMILY = Set.of("atoi", "atol", "atoll");

    public AtoiFamilyCallChecker() {
        super("atoi-family-call", "call to atoi / atol / atoll",
              REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        if (!LibraryRuleSupport.callsAny(call, FAMILY)) return;
        flag(ctx, call, "call to " + LibraryRuleSupport.calleeSimpleName(call)
                + "(): the conversion cannot be told apart from a failed one");
    }
}
