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
 * Content-derived rule id: "cstring-function-used".
 *
 * <p>Detects: a call to one of the string handling functions of
 * {@code <cstring>}.</p>
 *
 * <p>Covered by MISRA C++:2023 rule 21.2.2 (Required): the string handling
 * functions of {@code <cstring>}, {@code <cstdlib>}, {@code <cwchar>} and
 * {@code <cinttypes>} shall not be used.</p>
 *
 * <p>The predicate is the callee's name, so a member function that shares a
 * name with a string handling function is not reported: {@code a.compare(b)}
 * on a {@code std::string} is a member call and not a call to
 * {@code strcmp}. The corpus is parsed without an include path, so the
 * binding of the call cannot be read; the name as it is written is what the
 * rule matches.</p>
 *
 * <p>Two families are deliberately left out of the set:</p>
 * <ul>
 *   <li>{@code strtok} is not in the set, because the repository already has
 *       the rule {@code strtok-call} for it and a call must not be reported
 *       twice;</li>
 *   <li>the {@code mem*} functions are not in the set, because they are
 *       memory functions rather than string handling functions, and other
 *       rules already look at them.</li>
 * </ul>
 */
public final class CStringFunctionUsedChecker extends AbstractStyleCheck {

    /**
     * The string handling functions declared in {@code <cstring>}.
     *
     * <p>{@code strtok} is left out on purpose - the rule {@code strtok-call}
     * reports it - and so are the {@code mem*} functions, which are memory
     * functions and not string handling functions.</p>
     */
    private static final Set<String> C_STRING_FUNCTIONS = Set.of(
            "strlen", "strcmp", "strncmp", "strcpy", "strncpy", "strcat",
            "strncat", "strchr", "strrchr", "strstr", "strspn", "strcspn",
            "strpbrk", "strerror");

    public CStringFunctionUsedChecker() {
        super("cstring-function-used", "call to a string handling function of <cstring>",
              REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        if (!LibraryRuleSupport.callsAny(call, C_STRING_FUNCTIONS)) return;
        flag(ctx, call, "call to the string handling function "
                + LibraryRuleSupport.calleeSimpleName(call) + "(): the string "
                + "handling functions of <cstring> shall not be used");
    }
}
