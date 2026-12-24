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
import java.util.Map;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "cstring-in-std-string".
 *
 * <p>Detects: a C string function applied to an argument that is a
 * {@code std::string} - one of {@code strlen}, {@code strcpy}, {@code strcmp},
 * {@code strcat}, {@code strncpy} or {@code strchr} called with a
 * {@code std::string} argument.</p>
 *
 * <p>The C string functions expect a null-terminated character array, and a
 * {@code std::string} holds none, so the call reads past the end of the
 * string's characters.</p>
 *
 * <p>The corpus is parsed without an include path, so the type of an
 * expression cannot be read; the declared type name of the variable the
 * argument names is used instead.</p>
 */
public final class CStringInStdStringChecker extends AbstractStyleCheck {

    /** The C string functions the rule reports. */
    private static final Set<String> C_STRING_FUNCTIONS = Set.of(
            "strlen", "strcpy", "strcmp", "strcat", "strncpy", "strchr");

    /** The declared type name of every variable of the translation unit. */
    private Map<String, String> declaredTypes = Map.of();

    public CStringInStdStringChecker() {
        super("cstring-in-std-string", "C string function applied to a std::string",
              REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void init(StyleContext ctx) {
        declaredTypes = LibraryRuleSupport.declaredTypes(ctx.unit());
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        if (!LibraryRuleSupport.callsAny(call, C_STRING_FUNCTIONS)) return;
        List<IASTExpression> arguments = LibraryRuleSupport.callArguments(call);
        for (IASTExpression argument : arguments) {
            String name = LibraryRuleSupport.idName(argument);
            if (name.isEmpty()) continue;
            if (!LibraryRuleSupport.isStdString(declaredTypes.get(name))) continue;
            flag(ctx, call, "C string function "
                    + LibraryRuleSupport.calleeSimpleName(call)
                    + "() applied to a std::string: the string holds no "
                    + "null terminator");
            return;
        }
    }
}
