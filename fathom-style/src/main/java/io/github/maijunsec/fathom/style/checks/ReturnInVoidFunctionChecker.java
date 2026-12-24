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

import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "return-in-void".
 *
 * <p>Detects: a return statement with a value in a void function.</p>
 *
 * <p>The value of such a return is thrown away, so the expression that
 * produces it is evaluated for its side effects only - which is a code
 * path the reader does not expect. The rule looks at every return
 * statement and asks the enclosing function for its return type.</p>
 */
public final class ReturnInVoidFunctionChecker extends AbstractStyleCheck {

    public ReturnInVoidFunctionChecker() {
        super("return-in-void", "return with a value in a void function",
              REQUIRED, IASTReturnStatement.class, IASTFunctionDefinition.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTReturnStatement ret) {
            if (ret.getReturnValue() == null && ret.getReturnArgument() == null) return;
            IASTNode function = StyleContext.enclosingFunction(ret);
            if (function == null) return;
            if (!isVoid(function)) return;
            flag(ctx, ret, "return with a value in a void function");
            return;
        }
        if (node instanceof IASTFunctionDefinition) {
            // The function definition is reached through the enclosing
            // function of every return statement, so nothing is reported
            // here: reporting from both sides would double count.
            return;
        }
    }

    /** True when the function returns nothing. */
    private static boolean isVoid(IASTNode function) {
        if (!(function instanceof IASTFunctionDefinition definition)) return false;
        IASTNode specifier = definition.getDeclSpecifier();
        if (specifier == null) return false;
        String name = specifier.getRawSignature();
        return name != null && "void".equals(name.trim());
    }
}
