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

import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "implementation-defined".
 *
 * <p>Detects: a call to a function whose behaviour is implementation
 * defined.</p>
 *
 * <p>The library functions the rule names are the ones the standard leaves
 * to the implementation: the value they return on failure, the string they
 * produce, or the way they interpret their arguments is not fixed by the
 * standard. A program that depends on that behaviour works on one platform
 * only, and the rule reports the call.</p>
 */
public final class ImplementationDefinedBehaviourChecker extends AbstractStyleCheck {

    /** The functions whose behaviour the standard leaves to the implementation. */
    private static final Set<String> IMPLEMENTATION_DEFINED = Set.of(
            "setlocale",
            "localtime",
            "gmtime",
            "ctime",
            "asctime",
            "atexit",
            "getenv",
            "tmpnam");

    public ImplementationDefinedBehaviourChecker() {
        super("implementation-defined", "call to a function with implementation-defined behaviour",
                REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        String name = calleeName(call);
        if (name.isEmpty()) return;
        if (!IMPLEMENTATION_DEFINED.contains(name)) return;
        flag(ctx, call, "call to a function with implementation-defined behaviour");
    }

    /** The plain name of the function a call refers to. */
    private static String calleeName(IASTFunctionCallExpression call) {
        IASTExpression callee = call.getFunctionNameExpression();
        if (!(callee instanceof IASTIdExpression id)) return "";
        IASTName name = id.getName();
        if (name == null) return "";
        String raw = name.getRawSignature();
        if (raw == null) return "";
        int scope = raw.lastIndexOf("::");
        return (scope >= 0 ? raw.substring(scope + 2) : raw).trim();
    }
}
