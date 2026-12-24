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

import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "getenv-call".
 *
 * <p>Detects: a call to {@code getenv} whose result is bound to a pointer
 * that is not declared {@code const}.</p>
 *
 * <p>The environment owns the storage the result points to, and it may
 * change the storage at any time, so a caller that writes through the
 * pointer corrupts the environment. The pointer therefore has to be
 * declared as pointing to constant data; the call itself is only reported
 * when the pointer that receives the result breaks that rule.</p>
 *
 * <p>Covered by MISRA C++:2023 rule 25.5.2 (Mandatory).</p>
 *
 * <p>The predicate is the declared type of the variable the result is bound
 * to, read from the declaration rather than from the expression's type,
 * because the corpus is parsed without an include path and the expression's
 * type is a problem type there. A call whose result is not bound to a
 * variable of the translation unit is not reported.</p>
 */
public final class GetenvCallChecker extends AbstractStyleCheck {

    /** The declared type name of every variable of the translation unit. */
    private Map<String, String> declaredTypes = Map.of();

    public GetenvCallChecker() {
        super("getenv-call", "result of getenv bound to a pointer that is not const",
              MANDATORY, IASTFunctionCallExpression.class);
    }

    @Override
    public void init(StyleContext ctx) {
        declaredTypes = LibraryRuleSupport.declaredTypes(ctx.unit());
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        if (!LibraryRuleSupport.calls(call, "getenv")) return;
        String type = boundType(call);
        if (type == null) return;
        if (type.contains("const")) return;
        flag(ctx, call, "the result of getenv() is bound to a pointer that is "
                + "not const: the environment owns the storage it points to");
    }

    /**
     * The declared type of the variable the result is bound to, {@code null}
     * when the result is not bound to a variable of the translation unit.
     */
    private String boundType(IASTFunctionCallExpression call) {
        IASTNode parent = call.getParent();
        // "char* p = getenv(...)" - the declaration states the type.
        if (parent instanceof IASTEqualsInitializer) {
            IASTNode declaration = enclosingDeclaration(parent);
            if (declaration instanceof IASTSimpleDeclaration simple) {
                return LibraryRuleSupport.declSpecName(simple.getDeclSpecifier());
            }
            return null;
        }
        // "p = getenv(...)" - the type comes from the declaration of p.
        if (parent instanceof IASTBinaryExpression binary
                && binary.getOperator() == IASTBinaryExpression.op_assign
                && binary.getOperand1() instanceof org.eclipse.cdt.core.dom.ast.IASTIdExpression id) {
            String name = LibraryRuleSupport.rawName(id.getName());
            if (name.isEmpty()) return null;
            return declaredTypes.get(name);
        }
        return null;
    }

    /** The declaration an initialiser belongs to, {@code null} when it has none. */
    private static IASTNode enclosingDeclaration(IASTNode node) {
        for (IASTNode current = node; current != null; current = current.getParent()) {
            if (current instanceof IASTSimpleDeclaration) return current;
            if (current instanceof org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition) return null;
        }
        return null;
    }
}
