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
import java.util.List;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "moved-from-state".
 *
 * <p>Detects: a local object that is handed to {@code std::move(...)} and
 * that is used afterwards in the same function.</p>
 *
 * <p>Covered by MISRA C++:2023 rule 28.6.3 (Required): an object shall not
 * be used while it is in a potentially moved-from state, because the state
 * of such an object is only specified by the standard as "valid but
 * unspecified".</p>
 *
 * <p>The predicate is the order of the two sites in the same function: the
 * move has to come first and the use second. The rule works on the
 * function's own subtree, so it cannot see a move that happens in another
 * function.</p>
 *
 * <p>The finding is reported on the use that follows the move.</p>
 */
public final class MovedFromStateChecker extends AbstractStyleCheck {

    public MovedFromStateChecker() {
        super("moved-from-state", "object used after it was moved from",
              REQUIRED, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition function)) return;

        Set<String> locals = new HashSet<>();
        for (LibraryRuleSupport.Local local : LibraryRuleSupport.localVariables(function)) {
            locals.add(local.name());
        }

        List<IASTIdExpression> identifiers =
                LibraryRuleSupport.collect(function, IASTIdExpression.class);

        for (IASTFunctionCallExpression call
                : LibraryRuleSupport.collect(function, IASTFunctionCallExpression.class)) {
            if (!LibraryRuleSupport.callsStd(call, "move")) continue;
            List<IASTExpression> arguments = LibraryRuleSupport.callArguments(call);
            if (arguments.isEmpty()) continue;
            IASTExpression moved = arguments.get(0);
            String name = LibraryRuleSupport.idName(moved);
            if (name.isEmpty() || !locals.contains(name)) continue;
            int movedAt = LibraryRuleSupport.offset(call);

            IASTIdExpression use = null;
            int useOffset = Integer.MAX_VALUE;
            for (IASTIdExpression id : identifiers) {
                if (!name.equals(LibraryRuleSupport.rawName(id.getName()))) continue;
                if (id == moved) continue;
                int at = LibraryRuleSupport.offset(id);
                if (at <= movedAt || at >= useOffset) continue;
                use = id;
                useOffset = at;
            }
            if (use != null) {
                flag(ctx, use, "'" + name + "' is used after it was moved from: "
                        + "its state is only valid but unspecified");
            }
        }
    }
}
