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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTDeleteExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "use-after-free".
 *
 * <p>Detects: a local pointer that is released and then used - the pointer
 * is dereferenced, subscripted, passed to a function or returned after the
 * {@code free()} call or the {@code delete} expression that ended its
 * lifetime.</p>
 *
 * <p>Covered by MISRA C++:2023 rule 6.8.1 (Required): an object shall not
 * be accessed outside of its lifetime.</p>
 *
 * <p>The predicate is the order of the two sites in the same function: the
 * release has to come first and the use second. The rule works on the
 * function's own subtree, so it sees only the uses of a pointer that the
 * function itself performs; a pointer that is released in another function
 * is not covered.</p>
 *
 * <p>The finding is reported on the first use that follows the release.</p>
 */
public final class UseAfterFreeChecker extends AbstractStyleCheck {

    public UseAfterFreeChecker() {
        super("use-after-free", "pointer used after it was freed",
              REQUIRED, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition function)) return;

        Set<String> locals = new HashSet<>();
        for (LibraryRuleSupport.Local local : LibraryRuleSupport.localVariables(function)) {
            locals.add(local.name());
        }

        // The release of each local pointer, and the identifier nodes that
        // spell the release itself (they are not uses of the pointer).
        Map<String, Integer> releasedAt = new LinkedHashMap<>();
        Set<IASTNode> releaseOperands = new HashSet<>();

        for (IASTFunctionCallExpression call
                : LibraryRuleSupport.collect(function, IASTFunctionCallExpression.class)) {
            if (!LibraryRuleSupport.calls(call, "free")) continue;
            for (IASTExpression argument : LibraryRuleSupport.callArguments(call)) {
                String name = LibraryRuleSupport.idName(argument);
                if (name.isEmpty() || !locals.contains(name)) continue;
                releaseOperands.add(argument);
                int at = LibraryRuleSupport.offset(call);
                Integer known = releasedAt.get(name);
                if (known == null || at < known) releasedAt.put(name, at);
            }
        }
        for (ICPPASTDeleteExpression deleteExpression
                : LibraryRuleSupport.collect(function, ICPPASTDeleteExpression.class)) {
            IASTExpression operand = deleteExpression.getOperand();
            String name = LibraryRuleSupport.idName(operand);
            if (name.isEmpty() || !locals.contains(name)) continue;
            releaseOperands.add(operand);
            int at = LibraryRuleSupport.offset(deleteExpression);
            Integer known = releasedAt.get(name);
            if (known == null || at < known) releasedAt.put(name, at);
        }

        if (releasedAt.isEmpty()) return;

        List<IASTIdExpression> identifiers =
                LibraryRuleSupport.collect(function, IASTIdExpression.class);
        for (Map.Entry<String, Integer> entry : releasedAt.entrySet()) {
            String name = entry.getKey();
            int released = entry.getValue();
            IASTIdExpression firstUse = null;
            int firstUseOffset = Integer.MAX_VALUE;
            for (IASTIdExpression id : identifiers) {
                if (!name.equals(LibraryRuleSupport.rawName(id.getName()))) continue;
                if (releaseOperands.contains(id)) continue;
                int at = LibraryRuleSupport.offset(id);
                if (at <= released || at >= firstUseOffset) continue;
                firstUse = id;
                firstUseOffset = at;
            }
            if (firstUse != null) {
                flag(ctx, firstUse, "'" + name + "' is used after it was released: "
                        + "its lifetime has ended");
            }
        }
    }
}
