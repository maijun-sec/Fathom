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
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "ctime-pointer-reuse".
 *
 * <p>Detects: a pointer that {@code ctime}, {@code localtime} or
 * {@code gmtime} returned and that is used after a second call to one of
 * those functions.</p>
 *
 * <p>Covered by MISRA C++:2023 rule 25.5.3 (Mandatory): the routines return
 * a pointer to a static object, so the second call overwrites the object the
 * first pointer still refers to.</p>
 *
 * <p>The predicate is the order of the three sites in the same function:
 * the pointer is taken, a second call follows, and the pointer is used after
 * that second call. The rule works on the function's own subtree, so it
 * cannot see a call that happens in another function.</p>
 *
 * <p>The finding is reported on the use that follows the second call.</p>
 */
public final class CtimePointerReuseChecker extends AbstractStyleCheck {

    /** The routines that return a pointer to a static object. */
    private static final Set<String> TIME_POINTERS = Set.of(
            "ctime", "localtime", "gmtime");

    public CtimePointerReuseChecker() {
        super("ctime-pointer-reuse", "pointer returned by a time routine used after the next call",
              MANDATORY, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition function)) return;

        List<IASTFunctionCallExpression> calls =
                LibraryRuleSupport.collect(function, IASTFunctionCallExpression.class);
        List<IASTIdExpression> identifiers =
                LibraryRuleSupport.collect(function, IASTIdExpression.class);

        for (LibraryRuleSupport.Local local : LibraryRuleSupport.localVariables(function)) {
            IASTFunctionCallExpression origin = findTimeCall(local.initializer());
            if (origin == null) continue;
            int taken = LibraryRuleSupport.offset(origin);

            // The next call to one of the routines invalidates the pointer.
            int invalidated = -1;
            for (IASTFunctionCallExpression call : calls) {
                if (!LibraryRuleSupport.callsAny(call, TIME_POINTERS)) continue;
                int at = LibraryRuleSupport.offset(call);
                if (at <= taken) continue;
                if (invalidated < 0 || at < invalidated) invalidated = at;
            }
            if (invalidated < 0) continue;

            IASTIdExpression use = null;
            int useOffset = Integer.MAX_VALUE;
            for (IASTIdExpression id : identifiers) {
                if (!local.name().equals(LibraryRuleSupport.rawName(id.getName()))) continue;
                int at = LibraryRuleSupport.offset(id);
                if (at <= invalidated || at >= useOffset) continue;
                use = id;
                useOffset = at;
            }
            if (use != null) {
                flag(ctx, use, "'" + local.name() + "' is used after the next "
                        + "call to a time routine: the static object it points "
                        + "to has been overwritten");
            }
        }
    }

    /** The time routine call an initialiser holds, {@code null} when it holds none. */
    private static IASTFunctionCallExpression findTimeCall(IASTExpression initializer) {
        if (initializer == null) return null;
        for (IASTFunctionCallExpression call
                : LibraryRuleSupport.collect(initializer, IASTFunctionCallExpression.class)) {
            if (LibraryRuleSupport.callsAny(call, TIME_POINTERS)) return call;
        }
        return null;
    }
}
