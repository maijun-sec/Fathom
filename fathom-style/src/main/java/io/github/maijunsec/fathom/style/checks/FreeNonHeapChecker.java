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

import java.util.HashMap;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "free-non-heap".
 *
 * <p>Detects: {@code free()} applied to a local pointer that did not come
 * from an allocator - a pointer that was made from a literal, from the
 * result of {@code getenv} or from a file handle.</p>
 *
 * <p>Covered by MISRA C++:2023 rule 21.6.2 (Required): the block that is
 * released has to be one the allocator handed out, so releasing anything else
 * corrupts the allocator's state.</p>
 *
 * <p>The predicate is the origin of the pointer in the same function: a
 * local variable initialised from an allocator is not reported, and neither
 * is one whose origin the rule cannot classify. A pointer that is assigned
 * from an allocator later in the function is not reported either, because
 * the release may well be the one that matches the assignment.</p>
 *
 * <p>The finding is reported on the {@code free()} call.</p>
 */
public final class FreeNonHeapChecker extends AbstractStyleCheck {

    public FreeNonHeapChecker() {
        super("free-non-heap", "free applied to a pointer that is not from the allocator",
              REQUIRED, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition function)) return;

        Map<String, LibraryRuleSupport.Origin> origins = new HashMap<>();
        for (LibraryRuleSupport.Local local : LibraryRuleSupport.localVariables(function)) {
            origins.put(local.name(),
                    LibraryRuleSupport.originOf(local.initializer()));
        }

        for (IASTFunctionCallExpression call
                : LibraryRuleSupport.collect(function, IASTFunctionCallExpression.class)) {
            if (!LibraryRuleSupport.calls(call, "free")) continue;
            for (IASTExpression argument : LibraryRuleSupport.callArguments(call)) {
                String name = LibraryRuleSupport.idName(argument);
                if (name.isEmpty()) continue;
                LibraryRuleSupport.Origin origin = origins.get(name);
                if (origin == null) continue;
                if (origin == LibraryRuleSupport.Origin.ALLOCATOR) continue;
                if (isAssignedFromAllocator(function, name)) continue;
                if (!isNonHeapOrigin(origin)) continue;
                flag(ctx, call, "free() applied to '" + name + "': the pointer "
                        + "does not come from the allocator");
                return;
            }
        }
    }

    /** The origins that are certainly not the heap. */
    private static boolean isNonHeapOrigin(LibraryRuleSupport.Origin origin) {
        return origin == LibraryRuleSupport.Origin.ENVIRONMENT
                || origin == LibraryRuleSupport.Origin.FILE
                || origin == LibraryRuleSupport.Origin.LITERAL;
    }

    /** True when the pointer is assigned from an allocator somewhere in the function. */
    private static boolean isAssignedFromAllocator(IASTFunctionDefinition function, String name) {
        for (IASTBinaryExpression binary
                : LibraryRuleSupport.collect(function, IASTBinaryExpression.class)) {
            if (binary.getOperator() != IASTBinaryExpression.op_assign) continue;
            IASTExpression target = binary.getOperand1();
            if (!(target instanceof IASTIdExpression id)) continue;
            if (!name.equals(LibraryRuleSupport.rawName(id.getName()))) continue;
            if (LibraryRuleSupport.originOf(binary.getOperand2())
                    == LibraryRuleSupport.Origin.ALLOCATOR) {
                return true;
            }
        }
        return false;
    }
}
