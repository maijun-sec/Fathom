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

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpressionStatement;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTDeleteExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNewExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "memory-leak".
 *
 * <p>Detects: a block of dynamic memory that nothing releases. Two shapes
 * are reported:</p>
 * <ul>
 *   <li>the result of {@code malloc}, {@code calloc} or {@code new} is
 *       discarded - the expression statement throws the pointer away;</li>
 *   <li>a local pointer is initialised from an allocator and is neither
 *       passed to {@code free} or {@code delete} nor returned, so the block
 *       is unreachable when the function returns.</li>
 * </ul>
 *
 * <p>Covered by MISRA C++:2023 rule 21.6.1 (Advisory): dynamic memory
 * should not be used, because the lifetime of the block is not visible in
 * the code that allocates it.</p>
 *
 * <p>The rule works on the function's own subtree, so a block that is
 * released in another function is not covered; a pointer that is returned
 * transfers the ownership to the caller and is not a leak.</p>
 */
public final class MemoryLeakChecker extends AbstractStyleCheck {

    /** The allocators whose result may be discarded. */
    private static final Set<String> ALLOCATORS = Set.of("malloc", "calloc");

    public MemoryLeakChecker() {
        super("memory-leak", "allocated block that is never released",
              ADVISORY, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition function)) return;

        reportDiscardedAllocations(function, ctx);
        reportUnreleasedLocals(function, ctx);
    }

    /** An allocation whose result the expression statement throws away. */
    private void reportDiscardedAllocations(IASTFunctionDefinition function, StyleContext ctx) {
        for (IASTExpressionStatement statement
                : LibraryRuleSupport.collect(function, IASTExpressionStatement.class)) {
            IASTExpression expression = statement.getExpression();
            if (expression instanceof ICPPASTNewExpression) {
                flag(ctx, statement, "the result of new is discarded: "
                        + "the block can never be released");
                continue;
            }
            if (expression instanceof IASTFunctionCallExpression call
                    && LibraryRuleSupport.callsAny(call, ALLOCATORS)) {
                flag(ctx, statement, "the result of "
                        + LibraryRuleSupport.calleeSimpleName(call)
                        + "() is discarded: the block can never be released");
            }
        }
    }

    /** A local pointer that is initialised from an allocator and never released. */
    private void reportUnreleasedLocals(IASTFunctionDefinition function, StyleContext ctx) {
        for (LibraryRuleSupport.Local local : LibraryRuleSupport.localVariables(function)) {
            if (LibraryRuleSupport.originOf(local.initializer())
                    != LibraryRuleSupport.Origin.ALLOCATOR) {
                continue;
            }
            if (isReleased(function, local.name())) continue;
            if (isReturned(function, local.name())) continue;
            if (isStoredElsewhere(function, local.name())) continue;
            flag(ctx, local.declarator(), "'" + local.name() + "' holds a block "
                    + "that is never released");
        }
    }

    /**
     * True when the pointer's value is stored in another variable.
     *
     * <p>That is a transfer of the ownership, so the block is not lost: the
     * variable that receives it releases it.</p>
     */
    private static boolean isStoredElsewhere(IASTFunctionDefinition function, String name) {
        for (IASTBinaryExpression binary
                : LibraryRuleSupport.collect(function, IASTBinaryExpression.class)) {
            if (binary.getOperator() != IASTBinaryExpression.op_assign) continue;
            IASTExpression target = binary.getOperand1();
            if (target instanceof org.eclipse.cdt.core.dom.ast.IASTIdExpression id
                    && name.equals(LibraryRuleSupport.rawName(id.getName()))) {
                continue;
            }
            if (LibraryRuleSupport.mentions(binary.getOperand2(), name)) return true;
        }
        return false;
    }

    /** True when the pointer is passed to free or delete in the function. */
    private static boolean isReleased(IASTFunctionDefinition function, String name) {
        for (IASTFunctionCallExpression call
                : LibraryRuleSupport.collect(function, IASTFunctionCallExpression.class)) {
            if (!LibraryRuleSupport.calls(call, "free")) continue;
            for (IASTExpression argument : LibraryRuleSupport.callArguments(call)) {
                if (name.equals(LibraryRuleSupport.idName(argument))) return true;
            }
        }
        for (ICPPASTDeleteExpression deleteExpression
                : LibraryRuleSupport.collect(function, ICPPASTDeleteExpression.class)) {
            if (name.equals(LibraryRuleSupport.idName(deleteExpression.getOperand()))) {
                return true;
            }
        }
        return false;
    }

    /** True when the pointer is handed back to the caller. */
    private static boolean isReturned(IASTFunctionDefinition function, String name) {
        for (IASTReturnStatement statement
                : LibraryRuleSupport.collect(function, IASTReturnStatement.class)) {
            if (LibraryRuleSupport.mentions(statement.getReturnValue(), name)) return true;
        }
        return false;
    }
}
