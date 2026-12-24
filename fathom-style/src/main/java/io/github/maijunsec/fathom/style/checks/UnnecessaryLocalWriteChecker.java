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

import java.util.ArrayList;
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTDeclarationStatement;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "unnecessary-local-write".
 *
 * <p>Detects: a write to a local object whose value is overwritten before
 * anybody reads it.</p>
 *
 * <p>A local that is written twice in a row without a read in between carries
 * the value of the first write nowhere: the second write replaces it before
 * any use can see it. The first write is dead code that a reader has to step
 * over, and the declaration that introduces the variable often does not need an
 * initialiser at all.</p>
 *
 * <p>The predicate, per local variable of a block: the events that touch the
 * variable - the initialiser, the assignments and increments, and the reads -
 * are taken in source order. A write is <em>dead</em> when the next event on
 * that variable is another write. The finding sits on the dead write, and the
 * message names the variable.</p>
 *
 * <p>A write that is never overwritten but also never read is a different
 * defect - a variable that is not used at all - and belongs to the
 * unused-variable rule, not here.</p>
 */
public final class UnnecessaryLocalWriteChecker extends AbstractStyleCheck {

    public UnnecessaryLocalWriteChecker() {
        super("unnecessary-local-write", "local value written but overwritten before it is read",
              REQUIRED, IASTCompoundStatement.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCompoundStatement block)) return;
        IASTNode function = StyleContext.enclosingFunction(block);
        if (function == null) return;
        for (LocalVariable holder : declaredVariables(block)) {
            for (IASTName dead : deadWrites(function, holder)) {
                flag(ctx, dead, "the value written to '" + holder.identifier
                        + "' here is overwritten before it is read");
            }
        }
    }

    /** The local variables declared directly in the block. */
    private static List<LocalVariable> declaredVariables(IASTCompoundStatement block) {
        List<LocalVariable> out = new ArrayList<>();
        for (IASTNode statement : block.getStatements()) {
            if (!(statement instanceof IASTDeclarationStatement declaration)) continue;
            if (!(declaration.getDeclaration() instanceof IASTSimpleDeclaration simple)) continue;
            for (IASTDeclarator declarator : simple.getDeclarators()) {
                IASTName name = declarator.getName();
                if (name == null) continue;
                out.add(new LocalVariable(identifierOf(name), hasInitialiser(declarator)));
            }
        }
        return out;
    }

    /** Whether a declarator carries an initialiser, and so writes a value. */
    private static boolean hasInitialiser(IASTDeclarator declarator) {
        IASTInitializer initializer = declarator.getInitializer();
        return initializer instanceof IASTEqualsInitializer;
    }

    /**
     * The writes of the variable whose value is overwritten before a read.
     *
     * <p>The events are collected in source order by walking the function
     * tree, which visits the statements in the order they were written.</p>
     */
    private static List<IASTName> deadWrites(IASTNode function, LocalVariable holder) {
        List<IASTName> dead = new ArrayList<>();
        IASTName pending = null;
        for (IASTName use : usesOf(function, holder.identifier)) {
            if (isDeclarationSite(use)) {
                // The declaration writes the variable only when it carries an
                // initialiser; a declaration without one writes nothing.
                if (!holder.initialised) continue;
                if (pending != null) dead.add(pending);
                pending = use;
                continue;
            }
            if (isWrite(use)) {
                if (pending != null) dead.add(pending);
                pending = use;
            } else {
                pending = null;
            }
        }
        return dead;
    }

    /** Every name in the scope that carries the given identifier. */
    private static List<IASTName> usesOf(IASTNode scope, String identifier) {
        List<IASTName> out = new ArrayList<>();
        collectNames(scope, identifier, out);
        return out;
    }

    private static void collectNames(IASTNode node, String identifier, List<IASTName> out) {
        if (node == null) return;
        if (node instanceof IASTName name && identifier.equals(identifierOf(name))) {
            out.add(name);
        }
        for (IASTNode kid : node.getChildren()) {
            collectNames(kid, identifier, out);
        }
    }

    /** True when the name is the one of a declaration and not a use. */
    private static boolean isDeclarationSite(IASTName name) {
        IASTNode holder = name.getParent();
        return holder instanceof IASTDeclarator;
    }

    /** True when the name is the target of an assignment or an increment. */
    private static boolean isWrite(IASTName name) {
        IASTNode holder = name.getParent();
        if (holder == null) return false;
        IASTNode parent = holder.getParent();
        if (parent instanceof IASTBinaryExpression bin) {
            return bin.getOperand1() == holder && isAssignment(bin.getOperator());
        }
        if (parent instanceof IASTUnaryExpression unary) {
            return unary.getOperand() == holder && isIncrement(unary.getOperator());
        }
        return false;
    }

    private static boolean isAssignment(int operator) {
        return operator == IASTBinaryExpression.op_assign
                || operator == IASTBinaryExpression.op_plusAssign
                || operator == IASTBinaryExpression.op_minusAssign
                || operator == IASTBinaryExpression.op_multiplyAssign
                || operator == IASTBinaryExpression.op_divideAssign
                || operator == IASTBinaryExpression.op_moduloAssign
                || operator == IASTBinaryExpression.op_shiftLeftAssign
                || operator == IASTBinaryExpression.op_shiftRightAssign
                || operator == IASTBinaryExpression.op_binaryAndAssign
                || operator == IASTBinaryExpression.op_binaryXorAssign
                || operator == IASTBinaryExpression.op_binaryOrAssign;
    }

    private static boolean isIncrement(int operator) {
        return operator == IASTUnaryExpression.op_prefixIncr
                || operator == IASTUnaryExpression.op_postFixIncr
                || operator == IASTUnaryExpression.op_prefixDecr
                || operator == IASTUnaryExpression.op_postFixDecr;
    }

    /** The identifier of a name. */
    private static String identifierOf(IASTName name) {
        char[] id = name.getSimpleID();
        if (id != null && id.length > 0) return new String(id);
        String text = name.toString();
        return text == null ? "" : text;
    }

    /** A local variable and the fact that its declaration writes a value. */
    private static final class LocalVariable {
        private final String identifier;
        private final boolean initialised;

        LocalVariable(String identifier, boolean initialised) {
            this.identifier = identifier;
            this.initialised = initialised;
        }
    }
}
