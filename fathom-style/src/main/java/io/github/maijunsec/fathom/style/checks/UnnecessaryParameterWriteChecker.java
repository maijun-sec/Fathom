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
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "unnecessary-parameter-write".
 *
 * <p>Detects: a parameter that is written but never read.</p>
 *
 * <p>The rule looks at every parameter of a function definition. A
 * parameter that is only assigned and never used afterwards carries no
 * information for the function: either the assignment is dead, or the
 * parameter should have been a local of the code that reads it. A use in
 * any other role than the target of an assignment counts as a read, so a
 * value that is passed on, printed or dereferenced is never reported.</p>
 */
public final class UnnecessaryParameterWriteChecker extends AbstractStyleCheck {

    public UnnecessaryParameterWriteChecker() {
        super("unnecessary-parameter-write", "parameter written but never read",
              REQUIRED, IASTFunctionDefinition.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition function)) return;
        if (!(function.getDeclarator() instanceof IASTStandardFunctionDeclarator declarator)) {
            return;
        }
        for (IASTParameterDeclaration parameter : declarator.getParameters()) {
            IASTDeclarator parameterDeclarator = parameter.getDeclarator();
            if (parameterDeclarator == null) continue;
            IASTName name = parameterDeclarator.getName();
            if (name == null) continue;
            String identifier = identifierOf(name);
            int reads = 0;
            int writes = 0;
            for (IASTName use : usesOf(function, identifier)) {
                if (isDeclarationSite(use)) continue;
                if (isWrite(use)) {
                    writes++;
                } else {
                    reads++;
                }
            }
            if (writes == 0 || reads > 0) continue;
            flag(ctx, parameter, "parameter is written but never read");
        }
    }

    /** Every name in the function that carries the given identifier. */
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
}
