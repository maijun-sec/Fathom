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

import java.util.ArrayDeque;
import java.util.Deque;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTCastExpression;
import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarationStatement;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEnumerationSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTTypeId;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "unused-variable".
 *
 * <p>Detects: a local variable whose value nothing reads.</p>
 *
 * <p>The rule covers MISRA C++:2023 rule 0.2.1 - a variable with limited
 * visibility should be used at least once.</p>
 *
 * <h2>What counts as a use</h2>
 * <p>A reference to the variable uses its value when it consumes the value.
 * Four references do not:</p>
 * <ul>
 *   <li>the left-hand side of a plain assignment - a write, not a read;</li>
 *   <li>the operand of an increment or a decrement - the old value is
 *       dropped;</li>
 *   <li>a cast to void - the value is thrown away;</li>
 *   <li>the read of a loop counter by the condition of the loop it counts -
 *       the counter feeds nothing but itself.</li>
 * </ul>
 * <p>A variable whose every reference is of that kind is reported: nothing
 * ever learns its value, whatever the initialiser was.</p>
 * <p>A compound assignment ({@code x += 1}) reads the value it overwrites,
 * so it counts as a use. Taking the address of the variable counts as a use
 * as well, and a parameter is never reported (a parameter is not a simple
 * declaration). A {@code static} local and a local type declaration are
 * skipped as well.</p>
 *
 * <p>The search for references covers the whole enclosing function, so a
 * variable of the same name in another function does not hide the defect.
 * The search also covers the handlers of a function try block, which the
 * parser hangs off the function rather than off its body.</p>
 *
 * <h2>The example file of the clause</h2>
 * <p>The file of MISRA C++:2023 rule 0.2.1 marks the function g() as the
 * compliant example. The variable sum of that function holds the value of
 * used and is thrown away by a cast to void, so its value is as unread as
 * the value of the variable that the same file marks as non-compliant. The
 * criterion of the rule reports it, and the marking of the file and the
 * criterion disagree about that one variable. The rule follows the
 * criterion; the disagreement is carried by the baseline document rather
 * than removed from the rule.</p>
 */
public final class UnusedVariableChecker extends AbstractStyleCheck {

    public UnusedVariableChecker() {
        super("unused-variable", "local variable whose value nothing reads",
              ADVISORY, IASTSimpleDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTSimpleDeclaration decl)) return;
        IASTFunctionDefinition function = enclosingFunction(decl);
        if (function == null) return;
        if (isLocalType(decl)) return;
        if (isStaticOrExtern(decl)) return;
        for (IASTDeclarator declarator : decl.getDeclarators()) {
            if (declarator == null) continue;
            IASTName name = declarator.getName();
            if (name == null) continue;
            String variable = name.getRawSignature();
            if (variable == null || variable.isEmpty()) continue;
            if (isUsed(function, name, variable)) continue;
            flag(ctx, declarator, "unused local variable: " + variable);
        }
    }

    /** The nearest enclosing function definition, or {@code null}. */
    private static IASTFunctionDefinition enclosingFunction(IASTNode node) {
        for (IASTNode cur = node; cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTFunctionDefinition fn) return fn;
        }
        return null;
    }

    /** True when the declaration introduces a type rather than a variable. */
    private static boolean isLocalType(IASTSimpleDeclaration decl) {
        IASTDeclSpecifier spec = decl.getDeclSpecifier();
        if (spec == null) return false;
        if (spec instanceof IASTCompositeTypeSpecifier) return true;
        if (spec instanceof IASTEnumerationSpecifier) return true;
        return spec.getStorageClass() == IASTDeclSpecifier.sc_typedef;
    }

    /** True for a static or extern local, which lives beyond the function. */
    private static boolean isStaticOrExtern(IASTSimpleDeclaration decl) {
        IASTDeclSpecifier spec = decl.getDeclSpecifier();
        if (spec == null) return false;
        int storage = spec.getStorageClass();
        return storage == IASTDeclSpecifier.sc_static
                || storage == IASTDeclSpecifier.sc_extern;
    }

    /** True when the function reads the value of the variable at least once. */
    private static boolean isUsed(IASTFunctionDefinition function,
                                  IASTName declaration,
                                  String variable) {
        Object target = bindingOf(declaration);
        Deque<IASTNode> stack = new ArrayDeque<>();
        push(function, stack);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            if (node instanceof IASTIdExpression id) {
                if (names(id, target, variable) && isUse(id, target, variable)) {
                    return true;
                }
                continue;
            }
            push(node, stack);
        }
        return false;
    }

    /** True when the reference names the variable the declaration introduces. */
    private static boolean names(IASTIdExpression id, Object target, String variable) {
        IASTName name = id.getName();
        if (name == null) return false;
        String text = name.getRawSignature();
        if (text == null || !variable.equals(text)) return false;
        if (target == null) return true;
        Object binding = bindingOf(name);
        if (binding == null) return true;
        return binding.equals(target);
    }

    /** The binding of a name, or {@code null} when it does not resolve. */
    private static Object bindingOf(IASTName name) {
        try {
            return name.resolveBinding();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /** True when the reference reads the value of the variable. */
    private static boolean isUse(IASTIdExpression id, Object target, String variable) {
        // the read of a loop counter by the condition of its own loop feeds
        // nothing but the counter, so it is not a use
        if (isCounterReadByItsOwnLoop(id, target, variable)) return false;
        IASTNode parent = id.getParent();
        if (parent instanceof IASTBinaryExpression binary) {
            if (binary.getOperator() == IASTBinaryExpression.op_assign) {
                // the left-hand side of a plain assignment is only written
                return binary.getOperand1() != id;
            }
            // a compound assignment reads the value it overwrites
            return true;
        }
        if (parent instanceof IASTUnaryExpression unary) {
            int operator = unary.getOperator();
            if (operator == IASTUnaryExpression.op_prefixIncr
                    || operator == IASTUnaryExpression.op_prefixDecr
                    || operator == IASTUnaryExpression.op_postFixIncr
                    || operator == IASTUnaryExpression.op_postFixDecr) {
                // the old value is dropped
                return false;
            }
            return true;
        }
        if (parent instanceof IASTCastExpression cast) {
            // a cast to void throws the value away
            return !isVoidCast(cast);
        }
        return true;
    }

    /** True when the cast throws the value away. */
    private static boolean isVoidCast(IASTCastExpression cast) {
        IASTTypeId typeId = cast.getTypeId();
        if (typeId == null || typeId.getDeclSpecifier() == null) return false;
        String raw = typeId.getDeclSpecifier().getRawSignature();
        return raw != null && "void".equals(raw.trim());
    }

    /**
     * True when the reference is the read of a loop counter by the condition
     * of the loop the counter belongs to.
     *
     * <p>The counter feeds the condition that decides whether the loop runs
     * again, so the read does not use the value for anything else.</p>
     */
    private static boolean isCounterReadByItsOwnLoop(IASTIdExpression id,
                                                     Object target,
                                                     String variable) {
        IASTNode child = id;
        for (IASTNode current = id.getParent(); current != null; current = current.getParent()) {
            if (current instanceof IASTForStatement statement) {
                if (statement.getConditionExpression() != child) return false;
                return declares(statement.getInitializerStatement(), target, variable);
            }
            child = current;
        }
        return false;
    }

    /** True when the statement declares the variable. */
    private static boolean declares(IASTStatement statement, Object target, String variable) {
        if (!(statement instanceof IASTDeclarationStatement declaration)) return false;
        IASTDeclaration decl = declaration.getDeclaration();
        if (!(decl instanceof IASTSimpleDeclaration simple)) return false;
        for (IASTDeclarator declarator : simple.getDeclarators()) {
            if (declarator == null) continue;
            IASTName name = declarator.getName();
            if (name == null) continue;
            String text = name.getRawSignature();
            if (text == null || !variable.equals(text)) continue;
            if (target == null) return true;
            Object binding = bindingOf(name);
            if (binding == null) return true;
            return binding.equals(target);
        }
        return false;
    }

    /** Push the children of a node onto the work stack. */
    private static void push(IASTNode node, Deque<IASTNode> stack) {
        if (node == null) return;
        IASTNode[] children;
        try {
            children = node.getChildren();
        } catch (RuntimeException ex) {
            return;
        }
        if (children == null) return;
        for (IASTNode child : children) {
            if (child != null) stack.push(child);
        }
    }
}
