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
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTInitializerList;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCatchHandler;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTRangeBasedForStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "uninitialized-variable".
 *
 * <p>Detects: a local variable that is read before it is set.</p>
 *
 * <p>Covers MISRA C++:2023 rule 11.6.2 (Mandatory).</p>
 *
 * <p>The value of a local variable that was never written is whatever
 * happened to be on the stack. Reading it gives a number that depends on
 * what the function did before, so the program answers a different
 * question on every run and the difference is invisible in the
 * source.</p>
 *
 * <p>The predicate: a local variable declared without an initialiser
 * whose name is read later in the same function, with no write to it in
 * between.</p>
 *
 * <h2>What counts as a write</h2>
 *
 * <p>An assignment and an increment write. So does the address of the
 * variable being taken - a pointer to it may be written through - and so
 * do the destinations the standard library writes: the right operand of
 * a stream extraction, the left operand of a stream insertion, the
 * second argument of {@code getline}, the buffer of {@code read} and
 * {@code recv}, and the list a {@code va_start} starts.</p>
 *
 * <p>The operand of {@code typeid} and of {@code sizeof} is not read at
 * all and is not reported.</p>
 *
 * <h2>What the rule does not judge</h2>
 *
 * <p>The rule looks at the variable, not at what a constructor does with
 * it: a class with a default member initialiser is reported as
 * uninitialised, because the rule cannot see the initialiser.</p>
 */
public final class UninitializedVariableChecker extends AbstractStyleCheck {

    /** The role a use of a variable plays. */
    private static final int READ = 0;
    private static final int WRITE = 1;
    private static final int NOT_A_READ = 2;

    public UninitializedVariableChecker() {
        super("uninitialized-variable", "local variable read before it is set",
              MANDATORY, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition function)) return;
        IASTStatement body = function.getBody();
        if (body == null) return;

        Map<String, Integer> uninitialised = new LinkedHashMap<>();
        collectUninitialised(body, uninitialised);
        if (uninitialised.isEmpty()) return;

        List<IASTIdExpression> uses = new ArrayList<>();
        collectUses(body, uninitialised.keySet(), uses);
        uses.sort(Comparator.comparingInt(UninitializedVariableChecker::offsetOf));

        for (IASTIdExpression use : uses) {
            IASTName name = use.getName();
            if (name == null) continue;
            String variable = name.toString();
            Integer declaredAt = uninitialised.get(variable);
            if (declaredAt == null) continue;
            if (offsetOf(use) < declaredAt) continue;
            int role = role(use);
            if (role == NOT_A_READ) continue;
            if (role == WRITE) {
                uninitialised.remove(variable);
                continue;
            }
            uninitialised.remove(variable);
            flag(ctx, use, "local variable read before it is set: " + variable);
        }
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Collects the local variables that are declared without an initialiser. */
    private static void collectUninitialised(IASTNode root, Map<String, Integer> out) {
        ArrayDeque<IASTNode> stack = new ArrayDeque<>();
        stack.push(root);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            if (node instanceof IASTSimpleDeclaration declaration) {
                if (!isLocalVariable(declaration)) continue;
                for (IASTDeclarator declarator : declaration.getDeclarators()) {
                    IASTName name = declarator.getName();
                    if (name == null) continue;
                    if (hasInitialiser(declarator)) continue;
                    out.putIfAbsent(name.toString(), offsetOf(declarator));
                }
            }
            IASTNode[] children = node.getChildren();
            if (children == null) continue;
            for (IASTNode child : children) {
                if (child != null) stack.push(child);
            }
        }
    }

    /** Collects the identifiers that name one of the given variables. */
    private static void collectUses(IASTNode root, java.util.Set<String> names,
                                    List<IASTIdExpression> out) {
        ArrayDeque<IASTNode> stack = new ArrayDeque<>();
        stack.push(root);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            if (node instanceof IASTIdExpression id) {
                IASTName name = id.getName();
                if (name != null && names.contains(name.toString())) out.add(id);
            }
            IASTNode[] children = node.getChildren();
            if (children == null) continue;
            for (IASTNode child : children) {
                if (child != null) stack.push(child);
            }
        }
    }

    /**
     * Whether the declaration introduces a variable the rule can judge.
     *
     * <p>A caught exception and the variable of a range-based for loop
     * are both set by the construct that declares them, so neither is
     * reported.</p>
     */
    private static boolean isLocalVariable(IASTSimpleDeclaration declaration) {
        IASTNode parent = declaration.getParent();
        if (parent instanceof ICPPASTCatchHandler) return false;
        if (parent instanceof ICPPASTRangeBasedForStatement) return false;
        return true;
    }

    /** Whether the declarator carries an initialiser. */
    private static boolean hasInitialiser(IASTDeclarator declarator) {
        if (declarator.getInitializer() != null) return true;
        for (IASTNode child : declarator.getChildren()) {
            if (child instanceof IASTEqualsInitializer) return true;
            if (child instanceof IASTInitializerList) return true;
        }
        return false;
    }

    /**
     * The role a use of the variable plays.
     *
     * <p>An assignment, an increment and the address-of operator all
     * write. The stream operators write their destination, and so do the
     * arguments the standard library fills in.</p>
     */
    private static int role(IASTIdExpression use) {
        IASTNode parent = use.getParent();
        if (parent instanceof IASTUnaryExpression unary) {
            int operator = unary.getOperator();
            if (operator == IASTUnaryExpression.op_amper
                    || operator == IASTUnaryExpression.op_prefixIncr
                    || operator == IASTUnaryExpression.op_prefixDecr
                    || operator == IASTUnaryExpression.op_postFixIncr
                    || operator == IASTUnaryExpression.op_postFixDecr) {
                return WRITE;
            }
            if (operator == IASTUnaryExpression.op_typeid
                    || operator == IASTUnaryExpression.op_sizeof) {
                return NOT_A_READ;
            }
            return READ;
        }
        if (parent instanceof IASTBinaryExpression binary) {
            int operator = binary.getOperator();
            if (operator == IASTBinaryExpression.op_assign) {
                return binary.getOperand1() == use ? WRITE : READ;
            }
            if (operator == IASTBinaryExpression.op_shiftRight) {
                // a stream extraction writes its right operand
                return binary.getOperand2() == use ? WRITE : READ;
            }
            if (operator == IASTBinaryExpression.op_shiftLeft) {
                // a stream insertion writes its left operand
                return binary.getOperand1() == use ? WRITE : READ;
            }
            if (operator == IASTBinaryExpression.op_plusAssign
                    || operator == IASTBinaryExpression.op_minusAssign
                    || operator == IASTBinaryExpression.op_multiplyAssign
                    || operator == IASTBinaryExpression.op_divideAssign
                    || operator == IASTBinaryExpression.op_moduloAssign
                    || operator == IASTBinaryExpression.op_shiftLeftAssign
                    || operator == IASTBinaryExpression.op_shiftRightAssign
                    || operator == IASTBinaryExpression.op_binaryAndAssign
                    || operator == IASTBinaryExpression.op_binaryOrAssign
                    || operator == IASTBinaryExpression.op_binaryXorAssign) {
                return binary.getOperand1() == use ? WRITE : READ;
            }
            return READ;
        }
        if (parent instanceof IASTFunctionCallExpression call) {
            return isWrittenArgument(call, use) ? WRITE : READ;
        }
        return READ;
    }

    /** Whether the call writes into the argument the use names. */
    private static boolean isWrittenArgument(IASTFunctionCallExpression call,
                                             IASTIdExpression use) {
        String name = calleeName(call);
        if (name.equals("va_start") || name.equals("va_copy")) {
            return isArgument(call, use, 0);
        }
        if (name.equals("getline")) {
            return isArgument(call, use, 1);
        }
        if (name.equals("read") || name.equals("recv")) {
            return isArgument(call, use, 1);
        }
        if (name.equals("fread")) {
            return isArgument(call, use, 0);
        }
        return false;
    }

    /** Whether the use is the argument at the given index of the call. */
    private static boolean isArgument(IASTFunctionCallExpression call,
                                      IASTIdExpression use, int index) {
        IASTInitializerClause[] clauses = call.getArguments();
        if (clauses == null || clauses.length <= index) return false;
        IASTInitializerClause clause = clauses[index];
        if (clause == null) return false;
        IASTExpression expression = expressionOf(clause);
        return expression == use;
    }

    /** The expression an initializer clause carries. */
    private static IASTExpression expressionOf(IASTInitializerClause clause) {
        if (clause == null) return null;
        if (clause instanceof IASTEqualsInitializer equals) {
            IASTInitializerClause inner = equals.getInitializerClause();
            return inner instanceof IASTExpression expression ? expression : null;
        }
        if (clause instanceof IASTExpression expression) return expression;
        return null;
    }

    /** The name a call is written with, without the qualifier. */
    private static String calleeName(IASTFunctionCallExpression call) {
        IASTExpression function = call.getFunctionNameExpression();
        if (function == null) return "";
        String raw = function.getRawSignature();
        if (raw == null) return "";
        raw = raw.trim();
        int scope = raw.lastIndexOf("::");
        return scope < 0 ? raw : raw.substring(scope + 2);
    }

    /** The offset of a node in the source, or {@code -1} when it has none. */
    private static int offsetOf(IASTNode node) {
        try {
            IASTFileLocation location = node.getFileLocation();
            if (location == null) return -1;
            return location.getNodeOffset();
        } catch (RuntimeException ex) {
            return -1;
        }
    }
}
