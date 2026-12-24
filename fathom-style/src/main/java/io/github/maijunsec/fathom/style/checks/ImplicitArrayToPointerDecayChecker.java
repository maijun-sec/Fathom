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

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTCastExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IArrayType;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.IFunction;
import org.eclipse.cdt.core.dom.ast.IFunctionType;
import org.eclipse.cdt.core.dom.ast.IPointerType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "implicit-array-decay".
 *
 * <p>Detects: an array that is converted to a pointer implicitly, outside a
 * call argument.</p>
 *
 * <p>An array used where a pointer is expected becomes the address of its
 * first element, and the size of the array is lost: the pointer alone does not
 * say how far the buffer reaches. The conversion is written nowhere, so a
 * reader of the code has to notice it. The rule reports the array at the
 * place where it is converted.</p>
 *
 * <p>The places where an array is converted to a pointer are:</p>
 * <ul>
 *   <li>the initializer of a pointer - {@code int32_t *p = arr;};</li>
 *   <li>the right-hand side of an assignment to a pointer - {@code p = arr;};</li>
 *   <li>the value a function returns when it returns a pointer.</li>
 * </ul>
 *
 * <p>The fourth place - an array passed as an argument of a call - belongs to
 * {@link ArrayDecayInArgChecker}. That rule is the one that judges MISRA
 * C++:2023 rule 7.11.2, whose subject is the array argument; the shape the
 * clause document gives for it is a function call. This rule covers the
 * conversions that are not arguments, so the two rules never report the same
 * place and never report the same defect twice.</p>
 *
 * <p>Three conversions are not reported:</p>
 * <ul>
 *   <li>a string literal, which decays on every use and whose size the
 *       reader knows from the literal itself;</li>
 *   <li>the subscript of an array, {@code arr[i]}, which is the idiomatic way
 *       to read an array and where the decay carries nothing the reader does
 *       not already have;</li>
 *   <li>an explicit cast, which the programmer wrote and which
 *       {@link ArrayToPointerCastChecker} reports.</li>
 * </ul>
 *
 * <p>The verdict is a shape rather than a certainty: the size of the array
 * may well be passed by other means, and the rule cannot see that from the
 * syntax tree.</p>
 */
public final class ImplicitArrayToPointerDecayChecker extends AbstractStyleCheck {

    public ImplicitArrayToPointerDecayChecker() {
        super("implicit-array-decay", "array converted to a pointer implicitly",
                REQUIRED, IASTExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTExpression expr)) return;
        if (isStringLiteral(expr)) return;
        IASTNode parent = expr.getParent();
        if (parent == null) return;
        if (parent instanceof IASTFunctionCallExpression) return;   // the argument case
        if (parent instanceof IASTCastExpression) return;           // an explicit cast
        if (!isArrayValue(expr)) return;
        if (!isConvertedToPointer(expr)) return;
        flag(ctx, expr, "array converted to a pointer implicitly");
    }

    /**
     * A string literal is an array too, but it decays on every use and its
     * size is of no interest to the reader, so it is not reported.
     */
    private static boolean isStringLiteral(IASTExpression expr) {
        return expr instanceof IASTLiteralExpression literal
                && literal.getKind() == IASTLiteralExpression.lk_string_literal;
    }

    /**
     * Whether the expression is an array.
     *
     * <p>The type of the expression answers the question when it can. When it
     * cannot - a parameter of array type is adjusted to a pointer by C++, and
     * a type the parser cannot resolve is a problem type - the declaration
     * the expression names is read instead.</p>
     */
    private static boolean isArrayValue(IASTExpression expr) {
        if (SourceDeclarations.hasArrayType(expr)) return true;
        IASTDeclarator declarator = SourceDeclarations.declaratorOf(expr);
        return declarator != null && SourceDeclarations.declaresArray(declarator);
    }

    /**
     * Whether the expression stands where a pointer is expected.
     */
    private static boolean isConvertedToPointer(IASTExpression expr) {
        IASTNode parent = expr.getParent();
        if (parent == null) return false;

        // int32_t *p = arr;
        if (parent instanceof IASTEqualsInitializer equals) {
            IASTNode target = equals.getParent();
            if (!(target instanceof IASTDeclarator declarator)) return false;
            return SourceDeclarations.isPointerDeclarator(declarator);
        }

        // p = arr;
        if (parent instanceof IASTBinaryExpression binary) {
            if (binary.getOperator() != IASTBinaryExpression.op_assign) return false;
            IASTExpression left = binary.getOperand1();
            return left != null && SourceDeclarations.isPointerType(left.getExpressionType());
        }

        // return arr;
        if (parent instanceof IASTReturnStatement) {
            return returnsPointer(expr);
        }

        return false;
    }

    /**
     * Whether the function the expression belongs to returns a pointer.
     */
    private static boolean returnsPointer(IASTExpression expr) {
        IASTFunctionDefinition definition = enclosingFunction(expr);
        if (definition == null) return false;
        IASTDeclarator declarator = definition.getDeclarator();
        if (!(declarator instanceof IASTStandardFunctionDeclarator standard)) return false;
        IASTName name = standard.getName();
        if (name == null) return false;
        IBinding binding;
        try {
            binding = name.resolveBinding();
        } catch (RuntimeException ex) {
            return false;
        }
        if (!(binding instanceof IFunction function)) return false;
        IType type;
        try {
            type = function.getType();
        } catch (RuntimeException ex) {
            return false;
        }
        if (!(type instanceof IFunctionType functionType)) return false;
        return SourceDeclarations.isPointerType(functionType.getReturnType());
    }

    /** The function definition the node belongs to, or {@code null}. */
    private static IASTFunctionDefinition enclosingFunction(IASTNode node) {
        IASTNode current = node;
        while (current != null) {
            if (current instanceof IASTFunctionDefinition definition) return definition;
            current = current.getParent();
        }
        return null;
    }

    /** Whether the type is an array, with the typedefs stripped. */
    static boolean isArrayType(IType type) {
        IType current = type;
        for (int i = 0; i < 8 && current instanceof ITypedef typedef; i++) {
            IType next = typedef.getType();
            if (next == null) return false;
            current = next;
        }
        return current instanceof IArrayType;
    }
}
