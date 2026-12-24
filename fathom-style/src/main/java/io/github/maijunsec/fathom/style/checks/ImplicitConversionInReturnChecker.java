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

import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.IFunction;
import org.eclipse.cdt.core.dom.ast.IFunctionType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "implicit-conversion-return".
 *
 * <p>Detects: an implicit conversion in a return statement.</p>
 *
 * <p>Returning a value whose type differs from the declared return type
 * converts it implicitly. The rule reports the conversion whenever both
 * types are known and are not the same type, which includes the harmless
 * widening conversions as well as the truncating ones.</p>
 */
public final class ImplicitConversionInReturnChecker extends AbstractStyleCheck {

    public ImplicitConversionInReturnChecker() {
        super("implicit-conversion-return", "implicit conversion in a return statement",
                REQUIRED, IASTReturnStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTReturnStatement ret)) return;
        IASTExpression value = ret.getReturnValue();
        if (value == null) return;
        IType target = returnType(ret);
        if (target == null) return;
        IType source = typeOf(value);
        if (source == null) return;
        if (!isResolved(source) || !isResolved(target)) return;
        String sourceText = normalized(source);
        String targetText = normalized(target);
        if (sourceText == null || targetText == null) return;
        if (sourceText.equals(targetText)) return;
        if (isReference(targetText)) return;
        if (!isValueType(source) || !isValueType(target)) return;
        flag(ctx, ret, "implicit conversion in a return statement");
    }

    /**
     * True for the types whose value is converted on the way out: numbers,
     * booleans, enumerations, pointers and arrays. A class object or a
     * template parameter is not one of them.
     */
    private static boolean isValueType(IType type) {
        IType resolved = resolve(type);
        if (resolved == null) return false;
        return resolved instanceof org.eclipse.cdt.core.dom.ast.IBasicType
                || resolved instanceof org.eclipse.cdt.core.dom.ast.IPointerType
                || resolved instanceof org.eclipse.cdt.core.dom.ast.IArrayType
                || resolved instanceof org.eclipse.cdt.core.dom.ast.IEnumeration;
    }

    /**
     * True when the type is a reference. A reference binds to the returned
     * object instead of converting its value, so the rule does not apply.
     */
    private static boolean isReference(String printed) {
        return printed != null && printed.indexOf('&') >= 0;
    }

    /** The declared return type of the function the return statement is in. */
    private static IType returnType(IASTReturnStatement ret) {
        IASTNode fn = StyleContext.enclosingFunction(ret);
        if (!(fn instanceof IASTFunctionDefinition definition)) return null;
        IASTDeclarator declarator = definition.getDeclarator();
        if (declarator == null || declarator.getName() == null) return null;
        IBinding binding;
        try {
            binding = declarator.getName().resolveBinding();
        } catch (RuntimeException ex) {
            return null;
        }
        if (!(binding instanceof IFunction function)) return null;
        IType type = function.getType();
        if (!(type instanceof IFunctionType functionType)) return null;
        return functionType.getReturnType();
    }

    private static IType typeOf(IASTExpression expr) {
        try {
            return expr.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /**
     * True when the type is known well enough to compare. A type that stays
     * a typedef after the typedefs are resolved, and a type the parser could
     * not work out at all, are both unknown and are left alone.
     */
    private static boolean isResolved(IType type) {
        IType resolved = resolve(type);
        if (resolved == null) return false;
        if (resolved instanceof ITypedef) return false;
        return !resolved.getClass().getSimpleName().startsWith("Problem");
    }

    /**
     * The printed form of a type with the typedefs resolved, so that two
     * spellings of the same type compare equal.
     */
    private static String normalized(IType type) {
        IType resolved = resolve(type);
        if (resolved == null) return null;
        try {
            String text = resolved.toString();
            if (text == null) return null;
            return text.replaceAll("\\s+", " ").trim();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /** Strip typedefs so the underlying type can be classified. */
    private static IType resolve(IType type) {
        IType current = type;
        for (int i = 0; i < 8 && current instanceof ITypedef typedef; i++) {
            IType next = typedef.getType();
            if (next == null) return current;
            current = next;
        }
        return current;
    }
}
