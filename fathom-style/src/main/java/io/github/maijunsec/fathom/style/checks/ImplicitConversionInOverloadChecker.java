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
import java.util.HashMap;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.IFunction;
import org.eclipse.cdt.core.dom.ast.IFunctionType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "implicit-conversion-overload".
 *
 * <p>Detects: an implicit conversion at overload resolution.</p>
 *
 * <p>When a call names a function that has several overloads, an argument
 * that needs an implicit conversion can change which overload is selected.
 * The rule reports that combination: the call is to an overloaded function
 * and the type of an argument matches none of the overloads exactly, so a
 * conversion took part in the selection.</p>
 */
public final class ImplicitConversionInOverloadChecker extends AbstractStyleCheck {

    /** The parameter types of every overload of a name, per name. */
    private Map<String, java.util.List<java.util.List<String>>> overloads;

    public ImplicitConversionInOverloadChecker() {
        super("implicit-conversion-overload", "implicit conversion at overload resolution",
                REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        String name = calleeName(call);
        if (name.isEmpty()) return;
        java.util.List<java.util.List<String>> candidates = overloadsOf(ctx).get(name);
        if (candidates == null || candidates.size() < 2) return;
        IASTInitializerClause[] args = call.getArguments();
        if (args == null) return;
        for (int i = 0; i < args.length; i++) {
            if (!(args[i] instanceof IASTExpression value)) continue;
            IType source = typeOf(value);
            if (source == null) continue;
            if (!isResolved(source)) continue;
            String sourceText = normalized(source);
            if (sourceText == null) continue;
            if (matchesExactly(candidates, i, sourceText)) continue;
            flag(ctx, value, "implicit conversion at overload resolution");
            return;
        }
    }

    /**
     * True when the type of the argument is the declared type of the
     * parameter at that position in at least one of the overloads.
     */
    private static boolean matchesExactly(java.util.List<java.util.List<String>> candidates,
                                          int index, String sourceText) {
        for (java.util.List<String> parameters : candidates) {
            if (index >= parameters.size()) continue;
            String parameter = parameters.get(index);
            if (parameter != null && parameter.equals(sourceText)) return true;
        }
        return false;
    }

    /** The plain name of the function a call refers to. */
    private static String calleeName(IASTFunctionCallExpression call) {
        IASTExpression callee = call.getFunctionNameExpression();
        if (!(callee instanceof IASTIdExpression id)) return "";
        IASTName name = id.getName();
        if (name == null) return "";
        String raw = name.getRawSignature();
        if (raw == null) return "";
        int scope = raw.lastIndexOf("::");
        return (scope >= 0 ? raw.substring(scope + 2) : raw).trim();
    }

    /** The parameter types of every function declared in the translation unit. */
    private Map<String, java.util.List<java.util.List<String>>> overloadsOf(StyleContext ctx) {
        if (overloads == null) {
            overloads = new HashMap<>();
            collect(ctx.unit());
        }
        return overloads;
    }

    private void collect(IASTNode node) {
        if (node == null) return;
        if (node instanceof IASTFunctionDefinition definition) {
            add(definition.getDeclarator());
        } else if (node instanceof IASTSimpleDeclaration declaration) {
            for (IASTDeclarator declarator : declaration.getDeclarators()) {
                if (declarator instanceof IASTFunctionDeclarator) add(declarator);
            }
        }
        Deque<IASTNode> stack = new ArrayDeque<>();
        for (IASTNode child : node.getChildren()) {
            if (child != null) stack.push(child);
        }
        while (!stack.isEmpty()) {
            collect(stack.pop());
        }
    }

    /** Records the parameter types of one function declaration. */
    private void add(IASTDeclarator declarator) {
        if (declarator == null || declarator.getName() == null) return;
        String name = simple(declarator.getName().getRawSignature());
        if (name.isEmpty()) return;
        IBinding binding;
        try {
            binding = declarator.getName().resolveBinding();
        } catch (RuntimeException ex) {
            return;
        }
        if (!(binding instanceof IFunction function)) return;
        IType type = function.getType();
        if (!(type instanceof IFunctionType functionType)) return;
        java.util.List<String> parameters = new java.util.ArrayList<>();
        IType[] declared = functionType.getParameterTypes();
        if (declared != null) {
            for (IType parameter : declared) {
                parameters.add(isResolved(parameter) ? normalized(parameter) : null);
            }
        }
        overloads.computeIfAbsent(name, key -> new java.util.ArrayList<>()).add(parameters);
    }

    private static String simple(String raw) {
        if (raw == null) return "";
        String text = raw.trim();
        int scope = text.lastIndexOf("::");
        if (scope >= 0) text = text.substring(scope + 2);
        return text.trim();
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
