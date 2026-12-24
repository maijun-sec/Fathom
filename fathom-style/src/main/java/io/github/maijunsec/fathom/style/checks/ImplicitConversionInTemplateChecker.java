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

import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNamedTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTTypeId;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTTemplateDeclaration;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTTemplateId;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTTemplateParameter;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "implicit-conversion-template".
 *
 * <p>Detects: an implicit conversion in a template argument.</p>
 *
 * <p>A non-type template argument is converted to the type of the
 * corresponding template parameter. The rule reports the conversion when
 * the argument and the parameter have different types, which is the case
 * where the value in the instantiation is not the value the source shows.</p>
 *
 * <p>Only the templates declared in the same translation unit are known to
 * the rule; an argument to a template declared elsewhere is not reported.</p>
 */
public final class ImplicitConversionInTemplateChecker extends AbstractStyleCheck {

    /** The declared type of every non-type template parameter, per template. */
    private Map<String, java.util.List<String>> parameterTypes;

    public ImplicitConversionInTemplateChecker() {
        super("implicit-conversion-template", "implicit conversion in a template argument",
                REQUIRED, ICPPASTTemplateId.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTTemplateId id)) return;
        String name = templateName(id);
        if (name.isEmpty()) return;
        java.util.List<String> params = parameterTypesOf(ctx).get(name);
        if (params == null) return;
        IASTNode[] arguments = id.getTemplateArguments();
        if (arguments == null) return;
        for (int i = 0; i < arguments.length && i < params.size(); i++) {
            if (!(arguments[i] instanceof IASTExpression value)) continue;
            IType source = typeOf(value);
            if (source == null) continue;
            if (!isResolved(source)) continue;
            String sourceText = normalized(source);
            String parameterText = params.get(i);
            if (sourceText == null || parameterText == null) continue;
            if (sourceText.equals(parameterText)) continue;
            flag(ctx, value, "implicit conversion in a template argument");
            return;
        }
    }

    /** The plain name of the template a template id refers to. */
    private static String templateName(ICPPASTTemplateId id) {
        IASTName name = id.getTemplateName();
        if (name == null) return "";
        String raw = name.getRawSignature();
        if (raw == null) return "";
        int scope = raw.lastIndexOf("::");
        return (scope >= 0 ? raw.substring(scope + 2) : raw).trim();
    }

    /** The declared parameter types of every template declared in the unit. */
    private Map<String, java.util.List<String>> parameterTypesOf(StyleContext ctx) {
        if (parameterTypes == null) {
            parameterTypes = new HashMap<>();
            collect(ctx.unit());
        }
        return parameterTypes;
    }

    private void collect(IASTNode node) {
        if (node == null) return;
        if (node instanceof ICPPASTTemplateDeclaration declaration) {
            String name = declarationName(declaration);
            if (!name.isEmpty()) {
                java.util.List<String> types = new java.util.ArrayList<>();
                for (ICPPASTTemplateParameter parameter : declaration.getTemplateParameters()) {
                    types.add(parameterType(parameter));
                }
                parameterTypes.put(name, types);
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

    /** The name of the entity a template declaration declares. */
    private static String declarationName(ICPPASTTemplateDeclaration declaration) {
        IASTDeclaration declared = declaration.getDeclaration();
        if (!(declared instanceof IASTSimpleDeclaration simple)) return "";
        IASTDeclSpecifier specifier = simple.getDeclSpecifier();
        if (specifier instanceof IASTCompositeTypeSpecifier composite) {
            IASTName name = composite.getName();
            return simple(name == null ? null : name.getRawSignature());
        }
        if (specifier instanceof IASTNamedTypeSpecifier named) {
            IASTName name = named.getName();
            return simple(name == null ? null : name.getRawSignature());
        }
        return "";
    }

    /**
     * The declared type of a template parameter, or {@code null} for a type
     * parameter, which takes the type of the argument.
     */
    private static String parameterType(ICPPASTTemplateParameter parameter) {
        if (parameter == null) return null;
        for (IASTNode child : parameter.getChildren()) {
            if (child instanceof IASTTypeId typeId) {
                String text = typeId.getRawSignature();
                if (text != null && !text.isBlank()) {
                    return text.replaceAll("\\s+", " ").trim();
                }
            }
            if (child instanceof IASTDeclSpecifier specifier) {
                String text = specifier.getRawSignature();
                if (text != null && !text.isBlank()) {
                    return text.replaceAll("\\s+", " ").trim();
                }
            }
        }
        return null;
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
