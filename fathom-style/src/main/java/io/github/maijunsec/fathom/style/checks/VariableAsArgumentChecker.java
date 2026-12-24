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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.ICompositeType;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNamedTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IType;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "variable-as-argument".
 *
 * <p>Detects: an argument whose type does not fit the parameter it is passed
 * to - a class where a built-in type is expected, a built-in type where a
 * class is expected, and a class passed to a variadic parameter, whose
 * argument list is not type checked at all.</p>
 *
 * <p>Covers MISRA C++:2023 rule 8.2.11 (Required): the type of an argument
 * passed to a variadic parameter shall be appropriate.</p>
 *
 * <h2>Scope</h2>
 *
 * <p>Only the functions declared in this translation unit are known, so only
 * the calls to them are checked. A call to a function of an included header
 * is not reported.</p>
 */
public final class VariableAsArgumentChecker extends AbstractStyleCheck {

    /** The parameter lists of the functions declared in the unit. */
    private Map<String, List<IASTParameterDeclaration[]>> declarations = Map.of();

    public VariableAsArgumentChecker() {
        super("variable-as-argument", "argument does not match the parameter type",
                REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void init(StyleContext ctx) {
        Map<String, List<IASTParameterDeclaration[]>> map = new LinkedHashMap<>();
        ctx.unit().accept(new ASTVisitor() {
            {
                shouldVisitDeclarations = true;
            }
            @Override
            public int visit(IASTDeclaration decl) {
                if (decl instanceof IASTSimpleDeclaration sd) {
                    for (IASTDeclarator d : sd.getDeclarators()) {
                        if (!(d instanceof IASTStandardFunctionDeclarator fd)) continue;
                        IASTName name = fd.getName();
                        if (name == null) continue;
                        String raw = name.getRawSignature();
                        if (raw == null || raw.isEmpty()) continue;
                        map.computeIfAbsent(raw, k -> new ArrayList<>())
                                .add(fd.getParameters());
                    }
                }
                return super.visit(decl);
            }
        });
        declarations = map;
    }

    @Override
    public void finish(StyleContext ctx) {
        declarations = Map.of();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        String name = calleeName(call);
        if (name == null) return;
        List<IASTParameterDeclaration[]> candidates = declarations.get(name);
        if (candidates == null) return;
        IASTInitializerClause[] args = call.getArguments();
        for (IASTParameterDeclaration[] params : candidates) {
            boolean mismatch = false;
            for (int i = 0; i < args.length; i++) {
                if (!(args[i] instanceof IASTExpression expr)) continue;
                boolean isClass = isClassType(expr.getExpressionType());
                if (i < params.length) {
                    Boolean parameterIsClass = parameterIsClass(params[i]);
                    if (parameterIsClass == null) continue;    // unknown parameter type
                    if (parameterIsClass.booleanValue() == isClass) continue;
                    flag(ctx, args[i], "argument of type '" + kindOf(expr)
                            + "' does not match the parameter type of '" + name + "'");
                    mismatch = true;
                    break;
                }
                // The argument goes to the variadic parameter, which does not
                // check its type at all.
                if (!isClass) continue;
                flag(ctx, args[i], "class type is passed to the variadic parameter of '"
                        + name + "'");
                mismatch = true;
                break;
            }
            if (mismatch) return;
        }
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** The plain name a call resolves to, or {@code null}. */
    private static String calleeName(IASTFunctionCallExpression call) {
        IASTExpression fnExpr = call.getFunctionNameExpression();
        if (!(fnExpr instanceof IASTIdExpression id)) return null;
        IASTName name = id.getName();
        if (name == null || name.isQualified()) return null;
        String raw = name.getRawSignature();
        return (raw == null || raw.isEmpty()) ? null : raw;
    }

    /**
     * Whether a parameter has a class type, or {@code null} when the type
     * cannot be resolved.
     */
    private static Boolean parameterIsClass(IASTParameterDeclaration param) {
        if (param.getDeclSpecifier() == null) return null;
        if (!(param.getDeclSpecifier() instanceof IASTNamedTypeSpecifier named)) {
            return Boolean.FALSE;
        }
        IASTName name = named.getName();
        if (name == null) return null;
        Object binding = name.resolveBinding();
        if (binding == null) return null;
        if (binding instanceof ICompositeType) return Boolean.TRUE;
        return Boolean.FALSE;
    }

    /** Whether a resolved type is a class type. */
    private static boolean isClassType(IType type) {
        return type instanceof ICompositeType;
    }

    /** A readable name for the kind of an argument type. */
    private static String kindOf(IASTExpression expr) {
        IType type = expr.getExpressionType();
        if (type instanceof ICompositeType) return "class";
        if (type instanceof org.eclipse.cdt.core.dom.ast.IPointerType) return "pointer";
        return "built-in";
    }
}
