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

import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTPointerOperator;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "nonconst-ref-temporary".
 *
 * <p>Detects: a non-const lvalue reference that is bound to a temporary
 * object. The temporary dies at the end of the full expression, so the
 * reference dangles as soon as it is used.</p>
 *
 * <p>Two forms are reported:</p>
 * <ul>
 *   <li>a variable of non-const reference type that is initialised with a
 *       temporary ({@code T& r = T();});</li>
 *   <li>a call that passes a temporary to a parameter of non-const lvalue
 *       reference type.</li>
 * </ul>
 *
 * <h2>Scope</h2>
 *
 * <p>The call form needs the declaration of the callee. Only declarations
 * that are visible in the same translation unit are used; a call to a
 * function that comes from an included header is not checked.</p>
 */
public final class NonConstRefToTemporaryChecker extends AbstractStyleCheck {

    /** The parameter lists of the functions declared in the unit. */
    private Map<String, List<IASTParameterDeclaration[]>> declarations = Map.of();

    public NonConstRefToTemporaryChecker() {
        super("nonconst-ref-temporary", "non-const reference bound to a temporary",
                REQUIRED, IASTEqualsInitializer.class, IASTFunctionCallExpression.class);
    }

    @Override
    public void init(StyleContext ctx) {
        Map<String, List<IASTParameterDeclaration[]>> map = new LinkedHashMap<>();
        for (IASTNode child : ctx.unit().getChildren()) {
            collectDeclaration(child, map);
        }
        declarations = map;
    }

    @Override
    public void finish(StyleContext ctx) {
        declarations = Map.of();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTEqualsInitializer init) {
            visitInitializer(init, ctx);
            return;
        }
        if (node instanceof IASTFunctionCallExpression call) {
            visitCall(call, ctx);
        }
    }

    // ─────────────────────────── the two forms ───────────────────────────

    /** A reference variable that is initialised with a temporary. */
    private void visitInitializer(IASTEqualsInitializer init, StyleContext ctx) {
        IASTNode parent = init.getParent();
        if (!(parent instanceof IASTDeclarator declarator)) return;
        if (!isLvalueReference(declarator)) return;
        if (isConst(declarator)) return;
        IASTInitializerClause clause = init.getInitializerClause();
        if (!(clause instanceof IASTExpression expr)) return;
        if (!isTemporary(expr)) return;
        flag(ctx, init, "non-const reference is bound to a temporary");
    }

    /** A call that passes a temporary to a non-const reference parameter. */
    private void visitCall(IASTFunctionCallExpression call, StyleContext ctx) {
        String name = calleeName(call);
        if (name == null) return;
        List<IASTParameterDeclaration[]> candidates = declarations.get(name);
        if (candidates == null) return;
        IASTInitializerClause[] args = call.getArguments();
        for (IASTParameterDeclaration[] params : candidates) {
            boolean mismatch = false;
            for (int i = 0; i < params.length && i < args.length; i++) {
                if (!isNonConstLvalueReference(params[i])) continue;
                if (!(args[i] instanceof IASTExpression expr)) continue;
                if (!isTemporary(expr)) continue;
                flag(ctx, args[i], "temporary is passed to the non-const reference"
                        + " parameter '" + parameterName(params[i]) + "' of '" + name + "'");
                mismatch = true;
                break;
            }
            if (mismatch) return;
        }
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Collects the parameter list of every function declared in the unit. */
    private static void collectDeclaration(IASTNode node,
                                           Map<String, List<IASTParameterDeclaration[]>> map) {
        if (!(node instanceof IASTSimpleDeclaration sd)) return;
        for (IASTDeclarator d : sd.getDeclarators()) {
            if (!(d instanceof IASTStandardFunctionDeclarator fd)) continue;
            IASTName name = fd.getName();
            if (name == null) continue;
            String raw = name.getRawSignature();
            if (raw == null || raw.isEmpty()) continue;
            map.computeIfAbsent(raw, k -> new ArrayList<>()).add(fd.getParameters());
        }
    }

    /** The plain name a call resolves to, or {@code null}. */
    private static String calleeName(IASTFunctionCallExpression call) {
        IASTExpression fnExpr = call.getFunctionNameExpression();
        if (!(fnExpr instanceof IASTIdExpression id)) return null;
        IASTName name = id.getName();
        if (name == null || name.isQualified()) return null;
        String raw = name.getRawSignature();
        return (raw == null || raw.isEmpty()) ? null : raw;
    }

    /** Whether the declarator declares a lvalue reference ({@code &}). */
    private static boolean isLvalueReference(IASTDeclarator declarator) {
        for (IASTPointerOperator op : declarator.getPointerOperators()) {
            String raw = op.getRawSignature();
            if ("&".equals(raw)) return true;
            if ("&&".equals(raw)) return false;
        }
        return false;
    }

    /** Whether the declaration the declarator belongs to is const. */
    private static boolean isConst(IASTDeclarator declarator) {
        IASTNode parent = declarator.getParent();
        if (parent instanceof IASTSimpleDeclaration sd) {
            return sd.getDeclSpecifier() != null && sd.getDeclSpecifier().isConst();
        }
        if (parent instanceof IASTParameterDeclaration pd) {
            return pd.getDeclSpecifier() != null && pd.getDeclSpecifier().isConst();
        }
        return false;
    }

    /** Whether a parameter is a non-const lvalue reference. */
    private static boolean isNonConstLvalueReference(IASTParameterDeclaration param) {
        if (param.getDeclarator() == null) return false;
        if (!isLvalueReference(param.getDeclarator())) return false;
        return param.getDeclSpecifier() == null || !param.getDeclSpecifier().isConst();
    }

    /** The declared name of a parameter, or {@code ""}. */
    private static String parameterName(IASTParameterDeclaration param) {
        if (param.getDeclarator() == null || param.getDeclarator().getName() == null) return "";
        String raw = param.getDeclarator().getName().getRawSignature();
        return raw == null ? "" : raw;
    }

    /**
     * Whether an expression denotes a temporary: a prvalue that is not an
     * lvalue, so it dies at the end of the full expression.
     */
    private static boolean isTemporary(IASTExpression expr) {
        return expr.getValueCategory() == IASTExpression.ValueCategory.PRVALUE;
    }
}
