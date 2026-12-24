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
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.ICompositeType;
import org.eclipse.cdt.core.dom.ast.IType;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "incorrect-number-of-arguments".
 *
 * <p>Detects: a call whose argument count does not fit the parameter list of
 * the function it calls, and an argument that is passed through an ellipsis
 * and whose type does not fit there - a class type, where the ellipsis
 * checks no type at all.</p>
 *
 * <p>The count is the weakness the rule id names. The type of an argument
 * passed through an ellipsis is what MISRA C++:2023 rule 8.2.11 (Required)
 * asks for: the type of an argument passed to a variadic parameter shall be
 * appropriate.</p>
 *
 * <h2>Scope</h2>
 *
 * <p>An ellipsis has no parameter to match the argument against, so nothing
 * checks the type of the argument that goes through it. The language leaves
 * the result undefined for an argument whose type the ellipsis cannot
 * carry, and the callee reads the argument as whatever type the caller
 * happened to pass.</p>
 *
 * <p>Only the functions declared in this translation unit are known, so only
 * the calls to them are checked. A call to a function of an included header
 * is not reported.</p>
 *
 * <h2>The two defects</h2>
 *
 * <p>They are reported apart, so a reader can tell them apart: a wrong
 * count is reported on the call, an argument of the wrong type is reported
 * on the argument.</p>
 */
public final class IncorrectNumberOfArgumentsChecker extends AbstractStyleCheck {

    /** The parameter lists of the functions declared in the unit. */
    private Map<String, List<Signature>> signatures = Map.of();

    public IncorrectNumberOfArgumentsChecker() {
        super("incorrect-number-of-arguments",
                "call with the wrong number of arguments or an inappropriate ellipsis argument",
                REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void init(StyleContext ctx) {
        Map<String, List<Signature>> map = new LinkedHashMap<>();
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
                                .add(new Signature(fd.getParameters(), fd.takesVarArgs()));
                    }
                }
                return super.visit(decl);
            }
        });
        signatures = map;
    }

    @Override
    public void finish(StyleContext ctx) {
        signatures = Map.of();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        String name = calleeName(call);
        if (name == null) return;
        List<Signature> candidates = signatures.get(name);
        if (candidates == null || candidates.isEmpty()) return;
        IASTInitializerClause[] args = call.getArguments();

        // The number of arguments has to fit the declaration the call goes
        // to. A call that fits one of the declarations of the name fits.
        if (!countFits(args.length, candidates)) {
            flag(ctx, call, "call to '" + name + "' passes " + args.length
                    + " arguments, which does not fit its declaration");
        }

        // An argument that goes through the ellipsis is not type checked at
        // all: the ellipsis has no parameter to match it against.
        for (Signature signature : candidates) {
            if (!signature.variadic) continue;
            for (int i = signature.parameters.length; i < args.length; i++) {
                if (!(args[i] instanceof IASTExpression expr)) continue;
                if (!isClassType(expr.getExpressionType())) continue;
                flag(ctx, args[i], "class type is passed to the variadic parameter of '"
                        + name + "'");
                return;   // one finding of this kind per call
            }
        }
    }

    // ─────────────────────────── helpers ───────────────────────────

    /**
     * Whether the number of arguments fits one of the declarations.
     *
     * <p>A variadic function takes the declared parameters and any number of
     * arguments after them; every other function takes exactly as many
     * arguments as it has parameters.</p>
     */
    private static boolean countFits(int given, List<Signature> candidates) {
        for (Signature signature : candidates) {
            int fixed = signature.parameters.length;
            if (signature.variadic ? given >= fixed : given == fixed) return true;
        }
        return false;
    }

    /** The parameter list of one declared function. */
    private static final class Signature {
        private final IASTParameterDeclaration[] parameters;
        private final boolean variadic;

        Signature(IASTParameterDeclaration[] parameters, boolean variadic) {
            this.parameters = parameters;
            this.variadic = variadic;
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

    /** Whether a resolved type is a class type. */
    private static boolean isClassType(IType type) {
        return type instanceof ICompositeType;
    }
}
