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
import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IArrayType;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.IFunction;
import org.eclipse.cdt.core.dom.ast.IFunctionType;
import org.eclipse.cdt.core.dom.ast.IPointerType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;
import org.eclipse.cdt.core.dom.ast.IVariable;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPFunction;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "implicit-pointer".
 *
 * <p>Detects: an implicit pointer conversion.</p>
 *
 * <p>A value that is not a pointer used where a pointer is expected is
 * converted silently. The rule reports the conversion when the value is
 * neither a pointer nor a null pointer constant, because only those two
 * cases have a meaning the programmer wrote down.</p>
 *
 * <h2>Scope</h2>
 *
 * <p>An argument is judged against the parameter type of the function it is
 * passed to. The parser resolves a call only when its arguments fit the
 * declaration, so the call that carries the weakness - the argument that
 * does not fit - is the one the parser cannot resolve. For those calls the
 * declaration of the function in this translation unit is looked up by name
 * and the parameter type is taken from it.</p>
 *
 * <p>Only the functions declared in this translation unit are known that way.
 * A call to a function of an included header, or to a function that is not
 * declared at all, has no parameter type to judge the argument against, so
 * the rule stays silent for it.</p>
 */
public final class ImplicitPointerConversionChecker extends AbstractStyleCheck {

    /** The parameter types of the functions declared in the unit, by name. */
    private Map<String, List<IType[]>> declaredParameters = Map.of();

    public ImplicitPointerConversionChecker() {
        super("implicit-pointer", "implicit pointer conversion",
                REQUIRED, IASTExpression.class);
    }

    @Override
    public void init(StyleContext ctx) {
        Map<String, List<IType[]>> map = new LinkedHashMap<>();
        ctx.unit().accept(new ASTVisitor() {
            {
                shouldVisitDeclarations = true;
            }
            @Override
            public int visit(IASTDeclaration decl) {
                if (decl instanceof IASTSimpleDeclaration simple) {
                    for (IASTDeclarator declarator : simple.getDeclarators()) {
                        if (!(declarator instanceof IASTStandardFunctionDeclarator)) continue;
                        record(map, declarator);
                    }
                } else if (decl instanceof IASTFunctionDefinition definition) {
                    record(map, definition.getDeclarator());
                }
                return super.visit(decl);
            }
        });
        declaredParameters = map;
    }

    @Override
    public void finish(StyleContext ctx) {
        declaredParameters = Map.of();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTExpression expr)) return;
        if (expr instanceof IASTFunctionCallExpression) return;
        IType from = typeOf(expr);
        IType to = expectedType(expr);
        if (from == null || to == null) return;
        if (!isResolved(from) || !isResolved(to)) return;
        if (!isPointer(to)) return;
        if (isPointer(from)) return;
        if (isArray(from)) return;
        if (isNullPointerConstant(expr)) return;
        flag(ctx, expr, "implicit pointer conversion");
    }

    // ─────────────────────── context resolution ───────────────────────

    private IType expectedType(IASTExpression expr) {
        IASTNode parent = expr.getParent();
        if (parent instanceof IASTEqualsInitializer init) {
            return declaredType(init);
        }
        if (parent instanceof IASTBinaryExpression binary) {
            if (binary.getOperator() == IASTBinaryExpression.op_assign) {
                return typeOf(binary.getOperand1());
            }
            return null;
        }
        if (parent instanceof IASTFunctionCallExpression call) {
            int index = argumentIndex(call, expr);
            if (index < 0) return null;
            return parameterType(call, index);
        }
        if (parent instanceof IASTReturnStatement ret) {
            return returnType(ret);
        }
        return null;
    }

    private static IType declaredType(IASTEqualsInitializer init) {
        IASTNode parent = init.getParent();
        if (!(parent instanceof IASTDeclarator declarator)) return null;
        IASTName name = declarator.getName();
        if (name == null) return null;
        IBinding binding;
        try {
            binding = name.resolveBinding();
        } catch (RuntimeException ex) {
            return null;
        }
        if (binding instanceof IVariable variable) return variable.getType();
        return null;
    }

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

    private static int argumentIndex(IASTFunctionCallExpression call, IASTExpression expr) {
        IASTInitializerClause[] args = call.getArguments();
        if (args == null) return -1;
        for (int i = 0; i < args.length; i++) {
            if (args[i] == expr) return i;
        }
        return -1;
    }

    private IType parameterType(IASTFunctionCallExpression call, int index) {
        IFunctionType functionType = calleeType(call);
        if (functionType != null) {
            IType[] params = functionType.getParameterTypes();
            if (params == null || index < 0 || index >= params.length) return null;
            return params[index];
        }
        IType[] declared = declaredParameterTypes(call);
        if (declared == null || index < 0 || index >= declared.length) return null;
        return declared[index];
    }

    private IFunctionType calleeType(IASTFunctionCallExpression call) {
        if (call instanceof ICPPASTFunctionCallExpression cpp) {
            ICPPFunction overload = cpp.getOverload();
            if (overload != null) {
                IType type = overload.getType();
                if (type instanceof IFunctionType functionType) return functionType;
            }
        }
        IASTExpression callee = call.getFunctionNameExpression();
        if (callee instanceof IASTIdExpression id && id.getName() != null) {
            IBinding binding;
            try {
                binding = id.getName().resolveBinding();
            } catch (RuntimeException ex) {
                return null;
            }
            if (binding instanceof IFunction function) {
                IType type = function.getType();
                if (type instanceof IFunctionType functionType) return functionType;
            }
        }
        return null;
    }

    /**
     * The parameter types of the function the call names, taken from the
     * declaration of that function in this translation unit.
     *
     * <p>The parser cannot resolve a call whose argument does not fit the
     * declaration, so the declaration is looked up by name for those
     * calls. A function that is not declared in this translation unit is
     * not known, and there is nothing to judge the argument against.</p>
     */
    private IType[] declaredParameterTypes(IASTFunctionCallExpression call) {
        IASTExpression callee = call.getFunctionNameExpression();
        if (!(callee instanceof IASTIdExpression id)) return null;
        IASTName name = id.getName();
        if (name == null || name.isQualified()) return null;
        String raw = name.getRawSignature();
        if (raw == null || raw.isEmpty()) return null;
        List<IType[]> candidates = declaredParameters.get(raw);
        if (candidates == null || candidates.isEmpty()) return null;
        IASTInitializerClause[] args = call.getArguments();
        int given = args == null ? 0 : args.length;
        for (IType[] params : candidates) {
            if (params.length == given) return params;
        }
        return candidates.get(0);
    }

    /** The parameter types of the function the declarator declares. */
    private static void record(Map<String, List<IType[]>> map, IASTDeclarator declarator) {
        if (declarator == null || declarator.getName() == null) return;
        String raw = declarator.getName().getRawSignature();
        if (raw == null || raw.isEmpty()) return;
        IType[] params = parameterTypesOf(declarator.getName());
        if (params == null) return;
        map.computeIfAbsent(raw, k -> new ArrayList<>()).add(params);
    }

    /** The parameter types of the function a name declares. */
    private static IType[] parameterTypesOf(IASTName name) {
        IBinding binding;
        try {
            binding = name.resolveBinding();
        } catch (RuntimeException ex) {
            return null;
        }
        if (!(binding instanceof IFunction function)) return null;
        IType type = function.getType();
        if (!(type instanceof IFunctionType functionType)) return null;
        IType[] params = functionType.getParameterTypes();
        return params == null ? new IType[0] : params;
    }

    // ─────────────────────── type helpers ───────────────────────

    private static IType typeOf(IASTExpression expr) {
        if (expr == null) return null;
        try {
            return expr.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private static boolean isPointer(IType type) {
        return resolve(type) instanceof IPointerType;
    }

    /**
     * An array is not converted into a pointer by an implicit conversion of
     * its own: it decays, which the array decay rule covers.
     */
    private static boolean isArray(IType type) {
        return resolve(type) instanceof IArrayType;
    }

    /**
     * True when the type is known well enough to judge. A type that stays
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
     * True for the two spellings of the null pointer constant: the
     * {@code nullptr} literal and the integer literal zero.
     */
    private static boolean isNullPointerConstant(IASTExpression expr) {
        if (!(expr instanceof IASTLiteralExpression literal)) return false;
        if (literal.getKind() == IASTLiteralExpression.lk_nullptr) return true;
        if (literal.getKind() != IASTLiteralExpression.lk_integer_constant) return false;
        try {
            return "0".equals(new String(literal.getValue()).trim());
        } catch (RuntimeException ex) {
            return false;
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
