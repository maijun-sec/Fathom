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

import java.util.Locale;

import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IType;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "implicit-conversion-from-bool".
 *
 * <p>Detects: an implicit conversion of a boolean value to a value of
 * another type.</p>
 *
 * <p>A boolean carries one bit of information, and a value of another type
 * cannot hold it back: {@code int32_t x = b;} turns "true" into 1 and
 * "false" into 0 without the reader seeing it. An explicit comparison says
 * what was meant, so the rule reports the conversion.</p>
 *
 * <p>Two sites are judged: the initialiser of a variable whose declared type
 * is not {@code bool}, and an argument passed to a parameter whose declared
 * type is not {@code bool}. A boolean used as the condition of a conditional
 * expression is not a conversion and is not reported: there the boolean
 * decides which value is produced, it is not converted into one.</p>
 *
 * <p>The declared type is read by name - the spelled declaration specifier -
 * because the corpus is parsed without an include path and a type such as
 * {@code int32_t} does not resolve. The type of the expression does resolve
 * for a plain {@code bool} variable or parameter, because {@code bool} is a
 * built-in; when it does not resolve, the declaration the expression names is
 * read instead.</p>
 *
 * <p><b>Known limitation.</b> A call whose callee is not visible in the
 * translation unit cannot be judged, so the rule stays silent on it. The same
 * holds for a parameter whose declared type the parser cannot name. When the
 * translation unit declares an overload set, the declaration whose parameter
 * count matches the call is the one that is read, so an overload set that
 * shares a parameter count is read by its first declaration.</p>
 */
public final class ImplicitConversionFromBoolChecker extends AbstractStyleCheck {

    public ImplicitConversionFromBoolChecker() {
        super("implicit-conversion-from-bool", "implicit conversion from bool",
                REQUIRED, IASTExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTExpression expr)) return;
        if (!isBoolValue(expr)) return;
        if (!isInitializerOfAnotherType(expr) && !isArgumentOfAnotherType(expr)) return;
        flag(ctx, expr, "implicit conversion from bool: " + expr.getRawSignature());
    }

    /**
     * Whether the expression is the initialiser of a variable of another
     * type.
     */
    private static boolean isInitializerOfAnotherType(IASTExpression expr) {
        if (!(expr.getParent() instanceof IASTEqualsInitializer init)) return false;
        if (init.getInitializerClause() != expr) return false;
        IASTDeclarator declarator = init.getParent() instanceof IASTDeclarator d ? d : null;
        if (declarator == null) return false;
        String declared = declaredTypeOf(declarator.getParent());
        if (declared == null || declared.isEmpty()) return false;
        return !isBool(declared);
    }

    /**
     * Whether the expression is an argument passed to a parameter of another
     * type.
     */
    private static boolean isArgumentOfAnotherType(IASTExpression expr) {
        if (!(expr.getParent() instanceof IASTFunctionCallExpression call)) return false;
        IASTInitializerClause[] args = call.getArguments();
        if (args == null) return false;
        int index = -1;
        for (int i = 0; i < args.length; i++) {
            if (args[i] == expr) {
                index = i;
                break;
            }
        }
        if (index < 0) return false;
        IASTParameterDeclaration[] parameters = SourceDeclarations.parametersOf(
                call, LibraryRuleSupport.calleeSimpleName(call), args.length);
        if (parameters == null || index >= parameters.length) return false;
        String declared = LibraryRuleSupport.declSpecName(parameters[index].getDeclSpecifier());
        if (declared == null || declared.isEmpty()) return false;
        return !isBool(declared);
    }

    /**
     * Whether the expression is a boolean value.
     *
     * <p>The type of the expression answers the question when the parser can
     * give one. When it cannot, the declaration the expression names is read
     * instead.</p>
     */
    private static boolean isBoolValue(IASTExpression expr) {
        IType type = SourceDeclarations.expressionType(expr);
        if (type != null) {
            String spelling = type.toString();
            if (spelling != null && !spelling.contains("@")
                    && !spelling.startsWith("org.eclipse")) {
                return isBool(spelling);
            }
        }
        IASTDeclarator declarator = SourceDeclarations.declaratorOf(expr);
        if (declarator == null) return false;
        String declared = declaredTypeOf(declarator.getParent());
        return declared != null && isBool(declared);
    }

    /**
     * The type a declaration spells, or {@code null} when the node is not a
     * declaration of a variable or a parameter.
     */
    private static String declaredTypeOf(IASTNode declaration) {
        if (declaration instanceof IASTSimpleDeclaration simple) {
            return LibraryRuleSupport.declSpecName(simple.getDeclSpecifier());
        }
        if (declaration instanceof IASTParameterDeclaration parameter) {
            return LibraryRuleSupport.declSpecName(parameter.getDeclSpecifier());
        }
        return null;
    }

    /**
     * Whether a written type name is the boolean type.
     *
     * <p>The qualifiers a declaration may carry are removed before the name
     * is compared, so {@code const bool} and {@code constexpr bool} are the
     * boolean type.</p>
     */
    private static boolean isBool(String spelling) {
        if (spelling == null) return false;
        String type = spelling.toLowerCase(Locale.ROOT)
                .replace("constexpr", "").replace("const", "")
                .replace("volatile", "").replace("static", "")
                .replaceAll("\\s+", "");
        return type.equals("bool");
    }
}
