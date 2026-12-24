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

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTCastExpression;
import org.eclipse.cdt.core.dom.ast.IASTConditionalExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "assert-side-effects".
 *
 * <p>Detects: an {@code assert(...)} call whose controlling expression is a
 * constant expression - {@code assert(true)}, {@code assert(1 == 1)}, or an
 * assertion on a variable that is declared constant and initialised with a
 * constant expression.</p>
 *
 * <p>Such an assertion has the same outcome every time the program runs, so
 * it does not test anything: either it always holds and the check is dead
 * weight, or it never holds and the program stops at once. A build that
 * defines {@code NDEBUG} takes the whole assertion away, and whatever was
 * there to report the failure goes with it.</p>
 *
 * <p>The predicate is the shape of the controlling expression: it has to be
 * built from literals, from operators over literals, or from a variable that
 * is a constant expression itself. An assertion on a value the program
 * computes, on the result of a call or on a pointer is not reported.</p>
 *
 * <p>The finding is reported on the assertion call.</p>
 */
public final class AssertSideEffectsChecker extends AbstractStyleCheck {

    /** How deep the search for a constant initialiser goes. */
    private static final int MAX_DEPTH = 16;

    /** The variables the translation unit declares, by name. */
    private Map<String, IASTSimpleDeclaration> declarations = Map.of();

    public AssertSideEffectsChecker() {
        super("assert-side-effects", "assert whose controlling expression is constant",
              REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void init(StyleContext ctx) {
        declarations = declarationsByName(ctx.unit());
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        if (!LibraryRuleSupport.calls(call, "assert")) return;
        List<IASTExpression> arguments = LibraryRuleSupport.callArguments(call);
        if (arguments.isEmpty()) return;
        if (!isConstantExpression(arguments.get(0), 0)) return;
        flag(ctx, call, "assert() with a constant controlling expression: the "
                + "assertion has the same outcome every time the program runs");
    }

    /**
     * True when the expression can be evaluated at compile time.
     *
     * <p>The question is answered from the shape of the expression: a literal
     * is constant, an operator over constant operands is constant, and a
     * variable that is declared constant and initialised with a constant
     * expression is constant. Everything else - a call, a value the program
     * computes, a pointer - is not.</p>
     *
     * @param expression the expression to look at
     * @param depth how deep the search for a constant initialiser already is
     * @return whether the expression is a constant expression
     */
    private boolean isConstantExpression(IASTExpression expression, int depth) {
        if (expression == null || depth > MAX_DEPTH) return false;
        if (expression instanceof IASTLiteralExpression) return true;
        if (expression instanceof IASTIdExpression id) {
            return isConstantVariable(simpleNameOf(id), depth);
        }
        if (expression instanceof IASTUnaryExpression unary) {
            switch (unary.getOperator()) {
                case IASTUnaryExpression.op_plus:
                case IASTUnaryExpression.op_minus:
                case IASTUnaryExpression.op_tilde:
                case IASTUnaryExpression.op_not:
                    return isConstantExpression(unary.getOperand(), depth + 1);
                case IASTUnaryExpression.op_sizeof:
                case IASTUnaryExpression.op_alignOf:
                    return true;
                default:
                    return false;
            }
        }
        if (expression instanceof IASTBinaryExpression binary) {
            return isConstantExpression(binary.getOperand1(), depth + 1)
                    && isConstantExpression(binary.getOperand2(), depth + 1);
        }
        if (expression instanceof IASTCastExpression cast) {
            return isConstantExpression(cast.getOperand(), depth + 1);
        }
        if (expression instanceof IASTConditionalExpression conditional) {
            return isConstantExpression(
                            conditional.getLogicalConditionExpression(), depth + 1)
                    && isConstantExpression(
                            conditional.getPositiveResultExpression(), depth + 1)
                    && isConstantExpression(
                            conditional.getNegativeResultExpression(), depth + 1);
        }
        return false;
    }

    /**
     * True when the variable is declared constant and initialised with a
     * constant expression.
     *
     * <p>A pointer is not one: the value of a pointer is not known at compile
     * time, however the data it points to is qualified.</p>
     */
    private boolean isConstantVariable(String name, int depth) {
        IASTSimpleDeclaration declaration = declarations.get(name);
        if (declaration == null) return false;
        IASTDeclarator declarator = declaratorOf(declaration, name);
        if (declarator == null) return false;
        if (declarator.getPointerOperators().length > 0) return false;
        IASTDeclSpecifier specifier = declSpecifierOf(declarator);
        if (specifier == null || !isConstQualified(specifier)) return false;
        IASTExpression initializer = LibraryRuleSupport.initializerOf(declarator);
        return initializer != null && isConstantExpression(initializer, depth + 1);
    }

    /** True when the declaration states a constant type. */
    private static boolean isConstQualified(IASTDeclSpecifier specifier) {
        if (specifier.isConst()) return true;
        String raw = specifier.getRawSignature();
        return raw != null && raw.contains("const");
    }

    /** The name an identifier expression names, without its qualification. */
    private static String simpleNameOf(IASTIdExpression id) {
        return LibraryRuleSupport.simpleName(LibraryRuleSupport.rawName(id.getName()));
    }

    /** The declarator of a declaration that carries the given name. */
    private static IASTDeclarator declaratorOf(IASTSimpleDeclaration declaration,
                                                String name) {
        for (IASTDeclarator declarator : declaration.getDeclarators()) {
            String declared = LibraryRuleSupport.simpleName(
                    LibraryRuleSupport.rawName(declarator.getName()));
            if (name.equals(declared)) return declarator;
        }
        return null;
    }

    /** The declaration specifier of the declaration a declarator belongs to. */
    private static IASTDeclSpecifier declSpecifierOf(IASTDeclarator declarator) {
        for (IASTNode node = declarator; node != null; node = node.getParent()) {
            if (node instanceof IASTSimpleDeclaration declaration) {
                return declaration.getDeclSpecifier();
            }
        }
        return null;
    }

    /** The variables the translation unit declares, by name. */
    private static Map<String, IASTSimpleDeclaration> declarationsByName(
            IASTTranslationUnit unit) {
        Map<String, IASTSimpleDeclaration> out = new HashMap<>();
        for (IASTSimpleDeclaration declaration
                : LibraryRuleSupport.collect(unit, IASTSimpleDeclaration.class)) {
            for (IASTDeclarator declarator : declaration.getDeclarators()) {
                String name = LibraryRuleSupport.simpleName(
                        LibraryRuleSupport.rawName(declarator.getName()));
                if (!name.isEmpty()) out.putIfAbsent(name, declaration);
            }
        }
        return out;
    }
}
