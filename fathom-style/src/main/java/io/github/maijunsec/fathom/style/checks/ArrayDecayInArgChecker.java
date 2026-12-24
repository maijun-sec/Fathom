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
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTArrayDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTPointerOperator;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.IArrayType;
import org.eclipse.cdt.core.dom.ast.IPointerType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTReferenceOperator;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "array-decay-in-arg".
 *
 * <p>Detects: an array that decays to a pointer when it is passed to a
 * function that takes a pointer.</p>
 *
 * <p>When an array is passed to a function whose parameter is a pointer, the
 * array decays: the callee receives the address of the first element and
 * nothing else. The size of the array is not passed, so the callee has to
 * know it by other means. The rule reports the argument.</p>
 *
 * <p>This rule looks at the argument list of a call: it starts from the call
 * and asks whether one of the arguments is an array the callee takes as a
 * pointer.</p>
 *
 * <p>The array-ness is read from the declaration rather than from the type of
 * the expression: C++ adjusts a parameter of array type to a pointer, so the
 * expression {@code arr} of a parameter {@code int32_t arr[16]} has the type
 * {@code int32_t *} and the array is only visible in the declarator of the
 * declaration.</p>
 *
 * <p>This rule judges MISRA C++:2023 rule 7.11.2 - an array passed as a
 * function argument shall not decay to a pointer - and the shape the clause
 * document gives for that rule is a function call, which is what this rule
 * dispatches on. The conversion of an array to a pointer outside a call
 * argument is covered by {@link ImplicitArrayToPointerDecayChecker}; the two
 * rules never report the same place, because an argument of a call and a
 * conversion outside a call are different places.</p>
 *
 * <p>A string literal is not reported: it decays on every use and its size
 * the reader knows from the literal itself.</p>
 */
public final class ArrayDecayInArgChecker extends AbstractStyleCheck {

    public ArrayDecayInArgChecker() {
        super("array-decay-in-arg", "array passed to a function that takes a pointer",
                REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        IASTInitializerClause[] args = call.getArguments();
        if (args == null) return;
        IASTParameterDeclaration[] parameters = SourceDeclarations.parametersOf(
                call, LibraryRuleSupport.calleeSimpleName(call), args.length);
        if (parameters == null) return;
        for (int i = 0; i < args.length && i < parameters.length; i++) {
            if (!(args[i] instanceof IASTExpression value)) continue;
            if (isStringLiteral(value)) continue;
            if (!isArrayValue(value)) continue;
            if (!SourceDeclarations.isPointerParameter(parameters[i])) continue;
            flag(ctx, value, "array passed to a function that takes a pointer");
        }
    }

    /**
     * A string literal is an array too, but it decays on every use and its
     * size is of no interest to the reader, so it is not reported.
     */
    private static boolean isStringLiteral(IASTExpression value) {
        return value instanceof IASTLiteralExpression literal
                && literal.getKind() == IASTLiteralExpression.lk_string_literal;
    }

    /**
     * Whether the expression is an array.
     *
     * <p>The type of the expression answers the question when it can: an
     * array of a type the parser can see has an array type. When it cannot -
     * a parameter of array type is adjusted to a pointer by C++, and a type
     * the parser cannot resolve is a problem type - the declaration the
     * expression names is read instead.</p>
     */
    private static boolean isArrayValue(IASTExpression value) {
        if (SourceDeclarations.hasArrayType(value)) return true;
        IASTDeclarator declarator = SourceDeclarations.declaratorOf(value);
        return declarator != null && SourceDeclarations.declaresArray(declarator);
    }
}

/**
 * The declarations a translation unit holds, found by name.
 *
 * <p>This helper lives inside the file of {@link ArrayDecayInArgChecker} on
 * purpose: the rules of this package that need to know what a callee expects
 * share it, and the round's contract fixes the set of files the package owns.
 * A package-private top-level class inside one of the package's own files
 * keeps the shared code next to the rules that use it without adding a file
 * to the package.</p>
 *
 * <p>The corpus is parsed without an include path, so the type of a name a
 * standard header defines cannot be read: a call to a function whose
 * parameter is {@code int32_t *} binds to a problem binding, and the
 * parameter types of the resolved signature are problem types. The
 * declaration the translation unit holds is still there, so a rule that needs
 * to know what a callee expects reads that declaration by name.</p>
 */
final class SourceDeclarations {

    private SourceDeclarations() {}

    /**
     * The parameters the function of that name declares.
     *
     * <p>When the translation unit declares the name more than once - a
     * prototype and a definition, or an overload - the declaration whose
     * parameter count matches the call is the one that is used.</p>
     *
     * @param use          the node that names the callee
     * @param name         the name of the callee
     * @param argumentCount how many arguments the call passes
     * @return the parameters, or {@code null} when the translation unit does
     *         not declare the callee
     */
    static IASTParameterDeclaration[] parametersOf(IASTNode use, String name,
                                                   int argumentCount) {
        IASTTranslationUnit unit = translationUnitOf(use);
        if (unit == null || name == null || name.isEmpty()) return null;
        List<IASTStandardFunctionDeclarator> matches = new ArrayList<>();
        for (IASTStandardFunctionDeclarator declarator : functionDeclarators(unit)) {
            if (name.equals(LibraryRuleSupport.rawName(declarator.getName()))) {
                matches.add(declarator);
            }
        }
        if (matches.isEmpty()) return null;
        IASTStandardFunctionDeclarator chosen = matches.get(0);
        if (matches.size() > 1) {
            for (IASTStandardFunctionDeclarator candidate : matches) {
                IASTParameterDeclaration[] parameters = candidate.getParameters();
                if (parameters != null && parameters.length == argumentCount) {
                    chosen = candidate;
                    break;
                }
            }
        }
        IASTParameterDeclaration[] parameters = chosen.getParameters();
        return parameters == null ? new IASTParameterDeclaration[0] : parameters;
    }

    /**
     * The declarator of the variable the expression names.
     *
     * <p>The nearest declaration that starts before the use wins, so a local
     * shadows a parameter that carries the same name. Two variables of the
     * same name in two scopes of one translation unit are a limitation of
     * this view.</p>
     *
     * @param value the expression that names the variable
     * @return the declarator, or {@code null} when the expression names no
     *         variable the translation unit declares
     */
    static IASTDeclarator declaratorOf(IASTExpression value) {
        if (!(value instanceof IASTIdExpression id)) return null;
        IASTName name = id.getName();
        if (name == null) return null;
        return declaratorOf(value, LibraryRuleSupport.rawName(name));
    }

    /**
     * The declarator of the variable of that name, or {@code null} when the
     * translation unit does not declare it before the use.
     */
    static IASTDeclarator declaratorOf(IASTNode use, String name) {
        IASTTranslationUnit unit = translationUnitOf(use);
        if (unit == null || name == null || name.isEmpty()) return null;
        int useOffset = LibraryRuleSupport.offset(use);
        IASTDeclarator best = null;
        int bestOffset = Integer.MIN_VALUE;
        for (IASTSimpleDeclaration declaration
                : LibraryRuleSupport.collect(unit, IASTSimpleDeclaration.class)) {
            for (IASTDeclarator declarator : declaration.getDeclarators()) {
                IASTDeclarator candidate = nearest(declarator, name, useOffset, best, bestOffset);
                if (candidate != null) {
                    best = candidate;
                    bestOffset = LibraryRuleSupport.offset(candidate);
                }
            }
        }
        for (IASTParameterDeclaration parameter
                : LibraryRuleSupport.collect(unit, IASTParameterDeclaration.class)) {
            IASTDeclarator declarator = parameter.getDeclarator();
            if (declarator == null) continue;
            IASTDeclarator candidate = nearest(declarator, name, useOffset, best, bestOffset);
            if (candidate != null) {
                best = candidate;
                bestOffset = LibraryRuleSupport.offset(candidate);
            }
        }
        return best;
    }

    /** The declarator when it declares that name before the use and is nearer than the best. */
    private static IASTDeclarator nearest(IASTDeclarator declarator, String name,
                                          int useOffset, IASTDeclarator best, int bestOffset) {
        if (!name.equals(LibraryRuleSupport.rawName(declarator.getName()))) return null;
        int offset = LibraryRuleSupport.offset(declarator);
        if (useOffset >= 0 && offset > useOffset) return null;
        if (offset <= bestOffset) return null;
        return declarator;
    }

    /**
     * Whether a parameter is a pointer.
     *
     * <p>A reference is not a pointer: the reference operator is a pointer
     * operator as far as the syntax tree is concerned, but a reference to an
     * array receives the array itself and no decay happens. A parameter that
     * is itself declared as an array is not a pointer either; the language
     * adjusts it, and the declaration of that parameter is a shape of its
     * own.</p>
     */
    static boolean isPointerParameter(IASTParameterDeclaration parameter) {
        if (parameter == null) return false;
        return isPointerDeclarator(parameter.getDeclarator());
    }

    /**
     * Whether a declarator declares a pointer.
     *
     * <p>A reference is not a pointer: the reference operator is a pointer
     * operator as far as the syntax tree is concerned, but a reference to an
     * array receives the array itself and no decay happens. A declarator that
     * is itself declared as an array is not a pointer either; the language
     * adjusts it, and the declaration of that parameter is a shape of its
     * own.</p>
     */
    static boolean isPointerDeclarator(IASTDeclarator declarator) {
        for (int i = 0; i < 8 && declarator != null; i++) {
            IASTPointerOperator[] operators = declarator.getPointerOperators();
            if (operators != null) {
                for (IASTPointerOperator operator : operators) {
                    if (operator instanceof ICPPASTReferenceOperator) continue;
                    return true;
                }
            }
            declarator = declarator.getNestedDeclarator();
        }
        return false;
    }

    /**
     * Whether a type is a pointer, with the typedefs stripped.
     */
    static boolean isPointerType(IType type) {
        IType current = type;
        for (int i = 0; i < 8 && current instanceof ITypedef typedef; i++) {
            IType next = typedef.getType();
            if (next == null) return false;
            current = next;
        }
        return current instanceof IPointerType;
    }

    /** Whether a declarator declares an array. */
    static boolean declaresArray(IASTDeclarator declarator) {
        for (int i = 0; i < 8 && declarator != null; i++) {
            if (declarator instanceof IASTArrayDeclarator) return true;
            declarator = declarator.getNestedDeclarator();
        }
        return false;
    }

    /** Whether the type of the expression is an array. */
    static boolean hasArrayType(IASTExpression value) {
        IType type = expressionType(value);
        if (type == null) return false;
        IType current = type;
        for (int i = 0; i < 8 && current instanceof ITypedef typedef; i++) {
            IType next = typedef.getType();
            if (next == null) return false;
            current = next;
        }
        return current instanceof IArrayType;
    }

    /** The type of an expression, or {@code null} when the parser cannot give one. */
    static IType expressionType(IASTExpression value) {
        if (value == null) return null;
        try {
            return value.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /** The function declarators the translation unit holds. */
    private static List<IASTStandardFunctionDeclarator> functionDeclarators(
            IASTTranslationUnit unit) {
        List<IASTStandardFunctionDeclarator> out = new ArrayList<>();
        for (IASTSimpleDeclaration declaration
                : LibraryRuleSupport.collect(unit, IASTSimpleDeclaration.class)) {
            for (IASTDeclarator declarator : declaration.getDeclarators()) {
                if (declarator instanceof IASTStandardFunctionDeclarator standard) {
                    out.add(standard);
                }
            }
        }
        for (IASTFunctionDefinition definition
                : LibraryRuleSupport.collect(unit, IASTFunctionDefinition.class)) {
            IASTDeclarator declarator = definition.getDeclarator();
            if (declarator instanceof IASTStandardFunctionDeclarator standard) {
                out.add(standard);
            }
        }
        return out;
    }

    /** The translation unit a node belongs to, or {@code null} when it has none. */
    private static IASTTranslationUnit translationUnitOf(IASTNode node) {
        if (node == null) return null;
        try {
            return node.getTranslationUnit();
        } catch (RuntimeException ex) {
            return null;
        }
    }
}
