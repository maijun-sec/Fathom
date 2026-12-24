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
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTArraySubscriptExpression;
import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFieldReference;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCapture;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTLambdaExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "mutating-overlapping-range".
 *
 * <p>Detects: a standard algorithm that is given a predicate which changes
 * state that outlives the call.</p>
 *
 * <p>Such an algorithm does not do what its name says: the predicate is run
 * once per element, and every run changes the state the next run reads, so
 * the result depends on how many times the predicate ran and on the order it
 * ran in. A partition that counts the elements it has seen moves the
 * boundary of the range with every step.</p>
 *
 * <p>The predicate is the body of the predicate itself: it has to write to a
 * variable the predicate does not own - a global, a static or a variable the
 * predicate captured by reference - or to call something that does. A
 * predicate that only touches its own parameters and its own local variables
 * keeps to itself and is not reported.</p>
 *
 * <p>The finding is reported on the call that carries the predicate.</p>
 */
public final class MutatingOverlappingRangeChecker extends AbstractStyleCheck {

    /** The uses of a predicate that changes state that outlives the call. */
    private List<PredicateSideEffect.Site> sites = List.of();

    public MutatingOverlappingRangeChecker() {
        super("mutating-overlapping-range",
              "algorithm run with a predicate that changes state that outlives the call",
              REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void init(StyleContext ctx) {
        sites = PredicateSideEffect.sites(ctx.unit());
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        for (PredicateSideEffect.Site site : sites) {
            if (site.call() != call) continue;
            flag(ctx, site.call(), LibraryRuleSupport.calleeName(call)
                    + "() is run with a predicate that changes state that "
                    + "outlives the call: the result depends on how often and "
                    + "in which order the predicate runs");
            return;
        }
    }
}

/**
 * The predicates of the standard algorithms that change state that outlives
 * the call.
 *
 * <p>The helper lives inside the file of {@link MutatingOverlappingRangeChecker}
 * on purpose: the library rules are one package of the rule set, and the
 * round's contract fixes the set of files the package owns. A package-private
 * top-level class inside one of the package's own files keeps the shared code
 * next to the rules that use it without adding a file to the package.</p>
 *
 * <p>Three rules of the package report this one weakness, each at its own
 * place: the call that carries the predicate, the predicate itself, and the
 * expression inside the predicate that changes the state. The helper finds
 * the three of them once, so that the rules agree on what a side effect
 * is.</p>
 */
final class PredicateSideEffect {

    /** The standard algorithms whose last argument is a predicate. */
    static final Set<String> PREDICATE_ALGORITHMS = Set.of(
            "all_of", "any_of", "none_of", "count_if", "find_if", "find_if_not",
            "find_first_of", "find_last_of", "adjacent_find", "search", "search_n",
            "copy_if", "remove_if", "replace_if", "transform", "partition",
            "stable_partition", "unique");

    /** The member functions that change the object they are called on. */
    private static final Set<String> MUTATING_MEMBERS = Set.of(
            "push_back", "push_front", "pop_back", "pop_front", "insert", "erase",
            "clear", "resize", "reserve", "assign", "append", "swap", "sort",
            "reverse", "rotate");

    /**
     * One use of a predicate that changes state that outlives the call.
     *
     * @param call the call the predicate is passed to
     * @param predicate the predicate: a lambda or the definition of a function
     * @param effect the expression inside the predicate that changes the state
     */
    record Site(IASTFunctionCallExpression call, IASTNode predicate,
                IASTNode effect) {}

    private PredicateSideEffect() {}

    /**
     * Every use of a side-effecting predicate in the translation unit.
     *
     * @param unit the translation unit to look at
     * @return the uses, in the order the calls stand in the unit
     */
    static List<Site> sites(IASTTranslationUnit unit) {
        Map<String, IASTFunctionDefinition> functions = functionsByName(unit);
        List<Site> out = new ArrayList<>();
        for (IASTFunctionCallExpression call
                : LibraryRuleSupport.collect(unit, IASTFunctionCallExpression.class)) {
            Site site = site(call, functions);
            if (site != null) out.add(site);
        }
        return out;
    }

    /**
     * The use of a side-effecting predicate of one call, {@code null} when
     * the call does not carry one.
     */
    private static Site site(IASTFunctionCallExpression call,
                             Map<String, IASTFunctionDefinition> functions) {
        String name = LibraryRuleSupport.calleeSimpleName(call);
        if (!PREDICATE_ALGORITHMS.contains(name)) return null;
        String qualified = LibraryRuleSupport.calleeName(call);
        if (!qualified.equals(name) && !qualified.equals("std::" + name)) return null;
        List<IASTExpression> arguments = LibraryRuleSupport.callArguments(call);
        if (arguments.isEmpty()) return null;
        IASTExpression argument = arguments.get(arguments.size() - 1);

        IASTNode body;
        IASTNode predicate;
        Set<String> locals = new HashSet<>();
        if (argument instanceof ICPPASTLambdaExpression lambda) {
            body = lambda.getBody();
            predicate = lambda;
            Set<String> inner = new HashSet<>();
            inner.addAll(parameterNames(lambda.getDeclarator()));
            inner.addAll(declaredNames(body));
            locals.addAll(inner);
            locals.addAll(copiedNames(lambda, body, inner));
        } else if (argument instanceof IASTIdExpression id) {
            String function = LibraryRuleSupport.simpleName(
                    LibraryRuleSupport.rawName(id.getName()));
            IASTFunctionDefinition definition = functions.get(function);
            if (definition == null) return null;
            body = definition.getBody();
            predicate = definition;
            locals.addAll(parameterNames(definition.getDeclarator()));
            locals.addAll(declaredNames(body));
        } else {
            return null;
        }
        IASTNode effect = persistentEffect(body, locals, functions, new HashSet<>());
        if (effect == null) return null;
        return new Site(call, predicate, effect);
    }

    /**
     * The expression inside a predicate that changes state that outlives the
     * call, {@code null} when the predicate keeps to itself.
     */
    private static IASTNode persistentEffect(IASTNode body, Set<String> locals,
                                             Map<String, IASTFunctionDefinition> functions,
                                             Set<String> visited) {
        if (body == null) return null;
        for (IASTNode node : walk(body)) {
            if (node instanceof IASTBinaryExpression binary) {
                if (!isAssignment(binary.getOperator())) continue;
                if (!changesOuterState(binary.getOperand1(), locals)) continue;
                return binary;
            }
            if (node instanceof IASTUnaryExpression unary) {
                int operator = unary.getOperator();
                if (operator != IASTUnaryExpression.op_prefixIncr
                        && operator != IASTUnaryExpression.op_prefixDecr
                        && operator != IASTUnaryExpression.op_postFixIncr
                        && operator != IASTUnaryExpression.op_postFixDecr) {
                    continue;
                }
                if (!changesOuterState(unary.getOperand(), locals)) continue;
                return unary;
            }
            if (node instanceof IASTFunctionCallExpression call) {
                if (!callChangesState(call, locals, functions, visited)) continue;
                return call;
            }
        }
        return null;
    }

    /** True when the operator assigns a value. */
    private static boolean isAssignment(int operator) {
        switch (operator) {
            case IASTBinaryExpression.op_assign:
            case IASTBinaryExpression.op_multiplyAssign:
            case IASTBinaryExpression.op_divideAssign:
            case IASTBinaryExpression.op_moduloAssign:
            case IASTBinaryExpression.op_plusAssign:
            case IASTBinaryExpression.op_minusAssign:
            case IASTBinaryExpression.op_shiftLeftAssign:
            case IASTBinaryExpression.op_shiftRightAssign:
            case IASTBinaryExpression.op_binaryAndAssign:
            case IASTBinaryExpression.op_binaryXorAssign:
            case IASTBinaryExpression.op_binaryOrAssign:
                return true;
            default:
                return false;
        }
    }

    /**
     * True when the expression writes to state that outlives the predicate.
     *
     * <p>A name the predicate owns is its own; a name it does not own is the
     * state of the program.</p>
     */
    private static boolean changesOuterState(IASTExpression expression,
                                             Set<String> locals) {
        if (expression instanceof IASTIdExpression id) {
            return !locals.contains(LibraryRuleSupport.simpleName(
                    LibraryRuleSupport.rawName(id.getName())));
        }
        if (expression instanceof IASTFieldReference reference) {
            IASTExpression owner = reference.getFieldOwner();
            if (owner instanceof IASTIdExpression id) {
                return !locals.contains(LibraryRuleSupport.simpleName(
                        LibraryRuleSupport.rawName(id.getName())));
            }
            return true;
        }
        if (expression instanceof IASTArraySubscriptExpression subscript) {
            IASTExpression array = subscript.getArrayExpression();
            if (array instanceof IASTIdExpression id) {
                return !locals.contains(LibraryRuleSupport.simpleName(
                        LibraryRuleSupport.rawName(id.getName())));
            }
            return true;
        }
        return true;
    }

    /**
     * True when the call changes state that outlives it.
     *
     * <p>A member function that changes its object does; a function of the
     * translation unit does when its own body changes state that outlives
     * it; a function of another unit is not analysed, because what it does
     * is not in this file.</p>
     */
    private static boolean callChangesState(
            IASTFunctionCallExpression call, Set<String> locals,
            Map<String, IASTFunctionDefinition> functions, Set<String> visited) {
        String member = LibraryRuleSupport.memberName(call);
        if (!member.isEmpty()) return MUTATING_MEMBERS.contains(member);
        String name = LibraryRuleSupport.calleeSimpleName(call);
        if (name.isEmpty()) return false;
        IASTFunctionDefinition definition = functions.get(name);
        if (definition == null) return false;
        if (visited.contains(name)) return false;
        Set<String> path = new HashSet<>(visited);
        path.add(name);
        Set<String> inner = new HashSet<>(locals);
        inner.addAll(parameterNames(definition.getDeclarator()));
        inner.addAll(declaredNames(definition.getBody()));
        return persistentEffect(definition.getBody(), inner, functions, path) != null;
    }

    /**
     * The names the lambda holds by value.
     *
     * <p>A variable the lambda copies is changed in the copy, so the change
     * does not outlive the call.</p>
     */
    private static Set<String> copiedNames(ICPPASTLambdaExpression lambda,
                                           IASTNode body, Set<String> locals) {
        Set<String> out = new HashSet<>();
        Map<String, Boolean> explicit = new HashMap<>();
        ICPPASTCapture[] captures = lambda.getCaptures();
        if (captures != null) {
            for (ICPPASTCapture capture : captures) {
                if (capture == null || capture.getIdentifier() == null) continue;
                String name = LibraryRuleSupport.simpleName(
                        LibraryRuleSupport.rawName(capture.getIdentifier()));
                if (!name.isEmpty()) explicit.put(name, !capture.isByReference());
            }
        }
        boolean byCopy = lambda.getCaptureDefault()
                == ICPPASTLambdaExpression.CaptureDefault.BY_COPY;
        for (IASTIdExpression id
                : LibraryRuleSupport.collect(body, IASTIdExpression.class)) {
            String name = LibraryRuleSupport.simpleName(
                    LibraryRuleSupport.rawName(id.getName()));
            if (name.isEmpty() || locals.contains(name)) continue;
            Boolean copied = explicit.get(name);
            if (copied != null) {
                if (copied) out.add(name);
            } else if (byCopy) {
                out.add(name);
            }
        }
        return out;
    }

    /** The names of the parameters of a function or a lambda. */
    private static Set<String> parameterNames(IASTFunctionDeclarator declarator) {
        Set<String> out = new HashSet<>();
        if (!(declarator instanceof IASTStandardFunctionDeclarator standard)) {
            return out;
        }
        for (IASTParameterDeclaration parameter : standard.getParameters()) {
            if (parameter == null) continue;
            IASTDeclarator bound = parameter.getDeclarator();
            if (bound == null) continue;
            String name = LibraryRuleSupport.simpleName(
                    LibraryRuleSupport.rawName(bound.getName()));
            if (!name.isEmpty()) out.add(name);
        }
        return out;
    }

    /** The names the declarations inside a node introduce. */
    private static Set<String> declaredNames(IASTNode node) {
        Set<String> out = new HashSet<>();
        for (IASTNode current : walk(node)) {
            if (!(current instanceof IASTSimpleDeclaration declaration)) continue;
            for (IASTDeclarator declarator : declaration.getDeclarators()) {
                String name = LibraryRuleSupport.simpleName(
                        LibraryRuleSupport.rawName(declarator.getName()));
                if (!name.isEmpty()) out.add(name);
            }
        }
        return out;
    }

    /**
     * The nodes of a subtree, without the bodies of the lambdas inside it.
     *
     * <p>A lambda has a scope of its own, so what happens inside it is not
     * part of the predicate around it.</p>
     */
    private static List<IASTNode> walk(IASTNode node) {
        List<IASTNode> out = new ArrayList<>();
        collect(node, out);
        return out;
    }

    private static void collect(IASTNode node, List<IASTNode> out) {
        if (node == null) return;
        if (node instanceof ICPPASTLambdaExpression) return;
        out.add(node);
        for (IASTNode kid : node.getChildren()) collect(kid, out);
    }

    /** The functions of the translation unit, by name. */
    private static Map<String, IASTFunctionDefinition> functionsByName(
            IASTTranslationUnit unit) {
        Map<String, IASTFunctionDefinition> out = new LinkedHashMap<>();
        for (IASTFunctionDefinition definition
                : LibraryRuleSupport.collect(unit, IASTFunctionDefinition.class)) {
            IASTFunctionDeclarator declarator = definition.getDeclarator();
            if (declarator == null) continue;
            String name = LibraryRuleSupport.simpleName(
                    LibraryRuleSupport.rawName(declarator.getName()));
            if (!name.isEmpty()) out.putIfAbsent(name, definition);
        }
        return out;
    }
}
