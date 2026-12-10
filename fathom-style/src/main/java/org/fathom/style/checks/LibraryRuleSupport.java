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
package org.fathom.style.checks;

import java.util.ArrayList;
import org.eclipse.cdt.core.dom.ast.IASTCastExpression;
import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTElaboratedTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFieldReference;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNamedTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIncludeStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorStatement;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTLambdaExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNewExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTRangeBasedForStatement;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Shared helpers for the library rules of this package.
 *
 * <p>This helper lives inside the file of {@link CLibraryMixedChecker} on
 * purpose: the library rules are one package of the rule set, and the round's
 * contract fixes the set of files the package owns. A package-private
 * top-level class inside one of the package's own files keeps the shared code
 * next to the rules that use it without adding a file to the package.</p>
 *
 * <p>The helpers answer the three questions the library rules keep asking:</p>
 * <ul>
 *   <li><b>which function does a call name?</b> - the callee of a call is
 *       either an identifier (a free function, possibly qualified) or a field
 *       reference (a member function);</li>
 *   <li><b>where in the file is a node?</b> - the rules that correlate two
 *       sites (a free and a later use) need an order, and the file offset is
 *       the one that does not depend on the traversal;</li>
 *   <li><b>what type was a variable declared with?</b> - the corpus is parsed
 *       without an include path, so an expression's type is a problem type
 *       and useless; the declared type name is still there.</li>
 * </ul>
 */
final class LibraryRuleSupport {

    /** The C library headers the mixed-library rule looks for. */
    static final Set<String> C_LIBRARY_HEADERS = Set.of(
            "stdio.h", "stdlib.h", "string.h", "math.h", "time.h");

    /** The C++ library headers the mixed-library rule looks for. */
    static final Set<String> CPP_LIBRARY_HEADERS = Set.of(
            "iostream", "vector", "string", "algorithm", "memory", "map", "set");

    /** The signal headers the signal-header rule looks for. */
    static final Set<String> SIGNAL_HEADERS = Set.of("signal.h", "csignal");

    /** The setjmp headers the setjmp rule looks for. */
    static final Set<String> SETJMP_HEADERS = Set.of("setjmp.h", "csetjmp");

    /** The type-generic math headers the tgmath rule looks for. */
    static final Set<String> TGMATH_HEADERS = Set.of("tgmath.h", "ctgmath");

    /** The floating-point environment headers the fenv rule looks for. */
    static final Set<String> FENV_HEADERS = Set.of("fenv.h", "cfenv");

    private LibraryRuleSupport() {}

    // ─────────────────────────── names ───────────────────────────

    /**
     * The last segment of a possibly qualified name.
     *
     * <p>{@code "std::exit"} becomes {@code "exit"}, {@code "::exit"}
     * becomes {@code "exit"}.</p>
     */
    static String simpleName(String qualified) {
        if (qualified == null) return "";
        String s = qualified.trim();
        while (s.startsWith("::")) s = s.substring(2);
        int colon = s.lastIndexOf("::");
        return colon < 0 ? s : s.substring(colon + 2);
    }

    /** The raw signature of a name, trimmed; {@code ""} when there is none. */
    static String rawName(IASTName name) {
        if (name == null) return "";
        String raw = name.getRawSignature();
        return raw == null ? "" : raw.trim();
    }

    /**
     * The name of the function a call targets.
     *
     * <p>Only a call whose callee is an identifier has a name here: a member
     * call ({@code obj.method()}) names its member, not a free function, and
     * is left empty on purpose so that a library rule never fires on an
     * unrelated member function that happens to share a name.</p>
     */
    static String calleeName(IASTFunctionCallExpression call) {
        if (call == null) return "";
        IASTExpression fn = call.getFunctionNameExpression();
        if (fn instanceof IASTIdExpression id) return rawName(id.getName());
        return "";
    }

    /** The unqualified name of the function a call targets. */
    static String calleeSimpleName(IASTFunctionCallExpression call) {
        return simpleName(calleeName(call));
    }

    /** True when the call targets the named free function, whatever its qualification. */
    static boolean calls(IASTFunctionCallExpression call, String name) {
        return calleeSimpleName(call).equals(name);
    }

    /** True when the call targets one of the named free functions. */
    static boolean callsAny(IASTFunctionCallExpression call, Set<String> names) {
        return names.contains(calleeSimpleName(call));
    }

    /**
     * True when the call targets the named function, qualified by {@code std::}
     * or not qualified at all.
     *
     * <p>The C++ library rules use this rather than {@link #calls} so that a
     * program function called {@code move} or {@code sort} is not mistaken
     * for the standard one.</p>
     */
    static boolean callsStd(IASTFunctionCallExpression call, String name) {
        String qualified = calleeName(call);
        if (qualified.isEmpty()) return false;
        if (qualified.equals(name)) return true;
        return qualified.equals("std::" + name);
    }

    /** The name of the member a member call targets, {@code ""} otherwise. */
    static String memberName(IASTFunctionCallExpression call) {
        if (call == null) return "";
        if (call.getFunctionNameExpression() instanceof IASTFieldReference ref) {
            return rawName(ref.getFieldName());
        }
        return "";
    }

    /** The object a member call is made on, {@code null} when it is not a member call. */
    static IASTExpression memberOwner(IASTFunctionCallExpression call) {
        if (call == null) return null;
        if (call.getFunctionNameExpression() instanceof IASTFieldReference ref) {
            return ref.getFieldOwner();
        }
        return null;
    }

    /** The identifier an expression names, {@code ""} when it names none. */
    static String idName(IASTExpression expr) {
        if (expr instanceof IASTIdExpression id) return rawName(id.getName());
        return "";
    }

    // ─────────────────────────── positions ───────────────────────────

    /**
     * The offset of a node in the file, or {@code -1} when the node carries
     * no usable location.
     *
     * <p>Two sites are ordered by their offsets, which is what the rules
     * that correlate a free and a later use need.</p>
     */
    static int offset(IASTNode node) {
        if (node == null) return -1;
        try {
            IASTFileLocation loc = node.getFileLocation();
            if (loc == null) return -1;
            return loc.getNodeOffset();
        } catch (RuntimeException ex) {
            return -1;
        }
    }

    // ─────────────────────────── traversal ───────────────────────────

    /** Every node of the given type below the root, in tree order. */
    static <T extends IASTNode> List<T> collect(IASTNode root, Class<T> type) {
        List<T> out = new ArrayList<>();
        collectInto(root, type, out);
        return out;
    }

    private static <T extends IASTNode> void collectInto(IASTNode node,
                                                           Class<T> type,
                                                           List<T> out) {
        if (node == null) return;
        if (type.isInstance(node)) out.add(type.cast(node));
        IASTNode[] kids;
        try {
            kids = node.getChildren();
        } catch (RuntimeException ex) {
            return;
        }
        if (kids == null) return;
        for (IASTNode kid : kids) {
            if (kid != null) collectInto(kid, type, out);
        }
    }

    // ─────────────────────────── includes ───────────────────────────

    /**
     * The headers a translation unit includes, in include order.
     *
     * <p>The key is the header name as the directive spells it
     * ({@code "csignal"}, {@code "setjmp.h"}); the value is the directive
     * itself, so that a finding can point at the include line.</p>
     */
    static Map<String, IASTPreprocessorIncludeStatement> includedHeaders(IASTTranslationUnit tu) {
        Map<String, IASTPreprocessorIncludeStatement> out = new LinkedHashMap<>();
        if (tu == null) return out;
        IASTPreprocessorStatement[] statements;
        try {
            statements = tu.getAllPreprocessorStatements();
        } catch (RuntimeException ex) {
            return out;
        }
        if (statements == null) return out;
        for (IASTPreprocessorStatement ps : statements) {
            if (!(ps instanceof IASTPreprocessorIncludeStatement inc)) continue;
            IASTName name = inc.getName();
            if (name == null) continue;
            String raw = rawName(name);
            if (raw.isEmpty()) continue;
            out.putIfAbsent(raw, inc);
        }
        return out;
    }

    // ─────────────────────────── declared types ───────────────────────────

    /**
     * The declared type name of every variable the translation unit declares.
     *
     * <p>The corpus is parsed without an include path, so the type of an
     * expression is a problem type and cannot be read. The name the
     * declaration spells is still there, and it is what the rules that need
     * a type have to work from.</p>
     *
     * <p>The index is keyed by the variable name alone: a name declared in
     * two scopes with two types is a limitation of a single translation unit
     * view, and the rules that use the index only ask whether the name is a
     * standard library type.</p>
     */
    static Map<String, String> declaredTypes(IASTTranslationUnit tu) {
        Map<String, String> out = new LinkedHashMap<>();
        if (tu == null) return out;
        for (IASTSimpleDeclaration decl : collect(tu, IASTSimpleDeclaration.class)) {
            String type = declSpecName(decl.getDeclSpecifier());
            for (IASTDeclarator d : decl.getDeclarators()) {
                String name = rawName(d.getName());
                if (!name.isEmpty()) out.putIfAbsent(name, type);
            }
        }
        for (IASTParameterDeclaration p : collect(tu, IASTParameterDeclaration.class)) {
            String type = declSpecName(p.getDeclSpecifier());
            IASTDeclarator d = p.getDeclarator();
            if (d == null) continue;
            String name = rawName(d.getName());
            if (!name.isEmpty()) out.putIfAbsent(name, type);
        }
        return out;
    }

    /** The name of a declaration's type specifier, {@code ""} when it has none. */
    static String declSpecName(IASTNode declSpecifier) {
        if (declSpecifier == null) return "";
        if (declSpecifier instanceof IASTNamedTypeSpecifier named) {
            return rawName(named.getName());
        }
        if (declSpecifier instanceof IASTElaboratedTypeSpecifier elaborated) {
            return rawName(elaborated.getName());
        }
        if (declSpecifier instanceof IASTCompositeTypeSpecifier composite) {
            return rawName(composite.getName());
        }
        String raw = declSpecifier.getRawSignature();
        return raw == null ? "" : raw.replaceAll("\\s+", " ").trim();
    }

    /** True when a declared type name is the standard C++ string type. */
    static boolean isStdString(String declaredType) {
        if (declaredType == null) return false;
        String t = declaredType.trim();
        return t.equals("std::string") || t.equals("string");
    }

    // ─────────────────────────── initialisers ───────────────────────────

    /** The expression an initializer clause carries, {@code null} when it carries none. */
    static IASTExpression expressionOf(IASTInitializerClause clause) {
        if (clause instanceof IASTExpression expr) return expr;
        return null;
    }

    /** The expressions a call passes as arguments, in the order they are passed. */
    static List<IASTExpression> callArguments(IASTFunctionCallExpression call) {
        List<IASTExpression> out = new ArrayList<>();
        if (call == null) return out;
        IASTInitializerClause[] args = call.getArguments();
        if (args == null) return out;
        for (IASTInitializerClause arg : args) {
            IASTExpression expr = expressionOf(arg);
            if (expr != null) out.add(expr);
        }
        return out;
    }

    /** The expression a declarator is initialised with, {@code null} when it has none. */
    static IASTExpression initializerOf(IASTDeclarator declarator) {
        if (declarator == null) return null;
        IASTInitializer init = declarator.getInitializer();
        if (init instanceof IASTEqualsInitializer equals) {
            return expressionOf(equals.getInitializerClause());
        }
        return null;
    }

    // ─────────────────────────── local variables ───────────────────────────

    /**
     * A local variable of a function: the name it is known by, the type it
     * was declared with and the expression it was initialised with.
     */
    record Local(String name, String type, IASTDeclarator declarator,
                 IASTExpression initializer) {}

    /** The local variables a function declares, in declaration order. */
    static List<Local> localVariables(IASTNode function) {
        List<Local> out = new ArrayList<>();
        for (IASTSimpleDeclaration decl : collect(function, IASTSimpleDeclaration.class)) {
            String type = declSpecName(decl.getDeclSpecifier());
            for (IASTDeclarator declarator : decl.getDeclarators()) {
                String name = rawName(declarator.getName());
                if (name.isEmpty()) continue;
                out.add(new Local(name, type, declarator, initializerOf(declarator)));
            }
        }
        return out;
    }

    // ─────────────────────────── storage origins ───────────────────────────

    /** The kind of storage an expression produces. */
    enum Origin {
        /** The result of an allocator: the block lives on the heap. */
        ALLOCATOR,
        /** The result of getenv: the storage belongs to the environment. */
        ENVIRONMENT,
        /** The result of fopen: the handle has to be released with fclose. */
        FILE,
        /** A literal, or the address of one. */
        LITERAL,
        /** Something the rule cannot classify. */
        UNKNOWN
    }

    /**
     * The kind of storage an expression produces.
     *
     * <p>A cast is looked through, so a cast of an allocation is still an
     * allocation and a cast of a literal is still a literal.</p>
     */
    static Origin originOf(IASTExpression expression) {
        if (expression == null) return Origin.UNKNOWN;
        if (expression instanceof IASTCastExpression cast) {
            return originOf(cast.getOperand());
        }
        if (expression instanceof ICPPASTNewExpression) {
            return Origin.ALLOCATOR;
        }
        if (expression instanceof IASTLiteralExpression) {
            return Origin.LITERAL;
        }
        if (expression instanceof IASTUnaryExpression unary
                && unary.getOperator() == IASTUnaryExpression.op_amper) {
            Origin inner = originOf(unary.getOperand());
            return inner == Origin.LITERAL ? Origin.LITERAL : Origin.UNKNOWN;
        }
        if (expression instanceof IASTFunctionCallExpression call) {
            String name = calleeSimpleName(call);
            if (ALLOCATORS.contains(name)) return Origin.ALLOCATOR;
            if ("getenv".equals(name)) return Origin.ENVIRONMENT;
            if ("fopen".equals(name)) return Origin.FILE;
        }
        return Origin.UNKNOWN;
    }

    /** The allocator routines whose result lives on the heap. */
    static final Set<String> ALLOCATORS = Set.of(
            "malloc", "calloc", "realloc", "strdup");

    /** True when the subtree holds an identifier expression with the given name. */
    static boolean mentions(IASTNode node, String name) {
        if (node == null) return false;
        if (node instanceof IASTIdExpression id) {
            if (name.equals(rawName(id.getName()))) return true;
        }
        for (IASTNode kid : node.getChildren()) {
            if (kid != null && mentions(kid, name)) return true;
        }
        return false;
    }

    /** True when the subtree holds a function call. */
    static boolean containsCall(IASTNode node) {
        if (node == null) return false;
        if (node instanceof IASTFunctionCallExpression) return true;
        for (IASTNode kid : node.getChildren()) {
            if (kid != null && containsCall(kid)) return true;
        }
        return false;
    }

    // ─────────────────────────── predicates ───────────────────────────

    /**
     * True when the third argument of a call is a lambda whose body is a
     * single return of the literal {@code true}.
     *
     * <p>Such a predicate does not discriminate: it accepts every element.
     * A lambda with more than one statement, or one that returns the value
     * of a variable, is not such a predicate.</p>
     */
    static boolean hasConstantTruePredicate(IASTFunctionCallExpression call) {
        List<IASTExpression> arguments = callArguments(call);
        if (arguments.size() < 3) return false;
        IASTExpression argument = arguments.get(2);
        if (!(argument instanceof ICPPASTLambdaExpression lambda)) {
            return false;
        }
        List<IASTReturnStatement> returns =
                collect(lambda.getBody(), IASTReturnStatement.class);
        if (returns.size() != 1) return false;
        IASTExpression value = returns.get(0).getReturnValue();
        return value instanceof IASTLiteralExpression literal
                && literal.getKind()
                        == IASTLiteralExpression.lk_true;
    }

    // ─────────────────────────── range-based loops ───────────────────────────

    /** The member functions that change the container they are called on. */
    static final Set<String> CONTAINER_MUTATORS = Set.of(
            "push_back", "push_front", "insert", "erase", "clear",
            "resize", "sort", "reserve");

    /** The algorithms that change the container they are applied to. */
    static final Set<String> CONTAINER_ALGORITHMS = Set.of(
            "sort", "reverse", "rotate", "shuffle", "partial_sort",
            "unique", "remove", "remove_if");

    /**
     * The call inside a range-based loop's body that changes the container
     * the loop ranges over, {@code null} when the body holds none.
     */
    static IASTNode findContainerMutation(
            ICPPASTRangeBasedForStatement loop) {
        IASTExpression range = expressionOf(loop.getInitializerClause());
        if (!(range instanceof IASTIdExpression id)) return null;
        String container = rawName(id.getName());
        if (container.isEmpty()) return null;
        for (IASTFunctionCallExpression call
                : collect(loop.getBody(), IASTFunctionCallExpression.class)) {
            String member = memberName(call);
            if (CONTAINER_MUTATORS.contains(member)) {
                String owner = idName(memberOwner(call));
                if (container.equals(owner)) return call;
                continue;
            }
            if (CONTAINER_ALGORITHMS.contains(calleeSimpleName(call))) {
                for (IASTExpression argument : callArguments(call)) {
                    if (mentions(argument, container)) return call;
                }
            }
        }
        return null;
    }
}
