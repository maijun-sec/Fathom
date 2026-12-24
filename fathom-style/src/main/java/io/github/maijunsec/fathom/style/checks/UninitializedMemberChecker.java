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
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTElaboratedTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFieldReference;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNamedTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IArrayType;
import org.eclipse.cdt.core.dom.ast.IBasicType;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.ICompositeType;
import org.eclipse.cdt.core.dom.ast.IPointerType;
import org.eclipse.cdt.core.dom.ast.IQualifierType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;
import org.eclipse.cdt.core.dom.ast.IVariable;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPConstructor;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTConstructorChainInitializer;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPReferenceType;
import org.eclipse.cdt.core.parser.ParserLanguage;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "uninitialized-member".
 *
 * <p>Detects: a direct non-static data member of a class that nothing
 * initializes.</p>
 *
 * <p>A member of a fundamental type that is never given a value holds
 * whatever the memory it was placed in happened to contain. The object looks
 * complete - it has the right members and the right types - so the code that
 * uses it has no way to tell that the member was never set, and the value it
 * reads is whatever the previous owner of that memory left behind. The
 * defect is invisible in the source and shows up as a wrong answer later.</p>
 *
 * <p>This is the shape MISRA C++:2023 rule 15.1.4 asks for: all direct,
 * non-static data members of a class should be initialized before the class
 * object is accessible.</p>
 *
 * <h2>What counts as initialized</h2>
 * <p>A member is initialized when one of these holds:</p>
 * <ul>
 *   <li>it carries a default member initialiser ({@code int x = 0;}),</li>
 *   <li>every constructor of the class names it in its initialiser list,</li>
 *   <li>every constructor of the class assigns to it in its body.</li>
 * </ul>
 * <p>A constructor that delegates to another constructor of the same class
 * inherits what that constructor initialises.</p>
 *
 * <h2>What is not reported</h2>
 * <p>A member whose type is a class is not reported: its own constructor
 * runs when the object is created, so the member holds a value. The members
 * of that class are checked by the rule in their own right, which is where
 * the defect behind such a member is reported.</p>
 *
 * <p>A member whose type cannot be resolved is not reported either. A rule
 * that reports what it cannot see produces findings nobody can act on.</p>
 *
 * <h2>Why the rule does not apply to C</h2>
 * <p>The rule only runs on C++ translation units. In C a struct member is
 * initialized where the object is created, by the aggregate initialiser at
 * the point of use, and a member declared without an initialiser is ordinary
 * C rather than a defect. The clause asks about the moment the class object
 * becomes accessible, and only a class with constructors has such a moment.</p>
 *
 * <h2>Known limits</h2>
 * <p>An assignment in a constructor body counts as an initialization even
 * when it sits behind a condition, so a member that is only sometimes
 * assigned is not reported. Deciding whether every path assigns it needs a
 * path analysis, which is not this rule's job.</p>
 */
public final class UninitializedMemberChecker extends AbstractStyleCheck {

    /**
     * The types the standard defines as typedefs of built-in types.
     *
     * <p>A member of one of these types holds an indeterminate value when
     * nothing initializes it, exactly like a member of a built-in type. The
     * list is the one the standard fixes, so it is carried here rather than
     * resolved: the corpus is parsed without an include path, and these
     * names come from headers the parse cannot read.</p>
     */
    private static final Set<String> STANDARD_FUNDAMENTAL_TYPEDEFS = Set.of(
            "int8_t", "int16_t", "int32_t", "int64_t",
            "uint8_t", "uint16_t", "uint32_t", "uint64_t",
            "int_least8_t", "int_least16_t", "int_least32_t", "int_least64_t",
            "uint_least8_t", "uint_least16_t", "uint_least32_t", "uint_least64_t",
            "int_fast8_t", "int_fast16_t", "int_fast32_t", "int_fast64_t",
            "uint_fast8_t", "uint_fast16_t", "uint_fast32_t", "uint_fast64_t",
            "intptr_t", "uintptr_t", "intmax_t", "uintmax_t",
            "size_t", "ptrdiff_t", "wchar_t", "char8_t", "char16_t", "char32_t");

    /** The constructors of the translation unit, by the name of their class. */
    private Map<String, List<IASTFunctionDefinition>> constructors = new HashMap<>();

    public UninitializedMemberChecker() {
        super("uninitialized-member", "data member that nothing initializes",
              ADVISORY, IASTCompositeTypeSpecifier.class);
    }

    @Override
    public void init(StyleContext ctx) {
        constructors = new HashMap<>();
        if (!isCpp(ctx)) return;
        for (IASTFunctionDefinition fn : functionDefinitions(ctx.unit())) {
            if (!isConstructor(fn)) continue;
            String name = simpleName(fn.getDeclarator() == null
                    ? null : fn.getDeclarator().getName());
            if (name == null) continue;
            constructors.computeIfAbsent(name, key -> new ArrayList<>()).add(fn);
        }
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCompositeTypeSpecifier spec)) return;
        if (!isCpp(ctx)) return;
        List<Member> members = dataMembers(spec);
        if (members.isEmpty()) return;
        String className = simpleName(spec.getName());
        List<IASTFunctionDefinition> ctors = className == null
                ? List.of() : constructors.getOrDefault(className, List.of());
        for (Member member : members) {
            if (member.defaultInitialized) continue;
            if (!member.indeterminate) continue;
            if (!ctors.isEmpty() && allInitialize(ctors, member)) continue;
            flag(ctx, member.declarator, "data member '" + member.name
                    + "' is never initialized");
        }
    }

    // ─────────────────────────── the members ───────────────────────────

    /** One direct, non-static data member of a class. */
    private static final class Member {
        final IASTDeclarator declarator;
        final String name;
        final IBinding binding;
        final boolean defaultInitialized;
        final boolean indeterminate;

        Member(IASTDeclarator declarator, String name, IBinding binding,
               boolean defaultInitialized, boolean indeterminate) {
            this.declarator = declarator;
            this.name = name;
            this.binding = binding;
            this.defaultInitialized = defaultInitialized;
            this.indeterminate = indeterminate;
        }
    }    /**
     * The direct, non-static data members of a class.
     *
     * <p>Only the members the class itself declares are collected: a nested
     * class is a member of the outer class, but its own members belong to
     * it, and the rule visits every class on its own.</p>
     */
    private static List<Member> dataMembers(IASTCompositeTypeSpecifier spec) {
        List<Member> members = new ArrayList<>();
        for (IASTDeclaration member : spec.getMembers()) {
            if (!(member instanceof IASTSimpleDeclaration decl)) continue;
            IASTDeclSpecifier declSpec = decl.getDeclSpecifier();
            if (declSpec == null) continue;
            int storage = declSpec.getStorageClass();
            if (storage == IASTDeclSpecifier.sc_static) continue;
            if (storage == IASTDeclSpecifier.sc_typedef) continue;
            for (IASTDeclarator declarator : decl.getDeclarators()) {
                if (declarator == null) continue;
                if (declarator instanceof IASTFunctionDeclarator) continue;
                IASTName name = declarator.getName();
                if (name == null) continue;
                String simple = simpleName(name);
                if (simple == null) continue;
                members.add(new Member(declarator, simple, resolve(name),
                        declarator.getInitializer() != null,
                        leavesIndeterminate(decl, declarator)));
            }
        }
        return members;
    }

    // ─────────────────────── the initialization ───────────────────────

    /** Whether every constructor of the class initializes the member. */
    private static boolean allInitialize(List<IASTFunctionDefinition> ctors,
                                         Member member) {
        for (IASTFunctionDefinition ctor : ctors) {
            if (initializes(ctor, member)) continue;
            if (delegates(ctor) && someInitialize(ctors, member)) continue;
            return false;
        }
        return true;
    }

    /** Whether one constructor initializes the member itself. */
    private static boolean initializes(IASTFunctionDefinition ctor, Member member) {
        for (ICPPASTConstructorChainInitializer entry : chainOf(ctor)) {
            IASTName id = entry.getMemberInitializerId();
            if (id == null) continue;
            String named = simpleName(id);
            if (named != null && named.equals(member.name)) return true;
        }
        IASTStatement body = ctor.getBody();
        return body != null && assigns(body, member);
    }

    /** Whether any constructor of the class initializes the member. */
    private static boolean someInitialize(List<IASTFunctionDefinition> ctors,
                                           Member member) {
        for (IASTFunctionDefinition ctor : ctors) {
            if (initializes(ctor, member)) return true;
        }
        return false;
    }

    /**
     * Whether the constructor delegates to another constructor.
     *
     * <p>A delegating constructor names no member in its initialiser list:
     * it names another constructor instead. The same shape appears when a
     * constructor initialises a base class, which does not say anything
     * about the members of this class either.</p>
     */
    private static boolean delegates(IASTFunctionDefinition ctor) {
        for (ICPPASTConstructorChainInitializer entry : chainOf(ctor)) {
            if (entry.getMemberInitializerId() == null) return true;
        }
        return false;
    }

    /** The constructor initialiser list of a constructor. */
    private static ICPPASTConstructorChainInitializer[] chainOf(IASTFunctionDefinition ctor) {
        List<ICPPASTConstructorChainInitializer> entries = new ArrayList<>();
        for (IASTNode child : ctor.getChildren()) {
            if (child instanceof ICPPASTConstructorChainInitializer entry) {
                entries.add(entry);
            }
        }
        if (!entries.isEmpty()) return entries.toArray(new ICPPASTConstructorChainInitializer[0]);
        if (ctor.getDeclarator() instanceof ICPPASTFunctionDeclarator decl) {
            ICPPASTConstructorChainInitializer[] chain = decl.getConstructorChain();
            if (chain != null) return chain;
        }
        return new ICPPASTConstructorChainInitializer[0];
    }

    /** Whether the subtree assigns to the member. */
    private static boolean assigns(IASTNode node, Member member) {
        for (IASTNode child : node.getChildren()) {
            if (child instanceof IASTBinaryExpression binary
                    && binary.getOperator() == IASTBinaryExpression.op_assign
                    && names(binary.getOperand1(), member)) {
                return true;
            }
            if (assigns(child, member)) return true;
        }
        return false;
    }

    /** Whether an expression names the member. */
    private static boolean names(IASTExpression expr, Member member) {
        if (expr instanceof IASTIdExpression id) {
            return matches(id.getName(), member);
        }
        if (expr instanceof IASTFieldReference field) {
            if (!isThis(field.getFieldOwner())) return false;
            return matches(field.getFieldName(), member);
        }
        return false;
    }

    /** Whether an expression is the implicit object of the member function. */
    private static boolean isThis(IASTExpression owner) {
        if (owner == null) return false;
        String raw = owner.getRawSignature();
        return raw != null && raw.trim().equals("this");
    }

    /** Whether a name is the member. */
    private static boolean matches(IASTName name, Member member) {
        if (name == null) return false;
        IBinding binding = resolve(name);
        if (member.binding != null && binding != null) return binding == member.binding;
        String simple = simpleName(name);
        return simple != null && simple.equals(member.name);
    }

    // ─────────────────────────── the type ───────────────────────────

    /**
     * Whether default-initializing the member leaves its value indeterminate.
     *
     * <p>A fundamental type, an enumeration, a pointer and a reference have
     * no constructor of their own: default-initializing one of them leaves
     * whatever the memory held. A class type runs its own constructor, so
     * its value is set.</p>
     *
     * <p>The corpus is parsed without an include path, so the type of a
     * member whose type comes from a header cannot be resolved. The declared
     * type is then read by name: a built-in type keyword and the names the
     * standard defines as typedefs of built-in types are fundamental, and
     * everything else is left alone, because a type the rule cannot see may
     * well be a class whose constructor initializes the member.</p>
     */
    private static boolean leavesIndeterminate(IASTSimpleDeclaration decl,
                                               IASTDeclarator declarator) {
        Boolean byType = classify(resolvedType(declarator));
        if (byType != null) return byType;
        return declaredTypeIsFundamental(decl.getDeclSpecifier());
    }

    /** The resolved type of a declarator, or {@code null} when there is none. */
    private static IType resolvedType(IASTDeclarator declarator) {
        IASTName name = declarator.getName();
        if (name == null) return null;
        IBinding binding = resolve(name);
        if (!(binding instanceof IVariable variable)) return null;
        return variable.getType();
    }

    /**
     * Whether a type leaves its value indeterminate when default-initialized.
     *
     * @return {@code null} when the type says nothing about it
     */
    private static Boolean classify(IType type) {
        if (type == null) return null;
        if (type instanceof ITypedef typedef) return classify(typedef.getType());
        if (type instanceof IQualifierType qualifier) {
            return classify(qualifier.getType());
        }
        if (type instanceof IArrayType array) return classify(array.getType());
        if (type instanceof ICPPReferenceType) return Boolean.TRUE;
        if (type instanceof IPointerType) return Boolean.TRUE;
        if (type instanceof IBasicType) return Boolean.TRUE;
        if (type instanceof ICompositeType) return Boolean.FALSE;
        return null;
    }

    /**
     * Whether the declared type is a fundamental type, read by name.
     *
     * <p>This is the fallback for a type the parse cannot resolve. A
     * built-in type keyword names a fundamental type; a named type is
     * fundamental when the standard defines it as a typedef of one - the
     * fixed-width integer types, the size types and the character types.
     * Any other name may be a class, so it is not reported.</p>
     */
    private static boolean declaredTypeIsFundamental(IASTDeclSpecifier spec) {
        if (spec == null) return false;
        if (spec instanceof IASTSimpleDeclSpecifier simple) {
            return simple.getType() != IASTSimpleDeclSpecifier.t_unspecified;
        }
        IASTName name = null;
        if (spec instanceof IASTNamedTypeSpecifier named) {
            name = named.getName();
        } else if (spec instanceof IASTElaboratedTypeSpecifier elaborated) {
            name = elaborated.getName();
        }
        if (name == null) return false;
        return STANDARD_FUNDAMENTAL_TYPEDEFS.contains(simpleName(name));
    }

    // ─────────────────────────── the helpers ───────────────────────────

    /** Whether the translation unit is a C++ one. */
    private static boolean isCpp(StyleContext ctx) {
        if (ctx == null || ctx.unit() == null) return false;
        ParserLanguage language = ctx.unit().getParserLanguage();
        return language != null && language.isCPP();
    }

    /** Every function definition in the subtree. */
    private static List<IASTFunctionDefinition> functionDefinitions(IASTNode node) {
        List<IASTFunctionDefinition> found = new ArrayList<>();
        collectFunctionDefinitions(node, found);
        return found;
    }

    private static void collectFunctionDefinitions(IASTNode node,
                                                   List<IASTFunctionDefinition> found) {
        if (node instanceof IASTFunctionDefinition fn) {
            found.add(fn);
        }
        for (IASTNode child : node.getChildren()) {
            collectFunctionDefinitions(child, found);
        }
    }

    /** Whether a function definition is a constructor. */
    private static boolean isConstructor(IASTFunctionDefinition fn) {
        if (fn.getDeclarator() == null || fn.getDeclarator().getName() == null) {
            return false;
        }
        IASTName name = fn.getDeclarator().getName();
        try {
            if (name.resolveBinding() instanceof ICPPConstructor) return true;
        } catch (RuntimeException ex) {
            // fall through to the syntactic test
        }
        return false;
    }

    /** The simple name of a name, without the qualifier. */
    private static String simpleName(IASTName name) {
        if (name == null) return null;
        String raw = name.getRawSignature();
        if (raw == null) return null;
        raw = raw.trim();
        int colon = raw.lastIndexOf("::");
        if (colon >= 0) raw = raw.substring(colon + 2).trim();
        return raw.isEmpty() ? null : raw;
    }

    /** The binding of a name, or {@code null} when it cannot be resolved. */
    private static IBinding resolve(IASTName name) {
        if (name == null) return null;
        try {
            return name.resolveBinding();
        } catch (RuntimeException ex) {
            return null;
        }
    }
}
