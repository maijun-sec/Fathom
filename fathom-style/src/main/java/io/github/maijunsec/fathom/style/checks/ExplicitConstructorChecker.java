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

import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPConstructor;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "explicit-constructor".
 *
 * <p>Detects: a constructor that takes a single argument and is not marked
 * {@code explicit}.</p>
 *
 * <p>Such a constructor converts its argument to an object of the class
 * whenever the language looks for one, so a call that was meant to build
 * something else silently builds an object of this class instead.</p>
 *
 * <h2>Predicate</h2>
 * <p>The rule is dispatched on the function definition and on the function
 * declarator, because a constructor is often only declared in a class and
 * defined elsewhere. It fires when the declaration is a constructor, takes
 * exactly one parameter, is not marked {@code explicit}, and the parameter
 * is neither the class itself nor an initializer list. A copy or a move
 * constructor takes the class and can never be explicit, so reporting it
 * would be noise. A constructor that takes an initializer list serves the
 * list initialisation of the class rather than a conversion, and marking it
 * explicit would change what {@code T t = {a, b}} means.</p>
 */
public final class ExplicitConstructorChecker extends AbstractStyleCheck {

    public ExplicitConstructorChecker() {
        super("explicit-constructor", "single-argument constructor that is not explicit",
                ADVISORY, IASTFunctionDefinition.class, IASTFunctionDeclarator.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFunctionDefinition fn) {
            check(fn.getDeclarator(), fn.getDeclSpecifier(), fn, ctx);
            return;
        }
        if (node instanceof IASTFunctionDeclarator decl) {
            // A declarator that belongs to a definition is visited as well;
            // only a declarator that stands on its own is a declaration.
            if (!(decl.getParent() instanceof IASTSimpleDeclaration sd)) return;
            check(decl, sd.getDeclSpecifier(), sd, ctx);
        }
    }

    /** Checks one constructor declaration. */
    private void check(IASTFunctionDeclarator decl,
                               IASTDeclSpecifier spec,
                               IASTNode owner,
                               StyleContext ctx) {
        if (decl == null) return;
        IASTName name = decl.getName();
        if (name == null) return;
        String className = enclosingClassName(owner);
        if (!isConstructor(name, className)) return;
        IASTParameterDeclaration[] params = parametersOf(decl);
        if (params.length != 1) return;
        if (isExplicit(name, spec)) return;
        if (isInitializerList(params[0])) return;
        if (className != null && className.equals(typeNameOf(params[0]))) return;
        flag(ctx, decl, "single-argument constructor is not explicit: '"
                + name.getRawSignature().trim() + "'");
    }

    /**
     * Whether the declaration is a constructor. The binding tells it apart
     * from an ordinary member function; the name of the class is the
     * fallback when the binding does not resolve.
     */
    private static boolean isConstructor(IASTName name, String className) {
        try {
            if (name.resolveBinding() instanceof ICPPConstructor) return true;
        } catch (RuntimeException ex) {
            // fall through to the syntactic test
        }
        if (className == null) return false;
        String raw = name.getRawSignature();
        if (raw == null) return false;
        raw = raw.trim();
        int colon = raw.lastIndexOf("::");
        if (colon >= 0) raw = raw.substring(colon + 2).trim();
        return className.equals(raw);
    }

    /** Whether the constructor is marked {@code explicit}. */
    private static boolean isExplicit(IASTName name, IASTDeclSpecifier spec) {
        try {
            if (name.resolveBinding() instanceof ICPPConstructor ctor && ctor.isExplicit()) {
                return true;
            }
        } catch (RuntimeException ex) {
            // fall through to the syntactic test
        }
        if (spec == null) return false;
        String raw = spec.getRawSignature();
        return raw != null && raw.contains("explicit");
    }

    /**
     * Whether the parameter is an initializer list. Such a constructor serves
     * the list initialisation of the class and not a conversion.
     */
    private static boolean isInitializerList(IASTParameterDeclaration param) {
        if (param.getDeclSpecifier() == null) return false;
        String raw = param.getDeclSpecifier().getRawSignature();
        return raw != null && raw.contains("initializer_list");
    }

    /** The parameters of a function declarator. */
    private static IASTParameterDeclaration[] parametersOf(IASTFunctionDeclarator decl) {
        if (decl instanceof IASTStandardFunctionDeclarator std) return std.getParameters();
        return new IASTParameterDeclaration[0];
    }

    /**
     * The name of the type a parameter declares, with the qualifiers
     * removed, or {@code null} when the parameter has no type name.
     */
    private static String typeNameOf(IASTParameterDeclaration param) {
        if (param.getDeclSpecifier() == null) return null;
        String raw = param.getDeclSpecifier().getRawSignature();
        if (raw == null) return null;
        String cleaned = raw.replaceAll("\\bconst\\b", " ")
                .replaceAll("\\bvolatile\\b", " ")
                .replaceAll("\\s+", " ")
                .trim();
        int colon = cleaned.lastIndexOf("::");
        if (colon >= 0) cleaned = cleaned.substring(colon + 2).trim();
        return cleaned.isEmpty() ? null : cleaned;
    }

    /**
     * The simple name of the class a declaration belongs to.
     *
     * <p>A declaration inside a class names the class directly; a definition
     * outside a class names it in the qualifier of the function name, as in
     * {@code Good::Good}.</p>
     */
    private static String enclosingClassName(IASTNode owner) {
        if (owner == null) return null;
        for (IASTNode cur = owner.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompositeTypeSpecifier spec) {
                IASTName name = spec.getName();
                if (name == null) return null;
                String raw = name.getRawSignature();
                return raw == null || raw.trim().isEmpty() ? null : raw.trim();
            }
        }
        return qualifierOf(owner);
    }

    /**
     * The class part of the qualified name of a function, for a definition
     * that is written outside its class.
     */
    private static String qualifierOf(IASTNode owner) {
        IASTFunctionDeclarator decl = null;
        if (owner instanceof IASTFunctionDefinition fn) {
            decl = fn.getDeclarator();
        } else if (owner instanceof IASTSimpleDeclaration sd) {
            for (org.eclipse.cdt.core.dom.ast.IASTDeclarator d : sd.getDeclarators()) {
                if (d instanceof IASTFunctionDeclarator fd) {
                    decl = fd;
                    break;
                }
            }
        }
        if (decl == null || decl.getName() == null) return null;
        String raw = decl.getName().getRawSignature();
        if (raw == null) return null;
        raw = raw.trim();
        int colon = raw.lastIndexOf("::");
        if (colon < 0) return null;
        String qualifier = raw.substring(0, colon).trim();
        int space = qualifier.lastIndexOf(' ');
        return space < 0 ? qualifier : qualifier.substring(space + 1).trim();
    }
}
