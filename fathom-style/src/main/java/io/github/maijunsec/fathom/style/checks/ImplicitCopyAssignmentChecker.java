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
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTPointerOperator;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "implicit-copy-assignment".
 *
 * <p>Detects: a class that owns a raw pointer, or that declares a copy
 * constructor or a destructor of its own, and still relies on the
 * implicitly generated copy assignment operator.</p>
 *
 * <p>Once a class takes over the management of a resource, the implicitly
 * generated copy assignment operator copies the resource without releasing
 * the one the target already holds, and the copy that is made is shallow.
 * A class that owns a raw pointer therefore has to write its copy
 * assignment operator, and a class that writes its own copy constructor or
 * its own destructor is expected to write its copy assignment operator as
 * well.</p>
 *
 * <h2>Predicate</h2>
 * <p>The rule is dispatched on the composite type specifier of a class. The
 * member functions the class declares are examined: a copy constructor is a
 * constructor with exactly one parameter whose type is the class itself, a
 * destructor is a member function whose name starts with a tilde, and a copy
 * assignment operator is an {@code operator=} with exactly one parameter
 * whose type is the class itself. The data members are examined as well: a
 * data member whose declarator carries a pointer operator is a raw pointer
 * the class owns. The class is reported when it declares no copy assignment
 * operator and either owns a raw pointer or declares a copy constructor or
 * a destructor of its own.</p>
 */
public final class ImplicitCopyAssignmentChecker extends AbstractStyleCheck {

    /** The name of the copy assignment operator. */
    private static final String COPY_ASSIGNMENT = "operator=";

    public ImplicitCopyAssignmentChecker() {
        super("implicit-copy-assignment",
                "class relies on the implicit copy assignment operator",
                REQUIRED, IASTCompositeTypeSpecifier.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCompositeTypeSpecifier spec)) return;
        String className = className(spec);
        if (className == null) return;
        boolean copyConstructor = false;
        boolean destructor = false;
        boolean copyAssignment = false;
        for (IASTDeclaration member : spec.getMembers()) {
            IASTFunctionDeclarator decl = declaratorOf(member);
            if (decl == null) continue;
            String name = nameOf(decl);
            if (name == null) continue;
            if (name.startsWith("~")) {
                destructor = true;
                continue;
            }
            if (COPY_ASSIGNMENT.equals(name)) {
                if (hasClassParameter(decl, className)) copyAssignment = true;
                continue;
            }
            if (name.equals(className) && hasClassParameter(decl, className)) {
                copyConstructor = true;
            }
        }
        if (copyAssignment) return;
        if (!copyConstructor && !destructor && !ownsPointer(spec)) return;
        flag(ctx, spec, "class '" + className
                + "' relies on the implicit copy assignment operator");
    }

    /** Whether the class owns a raw pointer. */
    private static boolean ownsPointer(IASTCompositeTypeSpecifier spec) {
        for (IASTDeclaration member : spec.getMembers()) {
            if (!(member instanceof IASTSimpleDeclaration decl)) continue;
            for (IASTDeclarator declarator : decl.getDeclarators()) {
                // A member function is not a member the class owns.
                if (declarator instanceof IASTFunctionDeclarator) continue;
                if (hasPointerOperator(declarator)) return true;
            }
        }
        return false;
    }

    /** Whether the declarator carries a pointer operator. */
    private static boolean hasPointerOperator(IASTDeclarator declarator) {
        for (IASTPointerOperator op : declarator.getPointerOperators()) {
            if (op == null) continue;
            String raw = op.getRawSignature();
            // A reference is not a pointer: the class does not own it.
            if (raw != null && "*".equals(raw.trim())) return true;
        }
        return false;
    }

    /** The function declarator of a member declaration, or {@code null}. */
    private static IASTFunctionDeclarator declaratorOf(IASTDeclaration member) {
        if (member instanceof IASTFunctionDefinition fn) return fn.getDeclarator();
        if (member instanceof IASTSimpleDeclaration sd) {
            for (IASTDeclarator d : sd.getDeclarators()) {
                if (d instanceof IASTFunctionDeclarator fd) return fd;
            }
        }
        return null;
    }

    /** The printed name of a function declarator. */
    private static String nameOf(IASTFunctionDeclarator decl) {
        IASTName name = decl.getName();
        if (name == null) return null;
        String raw = name.getRawSignature();
        return raw == null ? null : raw.trim();
    }

    /**
     * Whether the function takes exactly one parameter whose type is the
     * class itself (or a reference to it).
     */
    private static boolean hasClassParameter(IASTFunctionDeclarator decl, String className) {
        IASTParameterDeclaration[] params = parametersOf(decl);
        if (params.length != 1) return false;
        return className.equals(typeNameOf(params[0]));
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

    /** The simple name of the class a composite type specifier declares. */
    private static String className(IASTCompositeTypeSpecifier spec) {
        IASTName name = spec.getName();
        if (name == null) return null;
        String raw = name.getRawSignature();
        if (raw == null) return null;
        raw = raw.trim();
        return raw.isEmpty() ? null : raw;
    }
}
