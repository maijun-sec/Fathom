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

import java.util.Set;
import java.util.regex.Pattern;

import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNamedTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTQualifiedName;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTTemplateId;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "obsolete-function".
 *
 * <p>Detects: a use of a feature that the standard has deprecated or
 * removed - {@code std::auto_ptr}, {@code std::random_shuffle}, a dynamic
 * exception specification, and the C library functions that were withdrawn
 * from the standard.</p>
 *
 * <p>Covers MISRA C++:2023 rule 4.1.2 (Advisory).</p>
 *
 * <h2>Scope</h2>
 *
 * <p>The predicate has three parts, all of them name or shape tests on the
 * single translation unit:</p>
 * <ul>
 *   <li>a <b>type</b> whose name is {@code auto_ptr}. The name is looked
 *       for both in a type specifier and in an identifier, because a
 *       template-id written as the type of a local variable is parsed by
 *       the front end as an expression, so the name shows up as an
 *       identifier there;</li>
 *   <li>a <b>call</b> to one of the withdrawn library functions;</li>
 *   <li>a <b>function</b> that carries a dynamic exception specification -
 *       a {@code throw(...)} clause after the parameter list.</li>
 * </ul>
 *
 * <p>The overlap with the library and class packages is deliberate: one
 * standard section, several rules.</p>
 */
public final class ObsoleteFunctionChecker extends AbstractStyleCheck {

    /** The withdrawn library functions. */
    public static final Set<String> OBSOLETE_CALLS = Set.of(
            "random_shuffle", "bind1st", "bind2nd", "ptr_fun", "mem_fun",
            "uncaught_exception", "gets", "bzero", "bcopy", "mktemp", "tmpnam",
            "usleep", "random", "srandom");

    /** The withdrawn class templates. */
    private static final Set<String> OBSOLETE_TYPES = Set.of("auto_ptr");

    /** A {@code throw(...)} clause after the parameter list. */
    private static final Pattern THROW_SPECIFICATION =
            Pattern.compile("\\)\\s*throw\\s*\\(");

    public ObsoleteFunctionChecker() {
        super("obsolete-function", "use of a deprecated or removed feature",
              ADVISORY, IASTFunctionCallExpression.class, IASTNamedTypeSpecifier.class,
              IASTIdExpression.class, IASTFunctionDefinition.class,
              IASTSimpleDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFunctionCallExpression call) {
            String name = calleeName(call);
            if (name.isEmpty()) return;
            if (!OBSOLETE_CALLS.contains(name)) return;
            flag(ctx, call, "use of a deprecated or removed function: " + name);
            return;
        }
        if (node instanceof IASTNamedTypeSpecifier specifier) {
            IASTName name = specifier.getName();
            if (name == null) return;
            if (!OBSOLETE_TYPES.contains(baseName(name))) return;
            flag(ctx, specifier, "use of a deprecated or removed type: "
                    + baseName(name));
            return;
        }
        if (node instanceof IASTIdExpression id) {
            IASTName name = id.getName();
            if (name == null) return;
            String base = baseName(name);
            if (!OBSOLETE_TYPES.contains(base)) return;
            flag(ctx, id, "use of a deprecated or removed type: " + base);
            return;
        }
        if (node instanceof IASTFunctionDefinition definition) {
            IASTFunctionDeclarator declarator = definition.getDeclarator();
            if (declarator == null) return;
            if (!hasThrowSpecification(declarator)) return;
            flag(ctx, definition, "function uses a dynamic exception specification");
            return;
        }
        if (node instanceof IASTSimpleDeclaration declaration) {
            if (holdsDefinition(declaration)) return;
            for (IASTDeclarator declarator : declaration.getDeclarators()) {
                if (!(declarator instanceof IASTFunctionDeclarator function)) continue;
                if (!hasThrowSpecification(function)) continue;
                flag(ctx, declarator, "function uses a dynamic exception specification");
            }
        }
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** The name a call is written with, without the qualifier. */
    private static String calleeName(IASTFunctionCallExpression call) {
        IASTExpression function = call.getFunctionNameExpression();
        if (function == null) return "";
        String raw = function.getRawSignature();
        if (raw == null) return "";
        raw = raw.trim();
        int scope = raw.lastIndexOf("::");
        return scope < 0 ? raw : raw.substring(scope + 2);
    }

    /**
     * The name a qualified or template name ends with.
     *
     * <p>{@code std::auto_ptr} ends with {@code auto_ptr}, and so does
     * {@code std::auto_ptr&lt;int&gt;}: the template arguments are dropped
     * before the last segment is taken.</p>
     */
    private static String baseName(IASTName name) {
        IASTName last = name;
        if (name instanceof ICPPASTQualifiedName qualified) {
            IASTName tail = qualified.getLastName();
            if (tail != null) last = tail;
        }
        if (last instanceof ICPPASTTemplateId template) {
            IASTName templateName = template.getTemplateName();
            if (templateName != null) last = templateName;
        }
        String raw = last.getRawSignature();
        if (raw == null) return "";
        int open = raw.indexOf('<');
        if (open >= 0) raw = raw.substring(0, open);
        return raw.trim();
    }

    /** Whether the declarator carries a dynamic exception specification. */
    private static boolean hasThrowSpecification(IASTDeclarator declarator) {
        String raw = declarator.getRawSignature();
        if (raw == null) return false;
        return THROW_SPECIFICATION.matcher(raw).find();
    }

    /** Whether a declaration holds a function definition. */
    private static boolean holdsDefinition(IASTSimpleDeclaration declaration) {
        for (IASTNode child : declaration.getChildren()) {
            if (child instanceof IASTFunctionDefinition) return true;
        }
        return false;
    }
}
