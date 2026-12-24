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

import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTElaboratedTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNamedTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCatchHandler;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "catch-generic-exception".
 *
 * <p>Detects: a catch handler that catches a generic exception - the
 * catch-all handler {@code catch (...)} or one of the standard generic
 * exception types.</p>
 *
 * <p>The rule is mapped to MISRA C++:2023 rule 18.3.1. Note that this rule
 * reports the <em>generic</em> catch, while MISRA 18.3.1 asks for a
 * catch-all handler to be present: the two are opposite readings of the
 * same construct, and this rule follows the catalogue's description - a
 * generic catch hides the concrete failure from the caller.</p>
 *
 * <h2>What counts as generic</h2>
 * <ul>
 *   <li>{@code catch (...)} - the catch-all handler;</li>
 *   <li>{@code std::exception}, {@code exception}, {@code std::bad_exception}
 *       and {@code bad_exception} - the standard generic types.</li>
 * </ul>
 */
public final class CatchGenericExceptionChecker extends AbstractStyleCheck {

    /** The standard generic exception types. */
    private static final Set<String> GENERIC_TYPES = Set.of(
            "std::exception", "exception",
            "std::bad_exception", "bad_exception");

    public CatchGenericExceptionChecker() {
        super("catch-generic-exception", "catch of a generic exception type",
              ADVISORY, ICPPASTCatchHandler.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTCatchHandler handler)) return;
        if (handler.isCatchAll()) {
            flag(ctx, handler, "catch-all handler: every failure is caught alike");
            return;
        }
        String type = declaredTypeName(handler);
        if (type == null) return;
        if (!GENERIC_TYPES.contains(type)) return;
        flag(ctx, handler, "generic exception type caught: " + type);
    }

    /** The name of the caught type, as the declaration spells it. */
    private static String declaredTypeName(ICPPASTCatchHandler handler) {
        IASTDeclaration declaration = handler.getDeclaration();
        if (!(declaration instanceof IASTSimpleDeclaration simple)) return null;
        IASTDeclSpecifier spec = simple.getDeclSpecifier();
        if (spec instanceof IASTNamedTypeSpecifier named) {
            IASTName name = named.getName();
            return name == null ? null : name.getRawSignature();
        }
        if (spec instanceof IASTElaboratedTypeSpecifier elaborated) {
            IASTName name = elaborated.getName();
            return name == null ? null : name.getRawSignature();
        }
        return null;
    }
}
