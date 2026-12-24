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

import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.IPointerType;
import org.eclipse.cdt.core.dom.ast.IParameter;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTOperatorName;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "pointer-operator-overload".
 *
 * <p>Detects: an operator overload that takes a pointer type as an
 * argument.</p>
 *
 * <p>A pointer in an operator call says that the operation works on an
 * address, and the caller has to know what the operator does with it: does
 * it follow the pointer, does it compare the addresses, does it treat a
 * null pointer as an empty range? None of that is in the signature, and
 * the answer differs from one operator to the next.</p>
 *
 * <p>A class that works on addresses is better off saying so in the name
 * of its own member function, where the argument can be taken by
 * reference.</p>
 */
public final class PointerOperatorOverloadChecker extends AbstractStyleCheck {

    public PointerOperatorOverloadChecker() {
        super("pointer-operator-overload", "operator overloading on a pointer type",
              ADVISORY, ICPPASTOperatorName.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTOperatorName op)) return;
        IASTFunctionDeclarator declarator = enclosingDeclarator(op);
        if (declarator == null) return;
        if (!(declarator instanceof ICPPASTFunctionDeclarator cpp)) return;
        for (IASTParameterDeclaration parameter : cpp.getParameters()) {
            if (!isPointerType(parameter)) continue;
            flag(ctx, op, "operator overload takes a pointer type");
            return;
        }
    }

    /** Whether the parameter has a pointer type. */
    private static boolean isPointerType(IASTParameterDeclaration parameter) {
        if (parameter.getDeclarator() != null) {
            IASTName name = parameter.getDeclarator().getName();
            if (name != null) {
                IBinding binding = name.resolveBinding();
                if (binding instanceof IParameter bound) {
                    IType type = bound.getType();
                    if (type instanceof IPointerType) return true;
                    if (type != null) return false;
                }
            }
        }
        IASTDeclSpecifier spec = parameter.getDeclSpecifier();
        if (spec == null) return false;
        return spec.getRawSignature().contains("*");
    }

    /** The function declarator the operator belongs to. */
    private static IASTFunctionDeclarator enclosingDeclarator(IASTNode node) {
        for (IASTNode cur = node; cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTFunctionDeclarator declarator) return declarator;
        }
        return null;
    }
}
