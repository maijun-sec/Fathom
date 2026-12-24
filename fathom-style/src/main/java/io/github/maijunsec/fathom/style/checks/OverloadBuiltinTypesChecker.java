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

import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IBasicType;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.IParameter;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTOperatorName;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "overload-builtin".
 *
 * <p>Detects: an operator overload that takes a built-in type as an
 * argument.</p>
 *
 * <p>An operator that mixes a built-in type with a class type claims a
 * piece of the built-in type's vocabulary: the class now has its own
 * meaning for an operation that every other type of the language shares.
 * Two such classes that overload the same operator with the same built-in
 * type cannot be combined, and the compiler picks between them by rules
 * the reader has to know.</p>
 *
 * <p>Overloading an operator between two class types is not reported: there
 * the class stays within its own vocabulary.</p>
 */
public final class OverloadBuiltinTypesChecker extends AbstractStyleCheck {

    /** The built-in type names an operator may not be overloaded with. */
    private static final Set<String> BUILTIN_TYPES = Set.of(
            "bool", "char", "signed char", "unsigned char", "wchar_t",
            "char8_t", "char16_t", "char32_t", "short", "unsigned short",
            "int", "unsigned int", "long", "unsigned long",
            "long long", "unsigned long long", "float", "double",
            "long double", "void", "signed", "unsigned");

    public OverloadBuiltinTypesChecker() {
        super("overload-builtin", "operator overloading on a built-in type",
              ADVISORY, ICPPASTOperatorName.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTOperatorName op)) return;
        IASTFunctionDeclarator declarator = enclosingDeclarator(op);
        if (declarator == null) return;
        if (!(declarator instanceof ICPPASTFunctionDeclarator cpp)) return;
        for (IASTParameterDeclaration parameter : cpp.getParameters()) {
            if (!isBuiltinType(parameter)) continue;
            flag(ctx, op, "operator overload takes a built-in type");
            return;
        }
    }

    /** Whether the parameter has a built-in type. */
    private static boolean isBuiltinType(IASTParameterDeclaration parameter) {
        if (parameter.getDeclarator() != null) {
            IASTName name = parameter.getDeclarator().getName();
            if (name != null) {
                IBinding binding = name.resolveBinding();
                if (binding instanceof IParameter bound) {
                    IType type = bound.getType();
                    if (type instanceof IBasicType) return true;
                    if (type != null) return false;
                }
            }
        }
        IASTDeclSpecifier spec = parameter.getDeclSpecifier();
        if (spec == null) return false;
        return BUILTIN_TYPES.contains(spec.getRawSignature().trim());
    }

    /** The function declarator the operator belongs to. */
    private static IASTFunctionDeclarator enclosingDeclarator(IASTNode node) {
        for (IASTNode cur = node; cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTFunctionDeclarator declarator) return declarator;
        }
        return null;
    }
}
