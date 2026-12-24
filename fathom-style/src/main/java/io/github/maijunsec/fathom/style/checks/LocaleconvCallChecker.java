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

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "localeconv-call".
 *
 * <p>Detects: a call to {@code localeconv}, {@code getenv}, {@code setlocale}
 * or {@code strerror} whose result is bound to a pointer that is not
 * const-qualified.</p>
 *
 * <p>Covered by MISRA C++:2023 rule 25.5.2 (Mandatory): the storage behind
 * those pointers belongs to the library - the environment block, the locale
 * tables, the table of error messages - and the library may replace it at any
 * time. A caller that writes through the pointer corrupts state it does not
 * own, so the pointer has to be declared as pointing to constant data. The
 * call itself is not the finding: the pointer that receives the result is.</p>
 *
 * <p>The predicate is the declared type of the variable the result is bound
 * to, read from the declaration rather than from the type of the expression,
 * because the corpus is parsed without an include path and the type of the
 * expression is a problem type there. A result that is not bound to a
 * variable of the translation unit is not reported.</p>
 *
 * <p>The finding is reported on the call.</p>
 */
public final class LocaleconvCallChecker extends AbstractStyleCheck {

    /** The library functions whose result is a pointer the library owns. */
    private static final Set<String> LIBRARY_POINTERS = Set.of(
            "localeconv", "getenv", "setlocale", "strerror");

    /** The declarators of the translation unit, by variable name. */
    private Map<String, IASTDeclarator> declarators = Map.of();

    public LocaleconvCallChecker() {
        super("localeconv-call",
              "result of a library function bound to a pointer that is not const",
              MANDATORY, IASTFunctionCallExpression.class);
    }

    @Override
    public void init(StyleContext ctx) {
        declarators = declaratorsByName(ctx.unit());
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        if (!LibraryRuleSupport.callsAny(call, LIBRARY_POINTERS)) return;
        IASTDeclarator declarator = boundDeclarator(call);
        if (declarator == null) return;
        if (pointeeIsConst(declarator)) return;
        flag(ctx, call, "the result of "
                + LibraryRuleSupport.calleeSimpleName(call)
                + "() is bound to a pointer that is not const: the library owns "
                + "the storage it points to");
    }

    /**
     * The declarator of the variable the result is bound to, {@code null}
     * when the result is not bound to a variable of the translation unit.
     */
    private IASTDeclarator boundDeclarator(IASTFunctionCallExpression call) {
        IASTNode parent = call.getParent();
        // "const char* p = getenv(...)" - the declaration states the type.
        if (parent instanceof IASTEqualsInitializer) {
            for (IASTNode node = parent; node != null; node = node.getParent()) {
                if (node instanceof IASTDeclarator declarator) return declarator;
                if (node instanceof IASTSimpleDeclaration) break;
            }
            return null;
        }
        // "p = getenv(...)" - the type comes from the declaration of p.
        if (parent instanceof IASTBinaryExpression binary
                && binary.getOperator() == IASTBinaryExpression.op_assign
                && binary.getOperand1() instanceof IASTIdExpression id) {
            return declarators.get(LibraryRuleSupport.simpleName(
                    LibraryRuleSupport.rawName(id.getName())));
        }
        return null;
    }

    /**
     * True when the declaration states that the pointer points to constant
     * data.
     *
     * <p>The qualifier of the pointee is the one that stands in the type of
     * the declaration; a pointer that is itself constant still points to
     * data the library owns.</p>
     */
    private static boolean pointeeIsConst(IASTDeclarator declarator) {
        if (declarator.getPointerOperators().length == 0) return false;
        IASTDeclSpecifier specifier = declSpecifierOf(declarator);
        if (specifier == null) return false;
        if (specifier.isConst()) return true;
        String raw = specifier.getRawSignature();
        return raw != null && raw.contains("const");
    }

    /** The declaration specifier of the declaration a declarator belongs to. */
    private static IASTDeclSpecifier declSpecifierOf(IASTDeclarator declarator) {
        for (IASTNode node = declarator; node != null; node = node.getParent()) {
            if (node instanceof IASTSimpleDeclaration declaration) {
                return declaration.getDeclSpecifier();
            }
        }
        return null;
    }

    /** The declarators of the translation unit, by variable name. */
    private static Map<String, IASTDeclarator> declaratorsByName(
            IASTTranslationUnit unit) {
        Map<String, IASTDeclarator> out = new HashMap<>();
        for (IASTSimpleDeclaration declaration
                : LibraryRuleSupport.collect(unit, IASTSimpleDeclaration.class)) {
            for (IASTDeclarator declarator : declaration.getDeclarators()) {
                String name = LibraryRuleSupport.simpleName(
                        LibraryRuleSupport.rawName(declarator.getName()));
                if (!name.isEmpty()) out.putIfAbsent(name, declarator);
            }
        }
        return out;
    }
}
