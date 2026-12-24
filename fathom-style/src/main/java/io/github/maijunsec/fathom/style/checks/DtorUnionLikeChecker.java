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
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "dtor-union-like".
 *
 * <p>Detects: a declaration that uses the {@code union} keyword.</p>
 *
 * <p>The members of a union share one storage location, so at any moment
 * only one of them holds a value. The program cannot tell which one it
 * is, and nothing checks the code that reads the union: a member read
 * through the wrong type is undefined behaviour, and a union with a
 * member that owns a resource has no destructor at all, so the resource
 * is never released. A class or a {@code std::variant} says what the
 * value is; a union does not.</p>
 *
 * <p>This is the shape MISRA C++:2023 rule 12.3.1 asks for: the
 * {@code union} keyword shall not be used.</p>
 *
 * <h2>Predicate</h2>
 * <p>The rule is dispatched on the composite type specifier of a class
 * or a union. It fires when the specifier is a union - that is, when the
 * declaration uses the {@code union} keyword, whether the union stands
 * on its own or is a member of a class.</p>
 */
public final class DtorUnionLikeChecker extends AbstractStyleCheck {

    public DtorUnionLikeChecker() {
        super("dtor-union-like", "union keyword used",
              REQUIRED, IASTCompositeTypeSpecifier.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCompositeTypeSpecifier spec)) return;
        if (spec.getKey() != IASTCompositeTypeSpecifier.k_union) return;
        flag(ctx, spec, "the union keyword is used");
    }
}
