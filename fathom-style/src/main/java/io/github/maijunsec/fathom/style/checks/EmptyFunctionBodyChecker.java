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
import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTNullStatement;
import org.eclipse.cdt.core.dom.ast.IASTStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "empty-function-body".
 *
 * <p>Detects: a function whose body does nothing - it holds no statement
 * other than a null statement.</p>
 *
 * <p>An empty body is either a leftover of a removed implementation or a
 * placeholder that was never filled in. Either way it says nothing, and a
 * reader has to look elsewhere to find out what the function is for.</p>
 *
 * <h2>Scope</h2>
 *
 * <p>A constructor and a destructor are not reported: an empty body is the
 * normal way to write them when there is nothing to do beyond the member
 * initialiser list. A member function with an empty body is reported - it
 * is either an interface stub or an unfinished implementation.</p>
 */
public final class EmptyFunctionBodyChecker extends AbstractStyleCheck {

    public EmptyFunctionBodyChecker() {
        super("empty-function-body", "function has an empty body",
                ADVISORY, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition fn)) return;
        IASTStatement body = fn.getBody();
        if (!(body instanceof IASTCompoundStatement cs)) return;
        for (IASTStatement statement : cs.getStatements()) {
            if (statement instanceof IASTNullStatement) continue;
            return;                       // the body does something
        }
        if (isConstructorOrDestructor(fn)) return;
        flag(ctx, fn, "function body is empty");
    }

    /**
     * Whether a function definition is a constructor or a destructor of the
     * class it is defined in.
     */
    private static boolean isConstructorOrDestructor(IASTFunctionDefinition fn) {
        if (fn.getDeclarator() == null || fn.getDeclarator().getName() == null) return false;
        String name = fn.getDeclarator().getName().getRawSignature();
        if (name == null || name.isEmpty()) return false;
        // An out of line definition carries the qualified name "Good::Good".
        int scope = name.lastIndexOf("::");
        if (scope >= 0) {
            String qualifier = name.substring(0, scope);
            String simple = name.substring(scope + 2);
            if (simple.equals(qualifier)) return true;      // a constructor
            if (simple.startsWith("~")) return true;         // a destructor
            return false;
        }
        String simple = name;
        if (simple.startsWith("~")) return true;             // a destructor
        for (IASTNode cur = fn.getParent(); cur != null; cur = cur.getParent()) {
            if (!(cur instanceof IASTCompositeTypeSpecifier composite)) continue;
            IASTName typeName = composite.getName();
            if (typeName == null) return false;
            String raw = typeName.getRawSignature();
            return raw != null && raw.equals(simple);        // a constructor
        }
        return false;
    }
}
