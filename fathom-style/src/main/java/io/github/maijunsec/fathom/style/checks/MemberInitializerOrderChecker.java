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
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTConstructorChainInitializer;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTFunctionDeclarator;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "member-initializer-order".
 *
 * <p>Detects: a constructor initialiser list that does not follow the order
 * in which the members are declared.</p>
 *
 * <p>The members are constructed in the order they are declared, not in the
 * order they are written in the initialiser list, so a list that names them
 * in a different order reads as if it controlled the order and does not.
 * A member that is initialised before another one but declared after it is
 * therefore initialised from a value it does not have yet.</p>
 *
 * <h2>Predicate</h2>
 * <p>The catalogue names the constructor initialiser as the node type, but
 * the CDT initialiser node ({@code ICPPASTConstructorInitializer}) carries
 * only the argument of one entry; the name of the member lives on the
 * constructor chain entry ({@code ICPPASTConstructorChainInitializer}) that
 * wraps it. The rule is therefore dispatched on the chain entry.</p>
 *
 * <p>An entry is reported when the member it names is declared before the
 * member the previous entry names - that is, when the entry breaks the
 * declaration order. Base classes are not members and are skipped.</p>
 */
public final class MemberInitializerOrderChecker extends AbstractStyleCheck {

    public MemberInitializerOrderChecker() {
        super("member-initializer-order",
                "constructor initializer list that does not follow the declaration order",
                ADVISORY, ICPPASTConstructorChainInitializer.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTConstructorChainInitializer entry)) return;
        IASTFunctionDefinition ctor = enclosingFunction(entry);
        if (ctor == null) return;
        IASTCompositeTypeSpecifier spec = enclosingClassSpecifier(ctor);
        if (spec == null) return;
        List<String> fields = declaredMembers(spec);
        if (fields.isEmpty()) return;
        ICPPASTConstructorChainInitializer[] chain = chainOf(ctor);
        int index = indexOf(chain, entry);
        if (index <= 0) return;
        String current = memberName(entry);
        String previous = memberName(chain[index - 1]);
        if (current == null || previous == null) return;
        int currentAt = fields.indexOf(current);
        int previousAt = fields.indexOf(previous);
        if (currentAt < 0 || previousAt < 0) return;
        if (currentAt >= previousAt) return;
        flag(ctx, entry, "member '" + current + "' is initialized after '"
                + previous + "', which is declared later");
    }

    /**
     * The ordered constructor chain of a constructor. The chain entries are
     * children of the function definition; the declarator carries the same
     * list, and is used when the children do not hold it.
     */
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

    /** The position of an entry in the constructor chain. */
    private static int indexOf(ICPPASTConstructorChainInitializer[] chain,
                               ICPPASTConstructorChainInitializer entry) {
        for (int i = 0; i < chain.length; i++) {
            if (chain[i] == entry) return i;
        }
        return -1;
    }

    /** The name of the member an entry initialises. */
    private static String memberName(ICPPASTConstructorChainInitializer entry) {
        IASTName name = entry.getMemberInitializerId();
        if (name == null) return null;
        String raw = name.getRawSignature();
        if (raw == null) return null;
        raw = raw.trim();
        return raw.isEmpty() ? null : raw;
    }

    /** The names of the data members a class declares, in declaration order. */
    private static List<String> declaredMembers(IASTCompositeTypeSpecifier spec) {
        List<String> names = new ArrayList<>();
        for (IASTDeclaration member : spec.getMembers()) {
            if (!(member instanceof IASTSimpleDeclaration sd)) continue;
            for (IASTDeclarator decl : sd.getDeclarators()) {
                if (decl == null) continue;
                IASTName name = decl.getName();
                if (name == null) continue;
                String raw = name.getRawSignature();
                if (raw == null) continue;
                raw = raw.trim();
                if (!raw.isEmpty()) names.add(raw);
            }
        }
        return names;
    }

    /** The class a node is a member of, or {@code null} at namespace scope. */
    private static IASTCompositeTypeSpecifier enclosingClassSpecifier(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompositeTypeSpecifier spec) return spec;
        }
        return null;
    }
    /** The function definition a node is inside, or {@code null}. */
    private static IASTFunctionDefinition enclosingFunction(IASTNode node) {
        IASTNode enclosing = StyleContext.enclosingFunction(node);
        return enclosing instanceof IASTFunctionDefinition definition ? definition : null;
    }
}
