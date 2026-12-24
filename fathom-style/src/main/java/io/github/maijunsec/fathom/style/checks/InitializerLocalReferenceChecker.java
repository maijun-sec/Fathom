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

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPointerOperator;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "initializer-local-reference".
 *
 * <p>Detects: the address of a local variable that is stored in an object
 * that outlives it - a file scope variable that is initialised with, or
 * assigned, the address of a local of a function.</p>
 *
 * <p>Covers MISRA C++:2023 rule 6.8.3 (Required): the address of an object
 * with automatic storage duration shall not be stored in an object with a
 * longer lifetime.</p>
 *
 * <h2>Scope</h2>
 *
 * <p>The rule reports the two syntactic forms of that store: the
 * initialiser of a file scope variable and the assignment to one. What the
 * target holds decides what counts: a pointer receives the address of the
 * local, a reference is bound to the local itself, and a target of any
 * other kind receives a plain value that dies with the local and is not
 * reported. A pointer that stays inside the function is not reported
 * either - it dies together with the local it points to.</p>
 */
public final class InitializerLocalReferenceChecker extends AbstractStyleCheck {

    /** What a file scope variable holds. */
    private enum Kind {
        /** A pointer: it can hold the address of a local. */
        POINTER,
        /** A reference: it can be bound to a local. */
        REFERENCE,
        /** A value of another kind: it cannot hold an address. */
        VALUE,
        /** The declaration is not visible here. */
        UNKNOWN
    }

    /** The kind of every variable declared at file scope. */
    private Map<String, Kind> fileScopeKinds = Map.of();

    public InitializerLocalReferenceChecker() {
        super("initializer-local-reference",
                "address of a local variable is stored in a longer lived object",
                REQUIRED, IASTEqualsInitializer.class, IASTBinaryExpression.class);
    }

    @Override
    public void init(StyleContext ctx) {
        Map<String, Kind> kinds = new LinkedHashMap<>();
        for (IASTNode child : ctx.unit().getChildren()) {
            if (child instanceof IASTSimpleDeclaration sd) {
                collectVariableKinds(sd, kinds);
            }
        }
        fileScopeKinds = kinds;
    }

    @Override
    public void finish(StyleContext ctx) {
        fileScopeKinds = Map.of();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTEqualsInitializer init) {
            visitInitializer(init, ctx);
            return;
        }
        if (node instanceof IASTBinaryExpression bin) {
            visitAssignment(bin, ctx);
        }
    }

    /** A file scope variable that is initialised with the address of a local. */
    private void visitInitializer(IASTEqualsInitializer init, StyleContext ctx) {
        IASTNode parent = init.getParent();
        if (!(parent instanceof IASTDeclarator declarator)) return;
        IASTName name = declarator.getName();
        if (name == null) return;
        String target = name.getRawSignature();
        if (target == null) return;
        Kind targetKind = fileScopeKinds.get(target);
        if (targetKind == null) return;
        IASTInitializerClause clause = init.getInitializerClause();
        if (!(clause instanceof IASTExpression expr)) return;
        String local = localNameIn(expr);
        if (local == null) return;
        if (!isLocalOfEnclosingFunction(init, local)) return;
        if (!storesLocal(targetKind, expr)) return;
        flag(ctx, init, "the address of the local variable '" + local
                + "' is stored in the longer lived '" + target + "'");
    }

    /** A file scope variable that is assigned the address of a local. */
    private void visitAssignment(IASTBinaryExpression bin, StyleContext ctx) {
        if (bin.getOperator() != IASTBinaryExpression.op_assign) return;
        IASTExpression left = bin.getOperand1();
        if (!(left instanceof IASTIdExpression id)) return;
        IASTName name = id.getName();
        if (name == null) return;
        String target = name.getRawSignature();
        if (target == null) return;
        Kind targetKind = fileScopeKinds.get(target);
        if (targetKind == null) return;
        IASTExpression right = bin.getOperand2();
        if (right == null) return;
        String local = localNameIn(right);
        if (local == null) return;
        if (!isLocalOfEnclosingFunction(bin, local)) return;
        if (!storesLocal(targetKind, right)) return;
        flag(ctx, bin, "the address of the local variable '" + local
                + "' is stored in the longer lived '" + target + "'");
    }

    /**
     * Whether storing the given value in a target of the given kind stores a
     * local. A pointer receives the address of the local, a reference is
     * bound to the local itself; a target of another kind receives a plain
     * value and keeps nothing that outlives the local.
     */
    private static boolean storesLocal(Kind targetKind, IASTExpression value) {
        boolean address = value instanceof IASTUnaryExpression un
                && un.getOperator() == IASTUnaryExpression.op_amper;
        if (address) {
            return targetKind == Kind.POINTER || targetKind == Kind.REFERENCE
                    || targetKind == Kind.UNKNOWN;
        }
        return targetKind == Kind.REFERENCE;
    }

    // ─────────────────────────── helpers ───────────────────────────

    /**
     * The name of the local variable an expression refers to - either the
     * variable itself or its address - or {@code null}.
     */
    private static String localNameIn(IASTExpression expr) {
        IASTExpression value = expr;
        if (expr instanceof IASTUnaryExpression un
                && un.getOperator() == IASTUnaryExpression.op_amper) {
            value = un.getOperand();
        }
        if (!(value instanceof IASTIdExpression id)) return null;
        IASTName name = id.getName();
        if (name == null) return null;
        String raw = name.getRawSignature();
        return (raw == null || raw.isEmpty()) ? null : raw;
    }

    /** The kind of the variables a simple declaration introduces. */
    private static void collectVariableKinds(IASTDeclaration decl,
                                             Map<String, Kind> kinds) {
        if (!(decl instanceof IASTSimpleDeclaration sd)) return;
        for (IASTDeclarator d : sd.getDeclarators()) {
            if (d == null || d instanceof IASTFunctionDeclarator) continue;
            IASTName name = d.getName();
            if (name == null) continue;
            String raw = name.getRawSignature();
            if (raw == null || raw.isEmpty()) continue;
            kinds.put(raw, kindOf(d));
        }
    }

    /** The kind of a declared variable. */
    private static Kind kindOf(IASTDeclarator declarator) {
        for (IASTPointerOperator op : declarator.getPointerOperators()) {
            String raw = op.getRawSignature();
            if ("*".equals(raw)) return Kind.POINTER;
            if ("&".equals(raw)) return Kind.REFERENCE;
        }
        return Kind.VALUE;
    }

    /** The names of the variables a simple declaration introduces. */
    private static void collectVariableNames(IASTDeclaration decl, Set<String> names) {
        if (!(decl instanceof IASTSimpleDeclaration sd)) return;
        for (IASTDeclarator d : sd.getDeclarators()) {
            if (d == null || d instanceof IASTFunctionDeclarator) continue;
            IASTName name = d.getName();
            if (name == null) continue;
            String raw = name.getRawSignature();
            if (raw != null && !raw.isEmpty()) names.add(raw);
        }
    }

    /**
     * Whether a name is a local variable of the function the node belongs to.
     */
    private static boolean isLocalOfEnclosingFunction(IASTNode node, String name) {
        IASTNode fn = StyleContext.enclosingFunction(node);
        if (!(fn instanceof IASTFunctionDefinition fd)) return false;
        Set<String> locals = new HashSet<>();
        if (fd.getBody() == null) return false;
        fd.getBody().accept(new ASTVisitor() {
            {
                shouldVisitDeclarations = true;
            }
            @Override
            public int visit(IASTDeclaration decl) {
                if (decl instanceof IASTSimpleDeclaration sd) {
                    collectVariableNames(sd, locals);
                }
                return super.visit(decl);
            }
        });
        return locals.contains(name);
    }
}
