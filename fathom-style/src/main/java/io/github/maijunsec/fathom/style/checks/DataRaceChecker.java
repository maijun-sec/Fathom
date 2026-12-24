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
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.IVariable;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "data-race".
 *
 * <p>Detects: an access to a shared variable that another function of the
 * same translation unit writes.</p>
 *
 * <p>A variable with static storage duration is one object that every
 * function of the program shares. When one function writes it and another
 * function reaches it, the two functions have to be ordered by the caller
 * for the result to be defined; nothing in the code says that they are, so
 * the rule reports the variable.</p>
 *
 * <h2>Predicate</h2>
 * <p>A real race needs a thread model, which one translation unit does not
 * carry. The rule therefore uses the shape that is decidable from a single
 * translation unit: a variable is shared when it is declared at namespace
 * scope or has static storage, it qualifies when it is neither
 * {@code volatile}, {@code const} nor an atomic type, and it is reported
 * when it is reached from more than one function of the translation unit and
 * one of those functions writes it.</p>
 *
 * <p>A write is an assignment, a compound assignment or an increment or
 * decrement of the variable. A variable that is passed to a function by a
 * non-const reference is not recognised as a write.</p>
 *
 * <p>The finding is anchored at the write that changes the shared state,
 * because that is the place where the defect is, and one write yields one
 * finding: two functions that write the same variable are two separate
 * defects. A write that a function performs while it holds a lock is not
 * counted: the lock synchronises it.</p>
 */
public final class DataRaceChecker extends AbstractStyleCheck {

    /** What the declaration of a variable says about it. */
    private record DeclInfo(boolean shared,
                            boolean volatileQualified,
                            boolean constQualified,
                            boolean atomic) {}

    /** One access to a shared variable. */
    private record Access(String variable,
                          IASTFunctionDefinition function,
                          IASTNode node,
                          boolean write) {}

    /** The declarations of the translation unit, keyed by variable. */
    private Map<String, DeclInfo> declarations = Map.of();

    /** The accesses seen in the translation unit. */
    private final List<Access> accesses = new ArrayList<>();

    /** The functions that hold a lock, cached per translation unit. */
    private final Map<IASTFunctionDefinition, Boolean> guarded = new HashMap<>();

    public DataRaceChecker() {
        super("data-race", "access to a shared variable outside a critical section",
                REQUIRED, IASTExpression.class);
    }

    @Override
    public void init(StyleContext ctx) {
        Map<String, DeclInfo> found = new HashMap<>();
        collectDeclarations(ctx.unit(), found);
        declarations = found;
        accesses.clear();
        guarded.clear();
    }

    @Override
    public void finish(StyleContext ctx) {
        Map<String, List<Access>> byVariable = new LinkedHashMap<>();
        for (Access access : accesses) {
            byVariable.computeIfAbsent(access.variable(), key -> new ArrayList<>())
                    .add(access);
        }
        for (Map.Entry<String, List<Access>> entry : byVariable.entrySet()) {
            List<Access> variableAccesses = entry.getValue();
            Set<IASTFunctionDefinition> functions = new LinkedHashSet<>();
            for (Access access : variableAccesses) {
                functions.add(access.function());
            }
            if (functions.size() < 2) continue;      // reached from one function only
            // One finding per write that is not synchronised: the write is
            // the place where the shared state changes, and two functions
            // that write the same variable are two separate defects.
            for (Access access : variableAccesses) {
                if (!access.write()) continue;
                if (isGuarded(access.function())) continue;
                flag(ctx, access.node(), "shared variable '" + entry.getKey()
                        + "' is written here and reached from another function"
                        + " of this translation unit");
            }
        }
        declarations = Map.of();
        accesses.clear();
        guarded.clear();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTIdExpression id)) return;
        IASTName name = id.getName();
        if (name == null) return;
        IBinding binding = bindingOf(name);
        if (!(binding instanceof IVariable)) return;
        String key = keyOf(binding);
        if (key == null) return;
        DeclInfo info = declarations.get(key);
        if (info == null || !info.shared()) return;
        if (info.volatileQualified() || info.constQualified() || info.atomic()) return;
        IASTFunctionDefinition fn = enclosingFunction(id);
        if (fn == null) return;            // a namespace-scope initialiser
        accesses.add(new Access(key, fn, id, isWrite(id)));
    }

    // ─────────────────────────── helpers ───────────────────────────

    /**
     * Whether a function performs its accesses while it holds a lock.
     *
     * <p>The test is syntactic: the function calls a locking primitive. A
     * function that takes a lock synchronises the accesses it makes, so they
     * do not race with the accesses of another function.</p>
     */
    private boolean isGuarded(IASTFunctionDefinition fn) {
        Boolean cached = guarded.get(fn);
        if (cached != null) return cached;
        boolean result = hasLockCall(fn);
        guarded.put(fn, result);
        return result;
    }

    /** Whether a subtree contains a call to a locking primitive. */
    private static boolean hasLockCall(IASTNode node) {
        if (node instanceof IASTFunctionCallExpression call) {
            String name = calledName(call);
            if (name != null && isLockName(name)) return true;
        }
        for (IASTNode kid : node.getChildren()) {
            if (kid == null) continue;
            if (hasLockCall(kid)) return true;
        }
        return false;
    }

    /** The name of the function a call names. */
    private static String calledName(IASTFunctionCallExpression call) {
        IASTExpression callee = call.getFunctionNameExpression();
        if (callee == null) return null;
        if (callee instanceof IASTIdExpression id && id.getName() != null) {
            return id.getName().getRawSignature();
        }
        return callee.getRawSignature();
    }

    /** Whether a called name is a locking primitive. */
    private static boolean isLockName(String name) {
        String lower = name.trim().toLowerCase(Locale.ROOT);
        return lower.equals("lock")
                || lower.equals("unlock")
                || lower.equals("lock_guard")
                || lower.equals("scoped_lock")
                || lower.equals("unique_lock")
                || lower.endsWith(".lock")
                || lower.endsWith(".unlock");
    }

    /** Collects the declarations of the translation unit. */
    private static void collectDeclarations(IASTNode node, Map<String, DeclInfo> out) {
        if (node instanceof IASTSimpleDeclaration sd) {
            recordDeclaration(sd, out);
        }
        for (IASTNode kid : node.getChildren()) {
            if (kid == null) continue;
            collectDeclarations(kid, out);
        }
    }

    /** Records what one declaration says about the variable it declares. */
    private static void recordDeclaration(IASTSimpleDeclaration sd, Map<String, DeclInfo> out) {
        IASTDeclSpecifier spec = sd.getDeclSpecifier();
        boolean isStatic = spec != null && spec.getStorageClass() == IASTDeclSpecifier.sc_static;
        boolean isVolatile = spec != null && spec.isVolatile();
        boolean isConst = spec != null && spec.isConst();
        boolean atomic = false;
        if (spec != null && spec.getRawSignature() != null) {
            atomic = spec.getRawSignature().toLowerCase(Locale.ROOT).contains("atomic");
        }
        boolean inFunction = enclosingFunction(sd) != null;
        boolean inClass = enclosingClassSpecifier(sd) != null;
        boolean shared = isStatic || (!inFunction && !inClass);
        for (IASTDeclarator d : sd.getDeclarators()) {
            if (d == null || d.getName() == null) continue;
            IBinding binding = bindingOf(d.getName());
            if (!(binding instanceof IVariable)) continue;
            String key = keyOf(binding);
            if (key == null) continue;
            out.put(key, new DeclInfo(shared, isVolatile, isConst, atomic));
        }
    }

    /** Whether an access writes the variable. */
    private static boolean isWrite(IASTIdExpression id) {
        IASTNode parent = id.getParent();
        if (parent instanceof IASTBinaryExpression binary) {
            if (binary.getOperand1() != id) return false;
            int op = binary.getOperator();
            return op == IASTBinaryExpression.op_assign
                    || op == IASTBinaryExpression.op_plusAssign
                    || op == IASTBinaryExpression.op_minusAssign
                    || op == IASTBinaryExpression.op_multiplyAssign
                    || op == IASTBinaryExpression.op_divideAssign
                    || op == IASTBinaryExpression.op_moduloAssign
                    || op == IASTBinaryExpression.op_shiftLeftAssign
                    || op == IASTBinaryExpression.op_shiftRightAssign
                    || op == IASTBinaryExpression.op_binaryAndAssign
                    || op == IASTBinaryExpression.op_binaryOrAssign
                    || op == IASTBinaryExpression.op_binaryXorAssign;
        }
        if (parent instanceof IASTUnaryExpression unary) {
            int op = unary.getOperator();
            return op == IASTUnaryExpression.op_prefixIncr
                    || op == IASTUnaryExpression.op_prefixDecr
                    || op == IASTUnaryExpression.op_postFixIncr
                    || op == IASTUnaryExpression.op_postFixDecr;
        }
        return false;
    }

    /** The binding a name resolves to, or {@code null}. */
    private static IBinding bindingOf(IASTName name) {
        try {
            return name.resolveBinding();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /**
     * The key of a variable: its name, prefixed with the name of the scope
     * that owns it. The key is the same for the declaration of a variable
     * and for every use of it, however the use is written.
     */
    private static String keyOf(IBinding binding) {
        String name = binding.getName();
        if (name == null || name.isEmpty()) return null;
        String owner = null;
        try {
            IBinding ownerBinding = binding.getOwner();
            if (ownerBinding != null) owner = ownerBinding.getName();
        } catch (RuntimeException ex) {
            owner = null;
        }
        if (owner == null || owner.isEmpty()) return name;
        return owner + "::" + name;
    }

    /** The class a node is a member of, or {@code null} at namespace scope. */
    private static org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier
            enclosingClassSpecifier(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier spec) {
                return spec;
            }
        }
        return null;
    }
    /** The function definition a node is inside, or {@code null}. */
    private static IASTFunctionDefinition enclosingFunction(IASTNode node) {
        IASTNode enclosing = StyleContext.enclosingFunction(node);
        return enclosing instanceof IASTFunctionDefinition definition ? definition : null;
    }
}
