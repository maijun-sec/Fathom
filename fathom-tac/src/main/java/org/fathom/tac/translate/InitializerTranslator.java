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
package org.fathom.tac.translate;

import java.util.ArrayList;
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTInitializerList;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTConstructorInitializer;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTDesignatedInitializer;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTDesignator;

import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;
import org.fathom.tac.ir.TacType;

/**
 * Applies initialisers to a freshly-allocated slot.
 *
 * <p>Called by {@link DeclarationTranslator} after the slot has been
 * declared.</p>
 */
public final class InitializerTranslator {

    private final TacBuilderContext ctx;
    private final ExpressionTranslator expressions;

    public InitializerTranslator(TacBuilderContext ctx, ExpressionTranslator expressions) {
        this.ctx = ctx;
        this.expressions = expressions;
    }

    /** Apply {@code init} into {@code target} (a {@link TacOperand.TacVar}). */
    public void apply(TacOperand.TacVar target, IASTInitializer init, String varName) {
        if (init == null) return;
        if (target == null) {
            ctx.emitDegradation("apply: null target for " + varName);
            return;
        }
        if (init instanceof IASTEqualsInitializer eq) {
            // R22: an equals-initializer can wrap either a single
            // expression (`int x = 1;`) or a brace-init list
            // (`char *a[] = {...};`). The single-expression form
            // already worked; the brace-init form was silently
            // dropped because the previous code only looked at
            // IASTExpression and ignored IASTInitializerList,
            // leaving the array uninitialised (which then made
            // Juliet's `char *args[] = {..., data, NULL}` sink
            // arrays look like empty / garbage data).
            IASTInitializerClause clause = eq.getInitializerClause();
            if (clause instanceof IASTInitializerList list) {
                applyList(target, list, varName);
                return;
            }
            TacOperand v = translateClause(clause);
            if (v != null) ctx.emit(new TacInstruction.Assign(target, v));
            return;
        }
        if (init instanceof ICPPASTConstructorInitializer ctor) {
            applyConstructor(target, ctor, varName);
            return;
        }
        if (init instanceof IASTInitializerList list) {
            applyList(target, list, varName);
            return;
        }
        if (init instanceof ICPPASTDesignatedInitializer di) {
            applyDesignated(target, di, varName);
            return;
        }
        ctx.emitDegradation("unhandled init: " + init.getClass().getSimpleName());
    }

    private TacOperand translateClause(IASTInitializerClause clause) {
        if (clause == null) return null;
        if (clause instanceof IASTExpression e) return expressions.translate(e);
        ctx.emitDegradation("non-expression init clause: " + clause.getClass().getSimpleName());
        return null;
    }

    private void applyConstructor(TacOperand.TacVar target,
                                  ICPPASTConstructorInitializer ctor, String varName) {
        List<TacOperand> args = new ArrayList<>();
        if (ctor.getArguments() != null) {
            for (IASTInitializerClause a : ctor.getArguments()) {
                TacOperand v = translateClause(a);
                if (v != null) args.add(v);
            }
        }
        // R119-2 (reverted): a previous attempt tried to
        // use {@code target.type().name()} as the callee
        // so that {@code std::ofstream out("file")} would
        // lower as a Call to "ctor#std::ofstream" rather
        // than "ctor#out". The TAC builder does not have
        // FQN resolution for C++ types (the {@code std::}
        // namespace is not in the classpath), so the
        // {@code target.type()} falls back to {@code int}
        // (the default for an unrecognised type). The
        // callee name would have been "ctor#int", which
        // is no better than the old "ctor#out". The real
        // fix requires a TAC type solver (FQN / classpath
        // resolution), which is a much larger R119+ effort.
        // We keep the old "ctor#<varName>" behaviour for
        // now; R118-3 documented the limitation.
        TacOperand callee = new TacOperand.TacConst("ctor#" + varName,
                target.type() == null ? TacType.UNKNOWN : target.type());
        ctx.emit(new TacInstruction.Call(target, callee, args));
    }

    private void applyList(TacOperand.TacVar target, IASTInitializerList list, String varName) {
        IASTInitializerClause[] clauses = list.getClauses();
        for (int i = 0; i < clauses.length; i++) {
            IASTInitializerClause c = clauses[i];
            if (c instanceof IASTExpression e) {
                TacOperand v = expressions.translate(e);
                // R22: lower array/struct element initialisation
                // as an ArrayStore into `target[i]`. The previous
                // behaviour emitted `target = v` which silently
                // overwrote the whole aggregate on every clause
                // and dropped every element except the last.
                // Juliet's `char *args[] = {...}` sink arrays
                // (CWE-78 w32, CWE-90, CWE-114) and any other
                // pointer-array initialiser are affected. We use
                // ArrayStore directly (no separate GEP) — the IR
                // has no explicit `&target[i]` because the GEP
                // is folded into the store address. Scalar
                // initialisers (`int x = {1, 2, 3};` — illegal
                // in C but accepted by some compilers as a
                // brace-init shortcut) still go through
                // Assign, since the previous behaviour made
                // the final value survive; we keep the old
                // Assign for non-aggregate target types as a
                // safety net.
                if (target.type() != null
                        && (target.type().toString().contains("[")
                            || target.type().toString().contains("*"))) {
                    TacOperand index = new TacOperand.TacConst(i,
                            new TacType.Primitive(TacType.PrimitiveKind.INT, 0));
                    ctx.emit(new TacInstruction.ArrayStore(target, index, v));
                } else {
                    ctx.emit(new TacInstruction.Assign(target, v));
                }
            } else if (c instanceof IASTInitializer nested) {
                apply(target, nested, varName + "_" + i);
            } else {
                ctx.emitDegradation("unhandled init-list clause: " + c.getClass().getSimpleName());
            }
        }
    }

    private void applyDesignated(TacOperand.TacVar target,
                                  ICPPASTDesignatedInitializer di, String varName) {
        ctx.emitComment("designated initialiser: " + varName);
        for (ICPPASTDesignator d : di.getDesignators()) {
            String field = d.getRawSignature();
            if (di.getOperand() instanceof IASTExpression e) {
                TacOperand v = expressions.translate(e);
                ctx.storeField(target, field, v);
            }
        }
    }
}