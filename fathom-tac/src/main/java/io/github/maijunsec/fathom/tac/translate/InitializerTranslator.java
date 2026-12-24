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
package io.github.maijunsec.fathom.tac.translate;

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

import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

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
            // R282: a C++ reference BINDS to an object; it does not copy
            // the object's value.  `char * &r = data;` makes `r` another
            // name for `data`, so a value assigned to `data` afterwards
            // is seen through `r`.  Lowered as a copy, the binding took
            // the value `data` had at the moment of the binding - which
            // is nothing - and the taint that arrived later never
            // reached the reference.
            //
            // The binding is therefore the ADDRESS of the bound object,
            // which is the shape a pointer to that object has, and every
            // read of the reference loads through it (see
            // ExpressionTranslator.translateId).
            if (clause instanceof IASTExpression e
                    && target.type() instanceof TacType.Reference ref) {
                TacOperand addr = expressions.referenceTarget(
                        e, new TacType.Pointer(ref.referent()));
                if (addr != null) {
                    ctx.emit(new TacInstruction.Assign(target, addr));
                    // R282: the name is a BINDING of an object, so every read
                    // of it has to load through the address (see
                    // ExpressionTranslator.translateId).  A reference
                    // PARAMETER never reaches here - it has no
                    // initialiser - so it keeps the plain-variable
                    // behaviour, which is what it wants.
                    ctx.recordReferenceBinding(varName);
                    ctx.emitComment("reference binding: " + varName
                            + " -> " + addr);
                    return;
                }
                // The binding names a temporary, which is not an object:
                // the copy below keeps the value, and the class of the
                // temporary stays readable off the call that made it.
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
        // R257: the constructor call is named after the **class**, not
        // after the variable it constructs.
        //
        // R119-2 (reverted) tried to use the target's type for this and
        // gave up, because the TAC builder has no FQN resolution for
        // C++ types: `std::ofstream` is not on the classpath, so the
        // type of the variable falls back to `int` and the callee would
        // have been "ctor#int" - no better than "ctor#out".
        //
        // That is true for the types of the *standard library* and for
        // nothing else.  A class that is declared in the translation
        // unit is known: its type is `struct witharg{...}`, and its
        // name is the name of the constructor the TAC holds - so the
        // call reaches the constructor's body instead of naming a
        // function that does not exist.  The clang backend names the
        // same call after the same class, so the two backends agree.
        //
        // The type of a library class is still unknown here, so that
        // case keeps the old placeholder.
        String calleeName = constructorNameOf(target, varName);
        TacOperand callee = new TacOperand.TacConst(calleeName,
                target.type() == null ? TacType.UNKNOWN : target.type());
        ctx.emit(new TacInstruction.Call(target, callee, args));
    }

    /**
     * The name the constructor call of {@code target} goes by.
     *
     * <p>The class of the object, when the TAC knows it; the name of
     * the variable otherwise, which is a placeholder that names no
     * function.</p>
     *
     * @param target the object being constructed
     * @param varName the name of the variable, for the fallback
     * @return the callee name of the constructor call
     */
    private static String constructorNameOf(TacOperand.TacVar target, String varName) {
        TacType type = target.type();
        String name = null;
        if (type instanceof TacType.Struct s) {
            name = s.name();
        } else if (type instanceof TacType.Union u) {
            name = u.name();
        }
        if (name == null || name.isEmpty()) {
            return "ctor#" + varName;
        }
        return name;
    }

    private void applyList(TacOperand.TacVar target, IASTInitializerList list, String varName) {
        IASTInitializerClause[] clauses = list.getClauses();
        TacType type = target.type();
        if (type instanceof TacType.Struct s) {
            applyAggregate(target, s, clauses, varName);
            return;
        }
        if (type instanceof TacType.Union u) {
            // A union is initialised through its first member only - that
            // is what the C standard says, not a loss.
            if (clauses.length > 1) {
                ctx.emitComment("union initialiser: only the first member is initialised");
            }
            if (clauses.length == 0) {
                return;
            }
            TacType memberType = u.alternatives().isEmpty()
                    ? TacType.UNKNOWN : u.alternatives().get(0);
            TacOperand v = clauseValue(clauses[0], memberType, varName + "_0");
            if (v == null) {
                return;
            }
            TacOperand.TacVar rebuilt = ctx.freshVersion(varName, type);
            ctx.emit(new TacInstruction.InsertValue(rebuilt, target, v, List.of(0)));
            return;
        }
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

    /**
     * R254: a struct initialiser writes one member per clause.
     *
     * <p>The old behaviour assigned the <em>whole object</em> once per
     * clause, so the last clause won and every member of the object held
     * the value of the last one: {@code struct S s = {1, 2};} left
     * {@code s.a} and {@code s.b} both at {@code 2}, and the code that
     * read {@code s.a + s.b} added {@code 2 + 2} instead of {@code 1 + 2}.
     * Every struct initialiser in the corpus was wrong in that
     * way.</p>
     *
     * <p>Each member is written into the object with an
     * {@code InsertValue}, and the object is re-versioned under its own
     * name after every write - the same shape a member assignment
     * ({@code s.a = x}) already uses, so that a later read of the object
     * observes what the initialiser wrote.</p>
     */
    private void applyAggregate(TacOperand.TacVar target, TacType.Struct aggregate,
                                IASTInitializerClause[] clauses, String varName) {
        List<String> names = aggregate.fieldNames();
        TacOperand object = target;
        for (int i = 0; i < clauses.length; i++) {
            if (i >= names.size()) {
                ctx.emitDegradation(
                        "initializer list has more elements than the struct has fields");
                break;
            }
            TacType memberType = i < aggregate.fields().size()
                    ? aggregate.fields().get(i) : TacType.UNKNOWN;
            TacOperand v = clauseValue(clauses[i], memberType, varName + "_" + names.get(i));
            if (v == null) {
                continue;
            }
            TacOperand.TacVar rebuilt = ctx.freshVersion(varName, aggregate);
            ctx.emit(new TacInstruction.InsertValue(rebuilt, object, v, List.of(i)));
            object = rebuilt;
        }
    }

    /**
     * R254: the value of one clause of an initialiser list.
     *
     * <p>A clause is either an expression or a nested initialiser.  A
     * nested initialiser builds the member's own value - a member of
     * aggregate type is filled member by member, in the member's own
     * place, and not by overwriting the object that holds it.</p>
     */
    private TacOperand clauseValue(IASTInitializerClause clause, TacType memberType,
                                   String name) {
        if (clause instanceof IASTExpression e) {
            TacOperand v = expressions.translate(e);
            return v == null ? null : v;
        }
        if (clause instanceof IASTInitializerList nested) {
            TacOperand.TacVar value = ctx.freshVersion(name, memberType);
            applyList(value, nested, name);
            return value;
        }
        if (clause instanceof IASTInitializer other) {
            TacOperand.TacVar value = ctx.freshVersion(name, memberType);
            apply(value, other, name);
            return value;
        }
        ctx.emitDegradation("unhandled init-list clause: "
                + clause.getClass().getSimpleName());
        return null;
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