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

import org.eclipse.cdt.core.dom.ast.IASTArraySubscriptExpression;
import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTCastExpression;
import org.eclipse.cdt.core.dom.ast.IASTConditionalExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpressionList;
import org.eclipse.cdt.core.dom.ast.IASTFieldReference;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTInitializerList;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTTypeIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTTypeIdInitializerExpression;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTDeleteExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTFoldExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTLambdaExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNewExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTPackExpansionExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTSimpleTypeConstructorExpression;

import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.ConstDomain;
import io.github.maijunsec.fathom.tac.ir.FieldOrdinals;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.tac.ir.TypeMapper;
import io.github.maijunsec.fathom.tac.ir.UnaryOperator;

/**
 * Translates every {@link IASTExpression} subclass into TAC and returns the
 * {@link TacOperand} that holds the result.
 *
 * <p>Each expression-rule method is responsible for:</p>
 * <ol>
 *   <li>Recursively translating sub-expressions (left-to-right).</li>
 *   <li>Allocating fresh SSA versions via {@link TacBuilderContext#freshVersion}.</li>
 *   <li>Emitting the appropriate TAC instruction(s) via
 *       {@link TacBuilderContext#emit}.</li>
 *   <li>Returning the resulting operand.</li>
 * </ol>
 *
 * <p>Where a translation is approximate (e.g. {@code typeid}, lambdas, fold
 * expressions) the translator emits a {@link TacInstruction.Comment}
 * describing what it did so that the pretty-printer and tests can see the
 * approximation. Data-flow analyses should treat those comments as
 * no-ops.</p>
 */
public final class ExpressionTranslator {

    private final TacBuilderContext ctx;
    /**
     * R607: the type mapper is shared with the rest of the build via
     * {@link TacBuilderContext#typeMapper()}. Previously each translator
     * created its own {@code new TypeMapper()}, which meant four
     * independent instances (plus the builder's) — each with its own
     * type cache <em>and</em> its own struct-layout registry. The same
     * C++ type could therefore be represented differently depending on
     * which translator produced it (e.g. {@code struct S{}} from one and
     * {@code struct S{int a, int b}} from another), and the R607 layout
     * harvest only reached the builder's instance.
     */
    private final TypeMapper typeMapper;

    public ExpressionTranslator(TacBuilderContext ctx) {
        this.ctx = ctx;
        TypeMapper shared = ctx == null ? null : ctx.typeMapper();
        this.typeMapper = shared != null ? shared : new TypeMapper();
    }

    /** Public entry point — dispatch on concrete type. */
    public TacOperand translate(IASTExpression expr) {
        if (expr == null) return null;
        // R178 — push the expression so every
        // instruction emitted while translating
        // it (BinaryOp, Cast, Call, ArrayStore,
        // etc.) is auto-tagged with the
        // expression's source location. Nested
        // translates push their own nodes on top;
        // this method's own push/pop keeps the
        // outer statement's location as the
        // fall-back once we return.
        ctx.pushAstNode(expr);
        try {
            return translateDispatch(expr);
        } finally {
            ctx.popAstNode();
        }
    }

    /** R178 — extracted from {@link #translate(IASTExpression)} so the
     *  push/pop wrapper stays compact. */
    private TacOperand translateDispatch(IASTExpression expr) {
        TacOperand result;
        if (expr instanceof IASTIdExpression id)          result = translateId(id);
        else if (expr instanceof IASTLiteralExpression lit)    result = translateLiteral(lit);
        else if (expr instanceof IASTBinaryExpression bin)     result = translateBinary(bin);
        else if (expr instanceof IASTUnaryExpression un)       result = translateUnary(un);
        else if (expr instanceof IASTConditionalExpression ce) result = translateConditional(ce);
        else if (expr instanceof IASTCastExpression cast)      result = translateCast(cast);
        else if (expr instanceof IASTFieldReference fr)        result = translateField(fr);
        else if (expr instanceof IASTFunctionCallExpression fc) result = translateCall(fc);
        else if (expr instanceof IASTArraySubscriptExpression ar) result = translateArray(ar);
        else if (expr instanceof IASTExpressionList list)      result = translateList(list);
        else if (expr instanceof IASTTypeIdExpression tid)     {
            // R13: try to evaluate sizeof(<type-id>) here. CDT parses
            // top-level `sizeof(int)` and `sizeof(struct Foo)` as
            // IASTTypeIdExpression (no IASTUnaryExpression wrapper).
            // Earlier versions always emitted a placeholder; now we
            // ask the type mapper for the real size first.
            Long sz = tryEvaluateTypeIdSizeof(tid);
            if (sz != null) {
                TacType t = typeMapper.fromCDTType(tid.getExpressionType());
                result = new TacOperand.TacConst(sz, t);
            } else {
                result = translateTypeId(tid);
            }
        }
        else if (expr instanceof ICPPASTNewExpression ne)      result = translateNew(ne);
        else if (expr instanceof ICPPASTDeleteExpression de)   result = translateDelete(de);
        else if (expr instanceof ICPPASTLambdaExpression lam)  result = translateLambda(lam);
        else if (expr instanceof ICPPASTFoldExpression fold)   result = translateFold(fold);
        else if (expr instanceof ICPPASTPackExpansionExpression pe) result = translatePackExpansion(pe);
        else if (expr instanceof ICPPASTSimpleTypeConstructorExpression ctor) result = translateCtor(ctor);
        else if (expr instanceof IASTTypeIdInitializerExpression tdi) result = translateTypeIdInitializer(tdi);
        else {
            ctx.emitDegradation("unhandled expression type: " + expr.getClass().getSimpleName());
            TacOperand.TacVar tmp = ctx.freshVersion("unhandled",
                    typeMapper.fromCDTType(expr.getExpressionType()));
            ctx.emit(new TacInstruction.Assign(tmp,
                    new TacOperand.TacConst(0, typeMapper.fromCDTType(expr.getExpressionType()))));
            result = tmp;
        }
        // Record source location on the result variable so downstream
        // queries can find the expression that produced it.
        if (result instanceof TacOperand.TacVar v) {
            ctx.recordVariableLocation(v, expr);
        }
        return result;
    }

    // ---------------------------------------------------------------- ids ---

    private TacOperand translateId(IASTIdExpression id) {
        IASTNode name = id.getName();
        if (name == null) {
            return ctx.currentVersion("?",
                    typeMapper.fromCDTType(id.getExpressionType()));
        }
        // R22.c: prefer the IASTName's logical image
        // (`toString()`) over `getRawSignature()`. For a
        // non-macro identifier the two are identical. For a
        // macro use (e.g. `#define COMMAND_ARG3 data` used in
        // an array initializer) `getRawSignature()` returns
        // the original source spelling (`COMMAND_ARG3`) while
        // `toString()` returns the substituted identifier
        // (`data`). Without this fix every Juliet CWE-78 w32
        // case that passes `data` to `execv` via a
        // `COMMAND_ARG*` macro produced a synthetic TacVar
        // (`COMMAND_ARG3_0`) that nothing else in the
        // function could taint, so the taint flow to the
        // sink was silently lost.
        //
        // R89 note: we keep the IR name bare (no caller
        // namespace prefix) so the existing sink/source
        // family matching, the legacy
        // MemoryLeakChecker.allocFamilyFor / freeFamilyForCall
        // resolution, and the AbstractJulietTestRunner
        // expandFamilyNames matching all keep working
        // unchanged. Cross-TU disambiguation uses
        // TacFunction.qualifiedName (a separate field) for
        // GlobalFunctionId identity; the IR callee name is
        // intentionally still bare so every consumer that
        // key off the bare form continues to work.
        String sourceName = name.toString();
        TacType type = ctx.declaredType(sourceName);
        if (isWidthUnknown(type)) {
            // R269: a declared type whose width is unknown carries no
            // information — the narrowing checker cannot pick a
            // predicate from it and the arithmetic domain is the
            // unbounded int. Treat it as "not declared" and fall
            // through to CDT's expression type, which knows the real
            // width from the binding. Before this guard a width-less
            // entry shadowed the better answer and the use of the
            // variable degraded to UNKNOWN.
            type = null;
        }
        if (type == null) {
            // R269: a C++ data member has no entry in the declared
            // type table (its declaration is skipped so the field
            // does not become a global), so a reference to it inside
            // a member function used to fall back to CDT's expression
            // type - which reports the C++ default `int` for a field
            // reached through the implicit `this`. The member side
            // table carries the field's real type.
            type = ctx.memberType(ctx.currentEnclosingClass(), sourceName);
        }
        if (type == null) {
            type = typeMapper.fromCDTType(id.getExpressionType());
        }
        // R282: a C++ reference binding names an OBJECT, so reading it
        // loads through the binding rather than reading the binding's
        // own value.  The binding holds the address of the object (see
        // InitializerTranslator.apply), and a load through that address
        // sees whatever the object holds NOW - which is what makes a
        // value assigned to the object after the binding visible
        // through the reference.
        //
        // A reference PARAMETER is not a binding: the parameter already
        // holds the caller's value, so reading it is the parameter's own
        // value and no load belongs there.
        TacType declared = ctx.declaredType(sourceName);
        if (declared instanceof TacType.Reference ref
                && ctx.isReferenceBinding(sourceName)) {
            TacOperand.TacVar bound = ctx.currentVersion(sourceName, type);
            return ctx.load(bound, ref.referent());
        }
        return ctx.currentVersion(sourceName, type);
    }

    /**
     * R269: true iff {@code t} is a primitive whose width is unknown.
     *
     * <p>{@link TacType#UNKNOWN} is a {@code Primitive(INT, 0)} — the
     * "I don't know" placeholder. A {@code Primitive} with
     * {@code sizeBytes() == 0} carries the same information: no
     * arithmetic domain can be derived from it.</p>
     */
    private static boolean isWidthUnknown(TacType t) {
        return t instanceof TacType.Primitive p && p.sizeBytes() == 0;
    }

    /**
     * R269: the type of a variable's DEFINITION.
     *
     * <p>C fixes an object's type at its declaration; an assignment
     * expression does not change it.  The type CDT reports for the
     * assignment EXPRESSION is therefore only a fallback: for a
     * variable whose declared type is a typedef the translation unit
     * does not define ({@code size_t}, {@code ssize_t},
     * {@code ptrdiff_t}, ...) CDT reports the assignment expression's
     * type as the width-unknown {@code Primitive(INT, 0)}
     * placeholder.</p>
     *
     * <p>Using that placeholder for the definition made the definition
     * and the uses of the same SSA name two DIFFERENT
     * {@link TacOperand.TacVar} records - the same name and version
     * with a different type.  Every fact table keyed by the variable
     * (the sparse constant propagation's map, the Z3 variable cache,
     * the Phi incoming match) then missed the definition and the
     * analysis silently degraded to "unknown".</p>
     *
     * <p>Measured case: the Juliet CWE-789 file
     * {@code CWE789_Uncontrolled_Mem_Alloc__malloc_char_fgets_01.c},
     * function {@code goodG2B}.  {@code size_t data; data = 0; data =
     * 20;} produced {@code data_2 : int/INT/0} at the definition and
     * {@code data_2 : ulong/ULONG/8} at the use, so the CWE-789
     * checker's "the allocation size is a small constant" suppression
     * could not see the constant 20 and the good function was
     * reported as an uncontrolled memory allocation.</p>
     *
     * <p>The rule is deliberately narrow: the declared type only wins
     * when the assignment expression's type carries no width at all.
     * In every other case the expression type keeps its current
     * precedence, so this does not change the shape of the TAC for the
     * declarations whose types CDT already resolves.</p>
     *
     * @param name     the source-level variable name
     * @param fallback the type inferred for the assignment expression
     * @return the declared type when the fallback carries no width and
     *         the declared type does; else {@code fallback}
     */
    private TacType definitionType(String name, TacType fallback) {
        if (fallback != null && !isWidthUnknown(fallback)) return fallback;
        TacType declared = ctx.declaredType(name);
        if (declared == null || isWidthUnknown(declared)) return fallback;
        return declared;
    }

    /**
     * R269: the value of a literal expression, without emitting an
     * instruction and without needing a translator.
     *
     * <p>Used to record a file-scope variable's constant initializer
     * in the TAC's global table, so a downstream analysis can resolve
     * the value of a {@code const} global.</p>
     *
     * @return the boxed value, or {@code null} when the expression is
     *         not a literal with a known value
     */
    public static Object constantLiteralValue(IASTExpression expr) {
        if (!(expr instanceof IASTLiteralExpression lit)) return null;
        char[] raw = lit.getValue();
        String sig = raw == null ? "" : new String(raw);
        switch (lit.getKind()) {
            case IASTLiteralExpression.lk_integer_constant:
                return parseLongLiteral(sig);
            case IASTLiteralExpression.lk_float_constant:
                return parseDoubleLiteral(sig);
            case IASTLiteralExpression.lk_char_constant:
                return parseCharLiteral(sig);
            case IASTLiteralExpression.lk_true:
                return Boolean.TRUE;
            case IASTLiteralExpression.lk_false:
                return Boolean.FALSE;
            default:
                return null;
        }
    }

    /**
     * R320: the value of a <b>static address</b> expression, without
     * emitting an instruction and without needing a translator.
     *
     * <p>A file-scope variable may be initialised with the address of an
     * object: {@code char *g = &storage;}.  The address is a constant
     * value - it designates the same object for the whole run of the
     * program - so the global table can carry it, and a downstream
     * analysis can tell that the pointer is <em>not null</em> without
     * having to guess.</p>
     *
     * <p>Only a lvalue whose root is a plain name is accepted, and only
     * an array subscript whose index is a literal: anything else is an
     * expression whose value is not known before the program runs, and
     * an address that is not known is not a constant.</p>
     *
     * <p>The value is the same shape the unary {@code &} produces
     * (R607): a {@link TacOperand.TacConst} carrying a
     * {@link TacOperand.AddressOf}.</p>
     *
     * <p>R321: the <b>decay</b> of an array is a static address too -
     * {@code char *g = arr;} hands over the address of the array.  The
     * local form of that statement lowers to the array's own variable
     * ({@code p = arr}), so the global table records the address of the
     * array object.  Only an ARRAY decays: an initializer that is
     * another <em>pointer</em> holds whatever that pointer holds, and
     * that is not known before the program runs.</p>
     *
     * @param expr    the initializer expression
     * @param ptrType the type the address carries
     * @return the address operand, or {@code null} when the expression
     *         is not a static address
     */
    public TacOperand staticAddressValue(IASTExpression expr, TacType ptrType) {
        if (expr instanceof IASTUnaryExpression u
                && u.getOperator() == IASTUnaryExpression.op_amper) {
            IASTExpression inner = u.getOperand();
            if (!isStaticLvalue(inner)) return null;
            String base = rootIdentifier(inner);
            if (base.isEmpty()) return null;
            return new TacOperand.TacConst(
                    new TacOperand.AddressOf(base, memberPath(inner)), ptrType);
        }
        return decayedAddressValue(expr, ptrType);
    }

    /**
     * R321: the address of a decayed array.
     *
     * <p>{@code char *g = arr;} - the array decays to its address, and
     * the address designates the same object for the whole run of the
     * program, so it is a constant value.</p>
     */
    private TacOperand decayedAddressValue(IASTExpression expr, TacType ptrType) {
        if (!(expr instanceof IASTIdExpression id)) return null;
        String base = rootIdentifier(expr);
        if (base.isEmpty()) return null;
        if (!isArrayTyped(id)) return null;
        return new TacOperand.TacConst(
                new TacOperand.AddressOf(base, memberPath(expr)), ptrType);
    }

    /**
     * R321: whether the expression names an array.
     *
     * <p>The <em>declared</em> type is the reliable one: the array's
     * size is in the declaration, and the expression's own type is
     * what the decay already turned into a pointer.</p>
     */
    private boolean isArrayTyped(IASTIdExpression id) {
        String name = rootIdentifier(id);
        if (name.isEmpty()) return false;
        TacType declared = ctx.declaredType(name);
        if (declared instanceof TacType.Array) return true;
        TacType exprType = typeMapper.fromCDTType(id.getExpressionType());
        return exprType instanceof TacType.Array;
    }

    /**
     * R321: the value of a <b>string literal</b>, without emitting an
     * instruction and without needing a translator.
     *
     * <p>A file-scope pointer may be initialised with a string
     * literal: {@code char *g = "abc";}.  The literal's address is a
     * constant - it is the same object for the whole run of the
     * program - and it is never null, so the pointer is known not to
     * be null.</p>
     *
     * <p>The shape is the one the TAC already uses for a string
     * literal: the local form of the statement lowers to
     * {@code p = "abc"}, so the global table records the same thing.</p>
     *
     * @param expr    the initializer expression
     * @param ptrType the type the pointer carries
     * @return the literal operand, or {@code null} when the expression
     *         is not a string literal
     */
    public static TacOperand staticStringValue(IASTExpression expr, TacType ptrType) {
        if (!(expr instanceof IASTLiteralExpression lit)) return null;
        if (lit.getKind() != IASTLiteralExpression.lk_string_literal) return null;
        char[] raw = lit.getValue();
        String sig = raw == null ? "" : new String(raw);
        return new TacOperand.TacConst(stripQuotes(sig), ptrType);
    }

    /**
     * R320: whether the lvalue designates an object whose address is
     * known before the program runs.
     */
    private static boolean isStaticLvalue(IASTExpression e) {
        if (e instanceof IASTIdExpression id) {
            return id.getName() != null
                    && !id.getName().getRawSignature().isEmpty();
        }
        if (e instanceof IASTFieldReference fr) {
            return isStaticLvalue(fr.getFieldOwner());
        }
        if (e instanceof IASTArraySubscriptExpression ar) {
            return isStaticLvalue(ar.getArrayExpression())
                    && ar.getSubscriptExpression() instanceof IASTLiteralExpression;
        }
        return false;
    }

    private TacOperand translateLiteral(IASTLiteralExpression lit) {
        TacType type = typeMapper.fromCDTType(lit.getExpressionType());
        char[] raw = lit.getValue();
        String sig = raw == null ? "" : new String(raw);
        Object value;
        switch (lit.getKind()) {
            case IASTLiteralExpression.lk_integer_constant:
                value = parseLongLiteral(sig);
                break;
            case IASTLiteralExpression.lk_float_constant:
                value = parseDoubleLiteral(sig);
                break;
            case IASTLiteralExpression.lk_string_literal:
                value = stripQuotes(sig);
                break;
            case IASTLiteralExpression.lk_char_constant:
                value = parseCharLiteral(sig);
                break;
            case IASTLiteralExpression.lk_true:
                value = Boolean.TRUE;
                break;
            case IASTLiteralExpression.lk_false:
                value = Boolean.FALSE;
                break;
            case IASTLiteralExpression.lk_nullptr:
                value = TacOperand.TacConst.NULL;
                break;
            case IASTLiteralExpression.lk_this:
                value = "this";
                break;
            default:
                value = sig;
        }
        return new TacOperand.TacConst(value, type);
    }

    private static Long parseLongLiteral(String sig) {
        if (sig == null) return 0L;
        String s = sig.toLowerCase();
        int end = s.length();
        while (end > 0 && !Character.isDigit(s.charAt(end - 1))) end--;
        s = s.substring(0, end);
        try {
            if (s.startsWith("0x") || s.startsWith("0X")) return Long.parseUnsignedLong(s.substring(2), 16);
            if (s.startsWith("0b") || s.startsWith("0B")) return Long.parseUnsignedLong(s.substring(2), 2);
            if (s.startsWith("0") && s.length() > 1)       return Long.parseUnsignedLong(s.substring(1), 8);
            return Long.parseLong(s);
        } catch (NumberFormatException e) {
            return 0L;
        }
    }

    private static Double parseDoubleLiteral(String sig) {
        if (sig == null) return 0.0;
        String s = sig.toLowerCase();
        int end = s.length();
        while (end > 0 && !Character.isDigit(s.charAt(end - 1)) && s.charAt(end - 1) != '.') end--;
        s = s.substring(0, end);
        try { return Double.parseDouble(s); } catch (NumberFormatException e) { return 0.0; }
    }

    private static String stripQuotes(String sig) {
        if (sig == null) return "";
        if (sig.length() >= 2 && sig.charAt(0) == '"' && sig.charAt(sig.length() - 1) == '"') {
            return sig.substring(1, sig.length() - 1);
        }
        return sig;
    }

    private static Character parseCharLiteral(String sig) {
        if (sig == null || sig.isEmpty()) return '\0';
        if (sig.length() >= 2 && sig.charAt(0) == '\'' && sig.charAt(sig.length() - 1) == '\'') {
            String inner = sig.substring(1, sig.length() - 1);
            if (inner.length() == 1) return inner.charAt(0);
            if (inner.startsWith("\\") && inner.length() == 2) {
                switch (inner.charAt(1)) {
                    case 'n': return '\n';
                    case 't': return '\t';
                    case 'r': return '\r';
                    case '\\': return '\\';
                    case '\'': return '\'';
                    case '0': return '\0';
                    default: return inner.charAt(1);
                }
            }
        }
        return '\0';
    }

    // --------------------------------------------------------------- bin ---

    private TacOperand translateBinary(IASTBinaryExpression bin) {
        int op = bin.getOperator();
        BinaryOperator tacOp = BinaryOperator.fromKind(op);
        IASTExpression lhs = bin.getOperand1();
        IASTExpression rhs = bin.getOperand2();
        TacType type = typeMapper.fromCDTType(bin.getExpressionType());
        // R223: if CDT's expression-type inference returned the
        // default INT but one of the operands is a wider primitive
        // (e.g. `size_t s; s - 1` where s is size_t = ulong), widen
        // to the operand's type. C arithmetic promotion rules make
        // the result the wider of the two operand types, and the
        // TAC BinaryOp target should follow that. Without this
        // fix, every `size_t - const` BinaryOp has a target typed
        // as INT, which then lets Cwe190/Cwe191 over-fire on
        // real underflow/overflow patterns. We only widen INT →
        // wider; we never shrink a wider result to INT. Pointer
        // result types are left alone (handled by pointer-arith
        // semantics, not by integer promotion).
        // (The operand types are not yet known at this point; we
        // re-do the check in the arithmetic path below after
        // translate(l) / translate(r).)

        if (op == IASTBinaryExpression.op_pmarrow || op == IASTBinaryExpression.op_pmdot) {
            TacOperand base = translate(lhs);
            TacOperand field = translate(rhs);
            TacOperand.TacVar dst = ctx.freshVersion("ptrmember", type);
            ctx.emitFromAst(new TacInstruction.Call(dst,
                    new TacOperand.TacConst("__pointer_to_member_load", null),
                    List.of(base, field)), bin);
            ctx.emitComment("pointer-to-member access: " + tacOp);
            return dst;
        }

        if (tacOp == BinaryOperator.ASSIGN) {
            return translateAssign(lhs, rhs, type);
        }
        if (tacOp != null && tacOp.isCompoundAssignment()) {
            return translateCompoundAssign(bin, lhs, rhs, tacOp, type);
        }
        if (tacOp != null && tacOp.isLogical()) {
            return translateShortCircuit(lhs, rhs, tacOp);
        }

        TacOperand l = translate(lhs);
        TacOperand r = translate(rhs);
        // R223: widen BinaryOp result type to the wider operand if
        // CDT's expression-type inference returned the default INT
        // (the C arithmetic-promotion rule). Only applies to
        // arithmetic binary ops; pointer / comparison results keep
        // CDT's type. See comment above for rationale.
        type = widenByArithmeticOperands(type, l, r, tacOp);
        if (tacOp == null) {
            TacOperand.TacVar dst = ctx.freshVersion("binop", type);
            ctx.emit(new TacInstruction.Call(dst,
                    new TacOperand.TacConst("op#" + op, null),
                    List.of(l, r)));
            ctx.emitDegradation("unknown binary op: " + op);
            return dst;
        }
        // R269: an operand that reads a file-scope `const` variable
        // has exactly one value, so a comparison against a literal is
        // a compile-time constant. The substitution happens here, in
        // front of the folds, because the operand is a variable in the
        // TAC (the global table is what an analysis consults) and a
        // fold that only accepts two literals would never fire on it.
        TacOperand fl = ctx.constantGlobalOperand(l);
        TacOperand fr = ctx.constantGlobalOperand(r);
        // R108: const-fold when both operands are numeric TacConsts.
        // The TAC builder previously emitted
        // `binop_0 = unop_0 - 1` for the `LLONG_MIN = (-LLONG_MAX - 1)`
        // macro expansion, which produced a runtime BinaryOp
        // instruction in the caller (e.g. `bad()`) that the
        // IntegerOverflowChecker annotated as `underflowSinkKind` and
        // fired CWE-191 false positives on (R107). With R108, when
        // the unary is already folded (R108 unary path) and the
        // binary wraps a constant `-1`, the whole expression folds
        // to `TacConst(-9223372036854775808L)` and no BinaryOp is
        // emitted. We only fold the arithmetic operators here;
        // comparison / logical / bitwise ops stay as runtime because
        // the constant-folded result type carries no information
        // about the original signedness the comparison cared about
        // (and the existing checker / solver paths handle runtime
        // comparison just fine).
        if (fl instanceof TacOperand.TacConst lc
                && fr instanceof TacOperand.TacConst rc
                && lc.value() instanceof Number ln
                && rc.value() instanceof Number rn
                && isArithmeticBinop(tacOp)) {
            Long folded = foldArithmetic(tacOp, ln.longValue(), rn.longValue());
            if (folded != null) {
                // R314: the fold was type-blind - the arithmetic ran in
                // an infinite-precision signed domain and the result
                // was handed over as it came out.  An unsigned result
                // has a defined value, and that value is not the
                // signed one: `0u - 1u` is 4294967295, not -1.  The
                // value is read in the domain of the result type, by
                // the one reader of that question.
                return new TacOperand.TacConst(
                        ConstDomain.asResultType(folded, type), type);
            }
        }
        // R269: fold a comparison of two constants.
        //
        // `if (5 == 5)` and `if (5 != 5)` are compile-time
        // constants. Leaving them as a runtime BinaryOp hides the
        // fact that one of the two arms never runs: the branch
        // condition is a variable, and every consumer that has to
        // agree on which arm is live (the CFG liveness helper, the
        // sparse constant propagation, the Z3 model of a merge)
        // only recognises a <em>literal</em> condition. The value
        // behind the dead arm then reaches the merge and destroys
        // it, which turns the Juliet goodG2B variants into false
        // positives.
        //
        // The fold is restricted to two non-negative integer
        // constants: then the comparison is by value in every
        // integer promotion the language can apply, so the result
        // cannot depend on the signedness of the operands. A
        // negative operand is left alone — `-1 == 0xFFFFFFFF` is
        // true in C (the int is converted to unsigned) and folding
        // it by value would be wrong.
        if (fl instanceof TacOperand.TacConst lc
                && fr instanceof TacOperand.TacConst rc
                && isIntegralConst(lc) && isIntegralConst(rc)
                && isComparisonBinop(tacOp)) {
            long lv = ((Number) lc.value()).longValue();
            long rv = ((Number) rc.value()).longValue();
            if (lv >= 0 && rv >= 0) {
                Boolean folded = foldComparison(tacOp, lv, rv);
                if (folded != null) {
                    return ctx.booleanValue(new TacOperand.TacConst(
                            folded ? 1L : 0L, type));
                }
            }
        }
        TacOperand.TacVar dst = ctx.freshVersion("binop", type);
        ctx.emit(new TacInstruction.BinaryOp(dst, tacOp, l, r));
        return dst;
    }

    /**
     * R234: lower {@code a && b} / {@code a || b} with the
     * short-circuit semantics the language defines.
     *
     * <p>Both operators used to be lowered as a straight-line binary
     * operation, with a comment saying so.  That loses the only thing
     * the operator says: the right operand is not evaluated when the
     * left one already decides the result.  Everything the right
     * operand contains &mdash; a dereference above all &mdash; becomes
     * unconditionally reachable, so a pointer that the programmer
     * guarded with {@code p != NULL &&} is dereferenced on a path where
     * the guard does not hold.</p>
     *
     * <p>The lowering itself lives in
     * {@link TacBuilderContext#shortCircuit}, so that the Clang
     * backend produces the same IR for the same source.</p>
     */
    private TacOperand translateShortCircuit(IASTExpression lhs, IASTExpression rhs,
                                              BinaryOperator tacOp) {
        TacOperand l = translate(lhs);
        return ctx.shortCircuit(
                tacOp == BinaryOperator.LOGICAL_AND ? "&&" : "||",
                l,
                () -> translate(rhs));
    }

    private static boolean isArithmeticBinop(BinaryOperator op) {        return op == BinaryOperator.PLUS
                || op == BinaryOperator.MINUS
                || op == BinaryOperator.MULT
                || op == BinaryOperator.DIV
                || op == BinaryOperator.MOD
                || op == BinaryOperator.SHL
                || op == BinaryOperator.SHR
                || op == BinaryOperator.BITAND
                || op == BinaryOperator.BITOR
                || op == BinaryOperator.BITXOR;
    }

    /** R269: the comparison operators (not the logical ones). */
    private static boolean isComparisonBinop(BinaryOperator op) {
        return op == BinaryOperator.EQ
                || op == BinaryOperator.NE
                || op == BinaryOperator.LT
                || op == BinaryOperator.LE
                || op == BinaryOperator.GT
                || op == BinaryOperator.GE;
    }

    /** R269: an integral constant (no floating point). */
    private static boolean isIntegralConst(TacOperand.TacConst c) {
        Object v = c.value();
        return v instanceof Integer || v instanceof Long
                || v instanceof Short || v instanceof Byte
                || v instanceof Character;
    }

    /** R269: the result of comparing two constants. */
    private static Boolean foldComparison(BinaryOperator op, long l, long r) {
        return switch (op) {
            case EQ -> l == r;
            case NE -> l != r;
            case LT -> l < r;
            case LE -> l <= r;
            case GT -> l > r;
            case GE -> l >= r;
            default -> null;
        };
    }

    /**
     * R223: widen the BinaryOp result type to the wider of the
     * two operand types, but only when the current result type
     * is the default INT (i.e. CDT's expression-type inference
     * lost the typedef chain through the binary op). C
     * arithmetic-promotion rules make the result the wider of
     * the two operand types, so this matches the C standard
     * without needing CDT to know about the typedef.
     *
     * <p>Only applies to arithmetic binary ops (where promotion
     * is meaningful). Comparison and logical ops keep their
     * CDT-inferred type (always int / bool). Pointer operands
     * are skipped — pointer subtraction returns
     * {@code ptrdiff_t} (long) only when both operands are
     * pointers; mixed pointer / integer arithmetic is
     * implementation-defined and is left at CDT's choice.</p>
     *
     * <p>Returns the original {@code type} if no widening
     * applies.</p>
     */
    private static TacType widenByArithmeticOperands(
            TacType type, TacOperand l, TacOperand r, BinaryOperator op) {
        if (op == null || !isArithmeticBinop(op)) return type;
        if (!(type instanceof TacType.Primitive cur)
                || cur.kind() != TacType.PrimitiveKind.INT) {
            return type;
        }
        TacType.Primitive lp = (l instanceof TacOperand.TacVar lv)
                ? (lv.type() instanceof TacType.Primitive ? (TacType.Primitive) lv.type() : null)
                : null;
        TacType.Primitive rp = (r instanceof TacOperand.TacVar rv)
                ? (rv.type() instanceof TacType.Primitive ? (TacType.Primitive) rv.type() : null)
                : null;
        // Both operands missing primitive types → keep current.
        if (lp == null && rp == null) return type;
        // Pick the wider operand (byte-size driven, signedness
        // taken from the unsigned operand if one is unsigned).
        TacType.Primitive wider = widerPrimitive(lp, rp);
        return wider != null ? wider : type;
    }

    /** Returns the wider of two primitive types, or null if
     *  both are null or only one is non-null and is INT. */
    private static TacType.Primitive widerPrimitive(
            TacType.Primitive a, TacType.Primitive b) {
        TacType.Primitive[] ps = (a != null && b != null) ? new TacType.Primitive[]{a, b}
                : (a != null ? new TacType.Primitive[]{a}
                : (b != null ? new TacType.Primitive[]{b} : new TacType.Primitive[0]));
        if (ps.length == 0) return null;
        TacType.Primitive best = ps[0];
        for (int i = 1; i < ps.length; i++) {
            TacType.Primitive p = ps[i];
            if (p.sizeBytes() > best.sizeBytes()) {
                best = p;
            } else if (p.sizeBytes() == best.sizeBytes() && !p.kind().name().startsWith("U")
                    && best.kind().name().startsWith("U")) {
                // Same width but mixed signedness → unsigned wins
                // (matches C promotion when signed/unsigned of
                // the same rank are combined).
                best = p;
            }
        }
        return best;
    }

    private static Long foldArithmetic(BinaryOperator op, long l, long r) {
        switch (op) {
            case PLUS:   return l + r;
            case MINUS:  return l - r;
            case MULT:   return l * r;
            case DIV:    return r == 0 ? null : l / r;
            case MOD:    return r == 0 ? null : l % r;
            case SHL:    return l << r;
            case SHR:    return l >> r;
            case BITAND: return l & r;
            case BITOR:  return l | r;
            case BITXOR: return l ^ r;
            default:     return null;
        }
    }

    private TacOperand translateAssign(IASTExpression lhs, IASTExpression rhs, TacType type) {
        TacOperand r = translate(rhs);
        if (lhs instanceof IASTIdExpression id) {
            String name = id.getName().getRawSignature();
            // R282: writing through a C++ reference BINDING writes the
            // object it is bound to, not the binding.  The binding holds
            // that object's address, so the write goes through the
            // address - and the binding keeps its version, so that the
            // reads that follow still load through the same address.
            //
            // A reference PARAMETER is not a binding: it holds the
            // caller's value, not an address, so writing to it stays
            // the plain assignment it was before.
            TacType declared = ctx.declaredType(name);
            if (declared instanceof TacType.Reference
                    && ctx.isReferenceBinding(name)) {
                ctx.store(ctx.currentVersion(name, declared), r);
                return r;
            }
            TacOperand.TacVar dst = ctx.freshVersion(name, definitionType(name, type));
            ctx.emit(new TacInstruction.Assign(dst, r));
            return dst;
        }
        if (lhs instanceof IASTFieldReference fr) {
            // R276: the field may sit inside another field, or inside an
            // array element.  The chain writer rebuilds the aggregate
            // from the leaf outwards and puts the result back where it
            // came from; the legacy lowering below only knew the two
            // shapes whose owner is a plain variable or a pointer, and
            // for everything else it produced a value nobody ever read
            // again - the write was simply lost.
            if (writeThroughFieldChain(fr, r)) {
                return r;
            }
            TacOperand owner = translate(fr.getFieldOwner());
            String field = fr.getFieldName() == null ? "?" : fr.getFieldName().getRawSignature();
            TacType ownerType = owner.type();

            // R607: `->` writes through the pointer: load the pointee,
            // build the new aggregate, store it back. Pre-R607 the
            // pointer itself was used as the aggregate, so the write
            // landed in the pointer value rather than in the pointee.
            boolean throughPointer = fr.isPointerDereference();
            TacOperand aggregate = owner;
            if (throughPointer) {
                TacType pointee = (ownerType instanceof TacType.Pointer p)
                        ? p.pointee() : TacType.UNKNOWN;
                aggregate = ctx.load(owner, pointee);
                ownerType = pointee;
            }

            // R607: real ordinal instead of the legacy hard-coded 0.
            // R235: a member whose position the layout does not know gets
            // a synthetic ordinal of its own instead of the ordinal 0 that
            // every unresolved member shared.
            int index = typeMapper.resolvedFieldOrdinal(ownerType, field);
            if (index < 0) {
                index = 0;
                ctx.emitLimit("field " + field + ": ordinal unresolved, using 0");
            } else if (FieldOrdinals.isSynthetic(index)) {
                ctx.emitLimit("field " + field + ": ordinal unresolved, using synthetic "
                        + index);
            } else {
                ctx.emitComment("field " + field + ": ordinal " + index);
            }

            TacType aggType = aggregate.type() == null ? TacType.UNKNOWN : aggregate.type();
            TacOperand.TacVar newAgg;
            if (throughPointer) {
                // The struct lives behind the pointer — write the rebuilt
                // aggregate back through it.
                newAgg = ctx.freshVersion("field_assign_" + field, aggType);
                ctx.emit(new TacInstruction.InsertValue(newAgg, aggregate, r, List.of(index)));
                ctx.store(owner, newAgg);
            } else if (fr.getFieldOwner() instanceof IASTIdExpression id) {
                // R607: re-version the base variable so later reads of the
                // struct observe the write. Pre-R607 the write produced a
                // `field_assign_<f>` variable that nothing ever read again,
                // so `s.a = tainted; ... use(s.b)` lost the write entirely.
                String baseName = id.getName().getRawSignature();
                newAgg = ctx.freshVersion(baseName, aggType);
                ctx.emit(new TacInstruction.InsertValue(newAgg, aggregate, r, List.of(index)));
            } else {
                newAgg = ctx.freshVersion("field_assign_" + field, aggType);
                ctx.emit(new TacInstruction.InsertValue(newAgg, aggregate, r, List.of(index)));
            }
            return r;
        }
        if (lhs instanceof IASTArraySubscriptExpression ar) {
            TacOperand base = translate(ar.getArrayExpression());
            TacOperand index = translate(ar.getSubscriptExpression());
            TacOperand.TacVar elemPtr = ctx.gep(base, List.of(index), TacType.UNKNOWN);
            ctx.store(elemPtr, r);
            return r;
        }
        if (lhs instanceof IASTUnaryExpression un
                && (un.getOperator() == IASTUnaryExpression.op_star
                 || un.getOperator() == IASTUnaryExpression.op_amper)) {
            // R617: `*p = v` writes *through* the pointer p, so the store
            // target is p itself.  The old code translated the whole
            // dereference expression, which produced a Load (the value
            // read through p) and then stored into that value — one
            // dereference too many:
            //
            //   old: deref_0 = *(p_0);  *(deref_assign_0) = v_0
            //   new: *(p_0) = v_0
            //
            // The extra load also hid the write from the cross-function
            // summaries: they could only see the intermediate
            // `deref_assign` name instead of the pointer that was
            // written through, so translating that name back to the
            // pointer needed a points-to step that did not exist.
            TacOperand addr = un.getOperator() == IASTUnaryExpression.op_star
                    ? translate(un.getOperand())
                    : translate(lhs);
            ctx.store(addr, r);
            return r;
        }
        TacOperand.TacVar tmp = ctx.freshVersion("assign", type);
        ctx.emit(new TacInstruction.Assign(tmp, r));
        return tmp;
    }

    /**
     * R276: write {@code value} into the field the reference chain names
     * and put the rebuilt aggregate back where it came from.
     *
     * <p>The chain is walked from the root inwards, so every level of the
     * aggregate is extracted first; the write then rebuilds the levels
     * from the leaf outwards.  Three shapes are covered:</p>
     * <ul>
     *   <li>the field of a plain variable - the variable is re-versioned,
     *       so the reads that follow see the write;</li>
     *   <li>the field of a struct behind a pointer - the rebuilt
     *       aggregate is stored back through the pointer;</li>
     *   <li>the field of an array element - the rebuilt aggregate is
     *       stored back into the element.</li>
     * </ul>
     *
     * <p>Before R276 only the first two shapes were lowered, and only
     * when the field sat directly under the variable: a write to
     * {@code o.in.text} or to {@code boxes[0].text} produced an aggregate
     * that nothing ever read again, so the write was gone.</p>
     *
     * @return true when the write was lowered, false when the shape is
     *         not one this method knows and the caller has to fall back.
     */
    private boolean writeThroughFieldChain(IASTFieldReference leaf, TacOperand value) {
        // The chain of field references, outermost first.
        List<IASTFieldReference> refs = new ArrayList<>();
        IASTExpression root = leaf;
        while (root instanceof IASTFieldReference fr) {
            refs.add(fr);
            root = fr.getFieldOwner();
        }
        java.util.Collections.reverse(refs);
        int n = refs.size();
        if (n == 0) return false;

        // The deepest step that reaches its field through a pointer.
        int derefDepth = -1;
        for (int i = 0; i < n; i++) {
            if (refs.get(i).isPointerDereference()) derefDepth = i;
        }

        // The root: the value the first step selects from, and the way
        // to write the rebuilt aggregate back.
        TacOperand rootValue;
        TacType rootType;
        String rootId = null;
        TacOperand rootAddress = null;
        if (root instanceof IASTIdExpression id) {
            rootValue = translate(id);
            rootType = rootValue.type();
            rootId = id.getName().getRawSignature();
        } else if (root instanceof IASTArraySubscriptExpression ar) {
            // The element lives in memory: load it, and remember the
            // address so the rebuilt aggregate can be stored back.
            TacOperand base = translate(ar.getArrayExpression());
            TacOperand index = translate(ar.getSubscriptExpression());
            TacOperand.TacVar addr = ctx.gep(base, List.of(index), TacType.UNKNOWN);
            rootValue = ctx.load(addr, typeMapper.fromCDTType(ar.getExpressionType()));
            rootType = rootValue.type();
            rootAddress = addr;
        } else {
            return false;
        }

        // One entry per level: the aggregate the level selects from, the
        // ordinal of the field inside it, and the pointer the level has
        // to be written back through (null when it is not a dereference).
        TacOperand[] aggAt = new TacOperand[n];
        TacType[] aggTypeAt = new TacType[n];
        int[] ordAt = new int[n];
        TacOperand[] storePtrAt = new TacOperand[n];

        TacOperand current = rootValue;
        for (int i = 0; i < n; i++) {
            IASTFieldReference fr = refs.get(i);
            String field = fr.getFieldName() == null ? "?" : fr.getFieldName().getRawSignature();

            TacOperand agg;
            TacType aggType;
            TacOperand storePtr = null;
            if (fr.isPointerDereference()) {
                // `->` means "dereference the pointer, then take the field".
                TacType pointee = (current.type() instanceof TacType.Pointer p)
                        ? p.pointee() : TacType.UNKNOWN;
                agg = ctx.load(current, pointee);
                aggType = pointee;
                storePtr = current;
            } else {
                agg = current;
                aggType = current.type() == null ? TacType.UNKNOWN : current.type();
            }

            // R607: the real ordinal instead of the legacy hard-coded 0.
            // R235: a member whose position the layout does not know gets
            // a synthetic ordinal of its own instead of the ordinal 0 that
            // every unresolved member shared.
            int index = typeMapper.resolvedFieldOrdinal(aggType, field);
            if (index < 0) {
                index = 0;
                ctx.emitLimit("field " + field + ": ordinal unresolved, using 0");
            } else if (FieldOrdinals.isSynthetic(index)) {
                ctx.emitLimit("field " + field + ": ordinal unresolved, using synthetic "
                        + index);
            } else {
                ctx.emitComment("field " + field + ": ordinal " + index);
            }

            aggAt[i] = agg;
            aggTypeAt[i] = aggType;
            ordAt[i] = index;
            storePtrAt[i] = storePtr;

            if (i < n - 1) {
                // The value of this field is the aggregate the next
                // level selects from.
                TacType fieldType = typeMapper.fromCDTType(fr.getExpressionType());
                TacOperand.TacVar val = ctx.freshVersion("field", fieldType);
                // R281: carry the member's name, so a consumer can tell a
                // member function apart from a data member.
                ctx.emit(new TacInstruction.ExtractValue(
                        val, agg, List.of(index), field));
                current = val;
            }
        }

        // Rebuild the levels from the leaf outwards.
        TacOperand cur = value;
        if (derefDepth >= 0) {
            // The write goes through a pointer: the rebuilt aggregate is
            // stored back through it, and the levels above the pointer
            // do not change.
            for (int i = n - 1; i >= derefDepth; i--) {
                TacOperand.TacVar rebuilt = ctx.freshVersion(
                        "field_assign_" + fieldNameOf(refs.get(i)), aggTypeAt[i]);
                ctx.emit(new TacInstruction.InsertValue(
                        rebuilt, aggAt[i], cur, List.of(ordAt[i])));
                cur = rebuilt;
                if (i == derefDepth) {
                    ctx.store(storePtrAt[i], rebuilt);
                }
            }
            return true;
        }

        for (int i = n - 1; i >= 1; i--) {
            TacOperand.TacVar rebuilt = ctx.freshVersion(
                    "field_assign_" + fieldNameOf(refs.get(i)), aggTypeAt[i]);
            ctx.emit(new TacInstruction.InsertValue(
                    rebuilt, aggAt[i], cur, List.of(ordAt[i])));
            cur = rebuilt;
        }

        // The root level.
        if (rootId != null) {
            // Re-version the variable so the reads that follow observe
            // the write.
            TacOperand.TacVar newRoot = ctx.freshVersion(rootId, rootType);
            ctx.emit(new TacInstruction.InsertValue(
                    newRoot, aggAt[0], cur, List.of(ordAt[0])));
        } else {
            TacOperand.TacVar rebuilt = ctx.freshVersion(
                    "field_assign_" + fieldNameOf(refs.get(0)), rootType);
            ctx.emit(new TacInstruction.InsertValue(
                    rebuilt, aggAt[0], cur, List.of(ordAt[0])));
            ctx.store(rootAddress, rebuilt);
        }
        return true;
    }

    /** The source-level name of the field a reference selects. */
    private static String fieldNameOf(IASTFieldReference fr) {
        return fr.getFieldName() == null ? "?" : fr.getFieldName().getRawSignature();
    }

    private TacOperand translateCompoundAssign(IASTBinaryExpression bin,
                                               IASTExpression lhs, IASTExpression rhs,
                                               BinaryOperator compound, TacType type) {
        BinaryOperator plain = compound.compoundToPlain();
        ctx.emitComment("compound assignment " + compound + " lowered via " + plain);
        TacOperand r = translate(rhs);
        if (lhs instanceof IASTIdExpression id) {
            String name = id.getName().getRawSignature();
            TacType defType = definitionType(name, type);
            TacOperand cur = ctx.currentVersion(name, defType);
            TacOperand.TacVar tmp = ctx.freshVersion("compound", defType);
            ctx.emit(new TacInstruction.BinaryOp(tmp, plain, cur, r));
            TacOperand.TacVar dst = ctx.freshVersion(name, defType);
            ctx.emit(new TacInstruction.Assign(dst, tmp));
            return dst;
        }
        // R234: a compound assignment to an lvalue that is not a plain
        // variable — `buf[i] += 3`, `p->field += 1`, `*p += 2`.
        //
        // It has to read the old value, combine it with the right
        // operand, and write the result back.  The old lowering did
        // none of that: it fell through to a plain assignment of the
        // right operand, so the value the left operand had was gone and
        // the write never happened at all.
        TacOperand address = lvalueAddress(lhs, type);
        if (address == null) {
            ctx.emitComment("compound assignment to an lvalue with no address");
            return translateAssign(lhs, rhs, type);
        }
        TacOperand cur = ctx.load(address, type);
        TacOperand.TacVar tmp = ctx.freshVersion("compound", type);
        ctx.emit(new TacInstruction.BinaryOp(tmp, plain, cur, r));
        ctx.store(address, tmp);
        return tmp;
    }

    /**
     * R234: the address of an lvalue that is not a plain variable.
     *
     * <p>{@code *p} has the pointer itself as its address.  Everything
     * else &mdash; {@code buf[i]}, {@code obj.field}, {@code p->field}
     * &mdash; is named through the address-of cell model: the root
     * object plus the path to the member.</p>
     *
     * @return the address, or {@code null} when the lvalue has none
     */
    private TacOperand lvalueAddress(IASTExpression lhs, TacType type) {
        if (lhs instanceof IASTUnaryExpression u
                && u.getOperator() == IASTUnaryExpression.op_star) {
            return translate(u.getOperand());
        }
        if (rootIdentifier(lhs).isEmpty()) {
            return null;
        }
        return translateAddrOf(lhs, type);
    }

    // --------------------------------------------------------------- un ---

    /**
     * R235: lower a C++ {@code throw}.
     *
     * <p>The thrown expression is evaluated &mdash; its side effects and
     * its taint matter &mdash; and the exception leaves the function on an
     * unwind edge that lands on the enclosing try's landing pad.  A throw
     * outside any try cannot be caught here, so it resumes the
     * unwinding.</p>
     *
     * @return a constant, because the expression itself has no value
     */
    private TacOperand translateThrow(IASTExpression thrown) {
        TacOperand value = thrown == null ? null : translate(thrown);
        String unwind = ctx.currentUnwindLabel();
        if (unwind == null) {
            ctx.emitComment("throw outside a try: the exception leaves the function");
            ctx.emit(new TacInstruction.Resume());
            // The resume is a terminator: the block ends with it.
            ctx.sealCurrentBlock(ctx.newLabel("after_resume"));
            return new TacOperand.TacConst(0L, TacType.UNKNOWN);
        }
        List<TacOperand> args = value == null ? List.of() : List.of(value);
        TacOperand callee = new TacOperand.TacConst("__cxa_throw", TacType.UNKNOWN);
        String normal = ctx.newLabel("after_throw");
        ctx.emit(new TacInstruction.Invoke(null, callee, args, normal, unwind));
        // The invoke is a terminator: the block ends with it, and the code
        // after the throw lands in the block it names.
        ctx.sealCurrentBlock(normal);
        return new TacOperand.TacConst(0L, TacType.UNKNOWN);
    }

    private TacOperand translateUnary(IASTUnaryExpression un) {
        int op = un.getOperator();
        UnaryOperator tacOp = UnaryOperator.fromKind(op);
        IASTExpression inner = un.getOperand();
        TacType type = typeMapper.fromCDTType(un.getExpressionType());

        if (op == IASTUnaryExpression.op_throw) {
            // R235: a throw leaves the function on an unwind edge.  It used
            // to fall into the "unknown unary op" branch below and become
            // the constant 0, so the exception and everything it carried
            // were gone.
            return translateThrow(inner);
        }

        if (tacOp == null) {
            // v1.2.5: just return the constant 0 directly. The
            // previous version emitted `unop_N = 0` which lost
            // the value when used in a binary expression (e.g.
            // `unop_0 & unop_1` would be `0 & 0 = 0`, and the
            // enclosing condition was always false, so the null
            // deref inside the `&` branch was unreachable).
            // The Juliet CWE476 binary_if series exposed this.
            ctx.emitDegradation("unknown unary op " + op
                    + " lowered to constant 0 (v1.2.5)");
            return new TacOperand.TacConst(0L, type);
        }

        if (tacOp == UnaryOperator.ADDR) {
            return translateAddrOf(inner, type);
        }
        if (tacOp == UnaryOperator.DEREF) {
            TacOperand addr = translate(inner);
            TacOperand.TacVar dst = ctx.freshVersion("deref", type);
            ctx.emit(new TacInstruction.Load(dst, addr));
            return dst;
        }

        if (tacOp.isIncrement()) {
            return translateIncDec(un, inner, tacOp, type);
        }

        if (tacOp == UnaryOperator.PACK_SIZE) {
            // R254: `sizeof...(args)` is the number of arguments in the
            // pack.  That number belongs to the instantiation, not to
            // the template pattern that is analysed here, so the value
            // is not computable: it is an opaque value, and the pack
            // itself is translated so that it stays in the data flow.
            translate(inner);
            ctx.emitLimit("sizeof of a parameter pack lowered to an opaque value");
            return new TacOperand.TacConst(0L, type);
        }

        if (tacOp == UnaryOperator.SIZEOF
                || tacOp == UnaryOperator.ALIGNOF
                || tacOp == UnaryOperator.TYPEOF
                || tacOp == UnaryOperator.PACK_SIZE) {
            // R12: evaluate sizeof at translation time when possible.
            // Previously always emitted 0L — which killed memcpy/memmove/
            // strncpy bound checks (`sizof(*struct)` becomes 0, the OOB
            // checker treats size<=0 as unknown and skips). Now we try
            // the inner expression type / sizeof target type size first.
            SizeofValue sv = evaluateSizeof(inner, tacOp);
            if (sv != null) {
                // R330: the constant carries the size of the DATA
                // behind the pointer whose size was taken.  The
                // analysis cannot rebuild that fact - by the time the
                // constant is in the IR, `sizeof(p)` and `sizeof(*p)`
                // are the same number whenever the element is a byte -
                // and the CWE-467 rule needs it.
                return new TacOperand.TacConst(sv.size(), type,
                        sv.pointeeSizeBytes());
            }
            return new TacOperand.TacConst(0L, type);
        }

        if (tacOp == UnaryOperator.TYPEID) {
            return new TacOperand.TacConst("typeid(...)", type);
        }

        // v1.2.5: BRACKETED is a parenthesized primary
        // expression like `(p != NULL)`. It must just translate
        // the inner expression — wrapping it in a constant 0
        // loses the value entirely (this was the root cause of
        // the Juliet CWE476 binary_if series being missed:
        // the `&` condition's parenthesized sides were dropped
        // to zero, so the `&` was always trivially false and
        // the null-deref `p->intOne` was erased from the IR).
        if (tacOp == UnaryOperator.BRACKETED) {
            return translate(inner);
        }

        if (tacOp == UnaryOperator.NOEXCEPT
                || tacOp == UnaryOperator.LABEL_REF
                || tacOp == UnaryOperator.INTEGER_PACK) {
            ctx.emitLimit("unary " + tacOp + " lowered to constant 0");
            return new TacOperand.TacConst(0L, type);
        }

        TacOperand v = translate(inner);
        // R108: const-fold when the operand is a numeric TacConst.
        // The TAC builder previously emitted `unop_0 = - 9223372036854775807`
        // for the unary expression inside the `LLONG_MIN = (-LLONG_MAX - 1)`
        // macro expansion, which produced a runtime UnaryOp instruction
        // in the caller (e.g. `bad()`) and a follow-up BinaryOp `binop_0
        // = unop_0 - 1`. The downstream effect was a spurious
        // `underflowSinkKind` annotation on a constant-only expression,
        // firing 232+ false positives in the CWE-191 int64_t_min family
        // (R107 fix). With R108, both `-9223372036854775807` and the
        // wrapping `-1` fold at translation time and the expression
        // becomes a single `TacConst(-9223372036854775808L)`, leaving
        // the caller's BinaryOp list empty for the macro lowering.
        if (v instanceof TacOperand.TacConst tc
                && tc.value() instanceof Number n
                && (tacOp == io.github.maijunsec.fathom.tac.ir.UnaryOperator.PLUS
                 || tacOp == io.github.maijunsec.fathom.tac.ir.UnaryOperator.MINUS
                 || tacOp == io.github.maijunsec.fathom.tac.ir.UnaryOperator.BITNOT)) {
            long x = n.longValue();
            long folded;
            switch (tacOp) {
                case PLUS:   folded = x; break;
                case MINUS:  folded = -x; break;
                case BITNOT: folded = ~x; break;
                default: folded = x; // unreachable
            }
            return new TacOperand.TacConst(folded, type);
        }
        TacOperand.TacVar dst = ctx.freshVersion("unop", type);
        ctx.emit(new TacInstruction.UnaryOp(dst, tacOp, v));
        return dst;
    }

    private TacOperand translateIncDec(IASTUnaryExpression un, IASTExpression inner,
                                       UnaryOperator op, TacType type) {
        if (!(inner instanceof IASTIdExpression id)) {
            ctx.emitComment("inc/dec on non-id operand");
            TacOperand.TacVar dummy = ctx.freshVersion("incdec", type);
            return dummy;
        }
        String name = id.getName().getRawSignature();
        TacOperand cur = ctx.currentVersion(name, type);
        BinaryOperator binop = (op == UnaryOperator.PRE_INC || op == UnaryOperator.POST_INC)
                ? BinaryOperator.PLUS : BinaryOperator.MINUS;
        TacOperand.TacVar tmp = ctx.freshVersion("incdec", type);
        ctx.emit(new TacInstruction.BinaryOp(tmp, binop, cur, new TacOperand.TacConst(1L, type)));
        TacOperand.TacVar dst = ctx.freshVersion(name, type);
        ctx.emit(new TacInstruction.Assign(dst, tmp));
        if (op == UnaryOperator.POST_INC || op == UnaryOperator.POST_DEC) {
            TacOperand.TacVar post = ctx.freshVersion("incdec_post", type);
            ctx.emit(new TacInstruction.Assign(post, cur));
            return post;
        }
        return dst;
    }

    /**
     * Best-effort evaluation of {@code sizeof(expr)}, {@code alignof},
     * {@code typeof}, or {@code __pack_size__}. Returns {@code null}
     * when the size cannot be statically determined.
     *
     * <p>Handles the common Juliet and C idioms:
     * <ul>
     *   <li>{@code sizeof(int)} / {@code sizeof(struct foo)} / etc.
     *       — use the inner type's static size.</li>
     *   <li>{@code sizeof(expr)} — use {@code expr.getExpressionType()}
     *       for the static size.</li>
     *   <li>{@code sizeof(*ptr)} — use the dereferenced type's size.</li>
     *   <li>{@code sizeof(var)} — use {@code ctx.declaredType(var)}.</li>
     * </ul>
     */
    private SizeofValue evaluateSizeof(IASTExpression operand, UnaryOperator op) {
        if (operand == null) return null;
        // R330: only a `sizeof` carries the pointer fact.  An
        // `alignof` is an alignment, not a size, and a `typeof` is a
        // type - neither of them is the size of a pointer.
        boolean isSizeof = op == UnaryOperator.SIZEOF;
        // Path 0: sizeof(<type-id>) — e.g. sizeof(int), sizeof(struct Foo),
        // sizeof(charVoid). CDT wraps the inner type in an
        // IASTTypeIdExpression. Its getExpressionType() returns the
        // type directly. We MUST special-case this BEFORE the catch-all
        // Path 1 because the typeMapper handles arrays/structs well,
        // but the dispatch here would fall through to the *ptr path
        // and emit `int` for a struct (the wrong size).
        if (operand instanceof IASTTypeIdExpression tid) {
            try {
                org.eclipse.cdt.core.dom.ast.IType t = tid.getExpressionType();
                if (t != null) {
                    TacType tt = typeMapper.fromCDTType(t);
                    SizeofValue sv = ofSize(tt, isSizeof);
                    if (sv != null) return sv;
                }
            } catch (Throwable ignored) { }
        }
        // Path 1: the inner type is reachable from the operand
        try {
            org.eclipse.cdt.core.dom.ast.IType t = operand.getExpressionType();
            if (t != null) {
                TacType tt = typeMapper.fromCDTType(t);
                SizeofValue sv = ofSize(tt, isSizeof);
                if (sv != null) return sv;
            }
        } catch (Throwable ignored) { }
        // Path 2: identifier — declared type registry
        if (operand instanceof IASTIdExpression id) {
            String name = id.getName() == null ? null : id.getName().getRawSignature();
            if (name != null) {
                TacType dt = ctx.declaredType(name);
                if (dt != null) {
                    SizeofValue sv = ofSize(dt, isSizeof);
                    if (sv != null) return sv;
                }
            }
        }
        // Path 3: *ptr — the dereferenced type
        if (operand instanceof IASTUnaryExpression ue
                && ue.getOperator() == IASTUnaryExpression.op_star) {
            try {
                org.eclipse.cdt.core.dom.ast.IType t = ue.getExpressionType();
                if (t != null) {
                    TacType tt = typeMapper.fromCDTType(t);
                    SizeofValue sv = ofSize(tt, isSizeof);
                    if (sv != null) return sv;
                }
            } catch (Throwable ignored) { }
        }
        return null;
    }

    /**
     * R330: the value of a {@code sizeof}, and the size of the data
     * behind the pointer whose size was taken.
     *
     * @param size             the size in bytes
     * @param pointeeSizeBytes the size of the pointed-to data; zero when
     *                         the operand was not a pointer at all, and
     *                         -1 when it was a pointer whose element size
     *                         is not known
     */
    private record SizeofValue(long size, int pointeeSizeBytes) { }

    /**
     * R330: the size of a type, plus - when the type is a pointer - the
     * size of the data behind it.
     *
     * <p>This is the fact the analysis cannot rebuild: by the time the
     * constant is in the IR, {@code sizeof(p)} and {@code sizeof(*p)}
     * are the same number whenever the element is a byte, and the
     * difference between them is the whole CWE-467.</p>
     */
    private static SizeofValue ofSize(TacType tt, boolean isSizeof) {
        if (tt == null) return null;
        int sz = tt.sizeBytes();
        if (sz <= 0) return null;
        int pointee = 0;
        if (isSizeof && tt instanceof TacType.Pointer p) {
            int ps = p.pointee().sizeBytes();
            pointee = ps > 0 ? ps : TacOperand.TacConst.UNKNOWN_POINTEE_SIZE;
        }
        return new SizeofValue(sz, pointee);
    }

    // ----------------------------------------------------------- ternary ---

    private TacOperand translateConditional(IASTConditionalExpression ce) {
        TacType type = typeMapper.fromCDTType(ce.getExpressionType());
        TacOperand cond = translate(ce.getLogicalConditionExpression());
        TacOperand.TacVar dst = ctx.freshVersion("ternary", type);

        String thenLabel  = ctx.newLabel("ternary_then");
        String elseLabel  = ctx.newLabel("ternary_else");
        String mergeLabel = ctx.newLabel("ternary_merge");

        ctx.emit(new TacInstruction.Branch(cond, thenLabel, elseLabel));
        ctx.sealCurrentBlock(thenLabel);

        TacOperand thenV = translate(ce.getPositiveResultExpression());
        ctx.recordPhiSource(mergeLabel, dst.name(), thenV);
        ctx.emit(new TacInstruction.Goto(mergeLabel));
        ctx.sealCurrentBlock(elseLabel);

        TacOperand elseV = translate(ce.getNegativeResultExpression());
        ctx.recordPhiSource(mergeLabel, dst.name(), elseV);
        ctx.emit(new TacInstruction.Goto(mergeLabel));
        ctx.sealCurrentBlock(mergeLabel);

        List<TacInstruction.Phi.Incoming> incoming = new ArrayList<>();
        incoming.add(new TacInstruction.Phi.Incoming(thenLabel, thenV));
        incoming.add(new TacInstruction.Phi.Incoming(elseLabel, elseV));
        ctx.emit(new TacInstruction.Phi(dst, incoming));
        return dst;
    }

    // --------------------------------------------------------------- cast --

    private TacOperand translateCast(IASTCastExpression cast) {
        TacType type = typeMapper.fromCDTType(cast.getExpressionType());
        TacOperand v = translate(cast.getOperand());
        TacOperand.TacVar dst = ctx.freshVersion("cast", type);
        ctx.emit(new TacInstruction.Cast(dst, type, v));
        return dst;
    }

    // ----------------------------------------------------------- member --

    private TacOperand translateField(IASTFieldReference fr) {
        TacOperand owner = translate(fr.getFieldOwner());
        String field = fr.getFieldName() == null ? "?" : fr.getFieldName().getRawSignature();
        TacType type = typeMapper.fromCDTType(fr.getExpressionType());

        // R607: `->` means "dereference the pointer, then take the field".
        // Pre-R607 the owner was passed to ExtractValue as the aggregate
        // directly, so `struct S *p; p->b` lowered to
        // `extractvalue p, [0]` — the *pointer* was treated as the struct.
        TacOperand aggregate = owner;
        TacType ownerType = owner.type();
        if (fr.isPointerDereference()) {
            TacType pointee = (ownerType instanceof TacType.Pointer p)
                    ? p.pointee() : TacType.UNKNOWN;
            aggregate = ctx.load(owner, pointee);
            ownerType = pointee;
        }

        // R607: resolve the field's real ordinal position instead of the
        // legacy hard-coded 0. Every field of every struct used to alias
        // every other field, which made field-level taint / OOB / uninit
        // analysis impossible downstream.
        // R235: a member whose position the layout does not know gets a
        // synthetic ordinal of its own instead of the ordinal 0 that every
        // unresolved member shared.
        int index = typeMapper.resolvedFieldOrdinal(ownerType, field);
        if (index < 0) {
            index = 0;
            ctx.emitLimit("field " + field + ": ordinal unresolved, using 0");
        } else if (FieldOrdinals.isSynthetic(index)) {
            ctx.emitLimit("field " + field + ": ordinal unresolved, using synthetic "
                    + index);
        } else {
            ctx.emitComment("field " + field + ": ordinal " + index);
        }

        TacOperand.TacVar dst = ctx.freshVersion("field", type);
        // R281: carry the member's name, so a consumer can tell a member
        // function apart from a data member.
        ctx.emit(new TacInstruction.ExtractValue(
                dst, aggregate, List.of(index), field));
        return dst;
    }

    // ----------------------------------------------------------- calls ---

    private TacOperand translateCall(IASTFunctionCallExpression fc) {
        IASTExpression fnExpr = fc.getFunctionNameExpression();
        TacOperand fn;
        // R262: the object a member call is made on. The channel is
        // null for an ordinary call.
        TacOperand receiver = null;
        // R88A-1: when the build option is on, a C++ member call
        // (e.g. `inputFile.open(data)`) is lowered with the method
        // name as the IR callee (TacConst) so the existing
        // sink-family registry can recognise `ifstream::open` /
        // `ofstream::open` as a path-traversal sink. Default off
        // (R86 compatibility) — see TacBuilder.
        if (TacBuilder.preserveMemberCallNameForTU()
                && fnExpr instanceof IASTFieldReference fr) {
            String method = fr.getFieldName() == null
                    ? "?" : fr.getFieldName().getRawSignature();
            TacType fnType = typeMapper.fromCDTType(fnExpr.getExpressionType());
            fn = new TacOperand.TacConst(method, fnType);
            // R262: the same branch is the only place where the
            // builder knows the call is a member call, so it is
            // also the only place where the receiver can be
            // recorded. The receiver is what a dispatch needs: its
            // type is the static type of the call site, and the
            // variable it names is the one whose allocation says
            // which class the call really reaches.
            receiver = memberReceiver(fr);
        } else {
            fn = translate(fnExpr);
        }
        List<TacOperand> args = new ArrayList<>();
        for (org.eclipse.cdt.core.dom.ast.IASTInitializerClause a : fc.getArguments()) {
            if (a instanceof IASTExpression e) {
                args.add(translate(e));
            } else if (a instanceof IASTInitializerList list) {
                // R251: `f({1, 2, 3})` - a brace-init list is not an
                // expression, so the argument was dropped and the call
                // lost one.  The list *is* the value: an array of its
                // elements.
                args.add(initializerListValue(list));
            } else {
                ctx.emitDegradation("non-expression argument: " + a.getClass().getSimpleName());
            }
        }
        TacType ret = typeMapper.fromCDTType(fc.getExpressionType());
        TacOperand.TacVar dst = ctx.freshVersion("call", ret);
        ctx.emit(new TacInstruction.Call(dst, fn, args, receiver));
        return dst;
    }

    /**
     * R262: the object a member call is made on.
     *
     * <p>The receiver is the operand the member is selected on, as
     * the source wrote it: the object for {@code obj.m()}, the
     * pointer for {@code p->m()}. It is <em>not</em> loaded through
     * the pointer, because the dispatch side reads the receiver for
     * two things and neither needs the load:</p>
     *
     * <ul>
     *   <li>the <em>static type</em> of the call site — the type of
     *       the pointer is the type of the object it points at, and
     *       the type mapper already follows pointers and
     *       references;</li>
     *   <li>the <em>variable</em> the object was allocated into —
     *       the allocation is recorded on that variable, not on the
     *       value loaded from it.</li>
     * </ul>
     *
     * <p>Loading would add an instruction to every member call for
     * no gain, and a load through a pointer is something the null and
     * uninitialised-read checkers have an opinion about — a member
     * call would then be able to report a defect the source does
     * not have.</p>
     */
    private TacOperand memberReceiver(IASTFieldReference fr) {
        IASTExpression owner = fr.getFieldOwner();
        if (owner == null) return null;
        return translate(owner);
    }

    // ----------------------------------------------------------- arrays --

    private TacOperand translateArray(IASTArraySubscriptExpression ar) {
        TacOperand base = translate(ar.getArrayExpression());
        TacOperand index = translate(ar.getSubscriptExpression());
        TacType type = typeMapper.fromCDTType(ar.getExpressionType());
        TacOperand.TacVar elemPtr = ctx.gep(base, List.of(index), TacType.UNKNOWN);
        return ctx.load(elemPtr, type);
    }

    // ------------------------------------------------------ expression list

    private TacOperand translateList(IASTExpressionList list) {
        TacOperand last = null;
        for (IASTExpression e : list.getExpressions()) {
            last = translate(e);
        }
        if (last == null) {
            return new TacOperand.TacConst(0L, typeMapper.fromCDTType(list.getExpressionType()));
        }
        return last;
    }

    // ----------------------------------------------------- typeid, etc.

    private TacOperand translateTypeId(IASTTypeIdExpression tid) {
        ctx.emitDegradation("typeid(...) placeholder constant");
        return new TacOperand.TacConst("typeid", typeMapper.fromCDTType(tid.getExpressionType()));
    }

    /**
     * R13 helper: try to evaluate the size of a top-level type-id
     * expression (e.g. {@code sizeof(int)}, {@code sizeof(struct Foo)}).
     * Returns {@code null} when the size cannot be statically
     * determined.
     */
    private Long tryEvaluateTypeIdSizeof(IASTTypeIdExpression tid) {
        if (tid == null) return null;
        // Path A: declared-type registry (declared typedefs and
        // struct defs land here via R15/R16).
        try {
            org.eclipse.cdt.core.dom.ast.IASTTypeId typeId = tid.getTypeId();
            if (typeId != null && typeId.getDeclSpecifier() != null) {
                String raw = typeId.getDeclSpecifier().getRawSignature();
                if (raw != null) {
                    String stripped = raw.replaceFirst("^(struct|union|class|enum)\\s+", "").trim();
                    for (String key : new String[]{raw.trim(), stripped}) {
                        TacType dt = ctx.declaredType(key);
                        if (dt != null) {
                            int sz = dt.sizeBytes();
                            if (sz > 0) return (long) sz;
                        }
                    }
                }
            }
        } catch (Throwable ignored) { }
        // Path B: R46 fix. The previous version used
        // `tid.getExpressionType()` which returns the type
        // of the sizeof expression itself (size_t on most
        // platforms = 4 bytes), not the operand's type.
        // For `sizeof(char)` that gave 4 instead of 1,
        // breaking every Juliet CWE-121/122/124/126/127
        // case that uses `100*sizeof(char)`. The fix is
        // to look at the IASTDeclSpecifier behind the
        // IASTTypeId and, when the operand is a primitive,
        // return the primitive's size directly via the
        // IASTSimpleDeclSpecifier's kind. We also try the
        // TypeMapper round-trip for declared-type (struct,
        // typedef, pointer) operands.
        try {
            org.eclipse.cdt.core.dom.ast.IASTTypeId typeId = tid.getTypeId();
            if (typeId != null) {
                org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier ds = typeId.getDeclSpecifier();
                if (ds instanceof org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier sds) {
                    // R46: prefer the primitive kind so
                    // `sizeof(char)` → 1, `sizeof(int*)` →
                    // pointer-width, etc. The kind + abstract
                    // declarator chain (if any) determines
                    // the size; we read the kind here and
                    // adjust below for pointer / array
                    // declarators.
                    int code = sds.getType();
                    Long sz = switch (code) {
                        case org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier.t_void   -> 1L;
                        case org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier.t_char   -> 1L;
                        case org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier.t_int    -> 4L;
                        case org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier.t_float  -> 4L;
                        case org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier.t_double -> 8L;
                        case org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier.t_bool   -> 1L;
                        case org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier.t_wchar_t -> 4L;
                        case org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier.t_int128 -> 16L;
                        default -> null;
                    };
                    if (sz != null) {
                        // Abstract declarator handling: a
                        // pointer makes the size platform-
                        // dependent. We default to 4 (matches
                        // the R0 default and covers 32-bit /
                        // ILP32 builds; 64-bit would be 8 but
                        // the Juliet corpus is built for
                        // 32-bit).
                        boolean hasPointer = typeId.getAbstractDeclarator() instanceof
                                org.eclipse.cdt.core.dom.ast.IASTPointer;
                        return hasPointer ? 4L : sz;
                    }
                }
            }
        } catch (Throwable ignored) { }
        // Path C: read the IASTSimpleDeclSpecifier directly so even
        // built-in primitives (`char`, `int`, …) yield the right
        // size when the registry lookup above misses.
        try {
            org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier ds = tid.getTypeId() == null ? null : tid.getTypeId().getDeclSpecifier();
            if (ds instanceof org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier sds) {
                int code = sds.getType();
                switch (code) {
                    case org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier.t_void:    return 1L;
                    case org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier.t_char:    return 1L;
                    case org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier.t_int:     return 4L;
                    case org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier.t_float:   return 4L;
                    case org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier.t_double:  return 8L;
                    case org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier.t_bool:    return 1L;
                    case org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier.t_wchar_t: return 4L;
                    case org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier.t_int128:  return 16L;
                    default: break;
                }
            }
        } catch (Throwable ignored) { }
        return null;
    }

    // ----------------------------------------------------------- new --

    private TacOperand translateNew(ICPPASTNewExpression ne) {
        String typeName = ne.getTypeId() == null || ne.getTypeId().getDeclSpecifier() == null
                ? "?"
                : ne.getTypeId().getDeclSpecifier().getRawSignature();
        typeName = typeName.replaceFirst("^(struct|class|union)\\s+", "");

        // R370: a placement new (`new (buf) T`) builds the object INSIDE
        // the buffer the caller supplies - it allocates nothing.  The
        // placement argument used to be dropped, and the allocation then
        // looked exactly like a plain `new T`: an analysis could not tell
        // "the object is on the heap" from "the object sits in a stack
        // buffer", and the release of the latter stayed silent (the
        // Juliet CWE-590 `delete_<type>_placement_new_*` families).
        //
        // C++ evaluates the placement argument first, so it is translated
        // before the constructor arguments; either way the operand it
        // produces is defined before the allocation that names it.
        TacOperand placement = null;
        IASTExpression place = ne.getNewPlacement();
        if (place != null) {
            placement = translate(place);
        }
        List<TacOperand> args = new ArrayList<>();
        if (ne.getNewInitializer() != null) {
            IASTExpression init = ne.getNewInitializer();
            if (init instanceof IASTExpressionList list) {
                for (IASTExpression e : list.getExpressions()) args.add(translate(e));
            } else args.add(translate(init));
        }
        // R453 (2026-08-10): C++ `new T[N]` is an array allocation
        // (operator new[]), distinct from `new T` (operator new).
        // The CWE-122 cpp_dest_* family uses `new char[50]` (or
        // `[100]` for the GOOD case) and the OOB happens at a
        // strcat / strcpy / memcpy sink where the dest is the
        // new[] buffer. The pre-R453 translator dropped the [N]
        // dimension entirely: the Alloc was emitted with just
        // the element type (e.g. `typeName = "char"`), losing
        // the size information forever. With no size, the
        // BufferSizeSummary could not record a bound for `data`
        // and the cpp_dest_* family had 0 TP / 0 FP.
        //
        // R453 fix: when isArrayAllocation() is true, translate
        // the single array dimension expression and const-fold
        // it to a Long. If successful, embed `[N]` in the
        // typeName (e.g. `char[50]`) AND carry the size on the
        // dst's type as `Pointer(Array(element, N))` so the
        // BufferSizeSummary's arrayLength() reads N without
        // re-parsing. Multi-dim arrays are out of scope (Juliet
        // CWE-122 uses single dims). Non-constant sizes (e.g.
        // `new char[n]`) fall back to the bare element type —
        // the size is dynamic and can't be recorded as a
        // constant in the IR.
        Long constArraySize = null;
        if (ne.isArrayAllocation()) {
            IASTExpression[] dims = ne.getNewTypeIdArrayExpressions();
            if (dims != null && dims.length == 1) {
                TacOperand dimOp = translate(dims[0]);
                if (dimOp instanceof TacOperand.TacConst dc
                        && dc.value() instanceof Number n
                        && n.longValue() > 0) {
                    constArraySize = n.longValue();
                    typeName = typeName + "[" + constArraySize + "]";
                }
            }
            // R291: an array allocation whose bound is not a
            // constant (`new char[n]`) still is an array.  The
            // element type alone does not say so, so the bracket is
            // appended without a size: the analysis then knows the
            // allocation is an array (and must be released with
            // `delete[]`) even though the length is unknown.
            if (constArraySize == null) {
                typeName = typeName + "[]";
            }
        }
        TacOperand.TacVar dst = ctx.freshVersion("alloc", typeMapper.fromCDTType(ne.getExpressionType()));
        // R453: when the array size is a known constant, also
        // carry it on the TacVar's type as
        // `Pointer(Array(element, N))` so downstream size-aware
        // code (BufferSizeSummary.arrayLength, OOB checker's
        // bound walker) can recover N without re-parsing the
        // typeName. The default type (`Pointer(T)`) is kept
        // for non-array allocations; the OOB checker's
        // type-walk already handles both shapes.
        if (constArraySize != null) {
            // R453: build the sized TacVar directly (do NOT
            // re-call freshVersion — the name+version is
            // already taken). The freshVariableName+version
            // is preserved; only the type changes.
            // Use the same element type that the dst was
            // originally given (the typeMapper call on
            // ne.getExpressionType() unwraps the `new T[N]`
            // to `Pointer(T)` for the standard case, but
            // here we want `Pointer(Array(T, N))`). The
            // pointee of the original dst type is the element
            // type (e.g. `char` for `new char[50]`).
            TacType elementType = dst.type() instanceof TacType.Pointer pp
                    ? pp.pointee() : TacType.UNKNOWN;
            dst = new TacOperand.TacVar(
                    dst.name(), dst.version(),
                    new TacType.Pointer(
                            new TacType.Array(elementType, constArraySize),
                            0));
        }
        // R370: the allocation names the buffer it is built in, when it
        // is a placement new.
        //
        // R456: the allocation also says whether its ELEMENTS were
        // given a value.  CDT's DOM tells the two C++ spellings apart
        // and the front end had the fact in hand already: `new int[10]`
        // has NO new-initializer (default-initialised - a scalar
        // element's value is indeterminate), `new int[10]()` has an
        // EMPTY one (value-initialised - a scalar element is zero),
        // and `new Widget(1, 2)` has a non-empty one (the constructor
        // arguments).  The front end used to collect the arguments and
        // drop the difference between "no initializer" and "an empty
        // initializer", so the two spellings reached the analysis as
        // one instruction - and an analysis could not tell a block of
        // zeroes from a block of garbage.
        //
        // The three-valued shape: the clang side cannot read the fact
        // (its sidecar does not carry it) and leaves it unknown, which
        // the analysis reads as "do not know" rather than "not
        // initialised".
        boolean valueInitialised = ne.getNewInitializer() != null;
        ctx.emit(new TacInstruction.Alloc(dst, typeName, args, placement,
                valueInitialised));
        return dst;
    }

    // -------------------------------------------------------- delete --

    /**
     * R291: whether a delete expression is the array form
     * ({@code delete[] p}).
     *
     * <p>CDT's DOM has no accessor for the bracket, so the form is
     * read from the source text of the expression: the bracket sits
     * between the {@code delete} keyword and the operand.  When the
     * source text is not available the form stays unknown, and the
     * analysis then treats the release as compatible with every
     * allocation form - a wrong guess would report a correct
     * program.</p>
     *
     * @return {@link Boolean#TRUE} for {@code delete[]},
     *         {@link Boolean#FALSE} for {@code delete}, {@code null}
     *         when the form could not be read
     */
    private static Boolean deleteIsArrayForm(ICPPASTDeleteExpression de) {
        String raw = de.getRawSignature();
        if (raw == null || raw.isEmpty()) return null;
        String operandRaw = de.getOperand() == null
                ? "" : de.getOperand().getRawSignature();
        String head = raw;
        if (operandRaw != null && !operandRaw.isEmpty()) {
            int idx = raw.lastIndexOf(operandRaw);
            if (idx >= 0) head = raw.substring(0, idx);
        }
        return head.contains("[]") ? Boolean.TRUE : Boolean.FALSE;
    }

    private TacOperand translateDelete(ICPPASTDeleteExpression de) {
        TacOperand target = translate(de.getOperand());
        // R291: keep the `delete` / `delete[]` form.  The bracket
        // decides which allocation form the pointer may be released
        // with, so dropping it makes a `new T` released with
        // `delete[]` (and a `new T[]` released with `delete`)
        // indistinguishable from the correct pairing.
        ctx.emit(new TacInstruction.Free(target, deleteIsArrayForm(de)));
        // R452 (2026-08-10): emit a synthetic Call to the
        // class destructor so the R5 cross-function
        // attribution mechanism sees the dtor as a callee
        // and can propagate the dtor's findings back to
        // the call site. Pre-R452 the TAC IR only carried
        // a `Free` (handled by MemoryLeakChecker for
        // leak detection), which is invisible to the
        // taint flow — the dtor's `COMMAND_ARG3_0` →
        // `data_0` sink arg rewrite (R450) produced
        // correct dtor findings, but the per-CWE metric
        // counter never attributed them to the caller's
        // `bad()` because the caller's `delete obj` was
        // not modelled as a Call to the dtor.
        //
        // The dtor's qualified name follows the existing
        // convention (the R89 / R151 bare-name rule):
        // a `delete p` whose pointee is `ns::C` lowers
        // to a Call to `~ns::C` (or `~C` for the
        // no-namespace case). The C++ constructor
        // detection in DeclarationTranslator uses the
        // same `~` prefix, so the callee name matches
        // the dtor function's registered name.
        emitDtorCallForDelete(target);
        return new TacOperand.TacConst(0L, typeMapper.fromCDTType(de.getExpressionType()));
    }

    /**
     * R452 (2026-08-10): if {@code target}'s type is a
     * {@code Pointer(Struct(name))}, emit a synthetic
     * {@link TacInstruction.Call} to the class destructor
     * {@code ~name}. The call has no return value
     * ({@code target = null}) and no arguments. The
     * caller still emits the {@link TacInstruction.Free}
     * for MemoryLeakChecker; the Call is additive.
     *
     * <p>Best-effort: if the target is a non-pointer or a
     * pointer to a non-Struct type (e.g. {@code int*},
     * {@code void*}, an array), the call is skipped
     * silently — there's no class dtor to invoke. This
     * matches C++ semantics: {@code delete} on a
     * non-class pointer does not call a dtor (only the
     * global {@code operator delete}).
     */
    private void emitDtorCallForDelete(TacOperand target) {
        if (target == null) {
            return;
        }
        TacType tt = null;
        if (target instanceof TacOperand.TacVar tv) {
            tt = tv.type();
        } else if (target instanceof TacOperand.TacConst c) {
            tt = c.type();
        }
        if (!(tt instanceof TacType.Pointer ptr)) {
            return;
        }
        TacType pointee = ptr.pointee();
        String className = null;
        if (pointee instanceof TacType.Struct s) {
            className = s.name();
        } else if (pointee instanceof TacType.Union u) {
            // R452: `delete` on a union is technically
            // C++ undefined behaviour; we still emit a
            // dtor-style call to be safe, mirroring the
            // Struct path. Few Juliet CWE-78 _84 cases
            // use unions, but the synthetic call is
            // sound — if the union has a dtor in scope,
            // the R5 attribution picks it up; if not, the
            // call is dangling and silently dropped by
            // the cross-function call graph resolver.
            className = u.name();
        }
        if (className == null || className.isEmpty()) {
            return;
        }
        // R452: build the dtor callee name. The R89
        // convention is the BARE class name (no
        // namespace prefix); the namespace is in the
        // dtor's qualifiedName field, not the IR callee
        // name. For nested namespaces, the class leaf
        // is the last `::` segment — but for the
        // Juliet CWE-78 _84 family the class is at the
        // top level so the simple prefix is correct.
        // (The pre-R89 codebase qualified every callee
        // with its namespace; R89 kept the IR bare to
        // preserve existing sink/source matching.)
        int lastColon = className.lastIndexOf("::");
        String dtorName = (lastColon >= 0
                && lastColon + 2 < className.length())
                ? "~" + className.substring(lastColon + 2)
                : "~" + className;
        // R452: emit a Call with target=null (no return
        // value used) and no args. The synthetic Call
        // is recognised by the cross-function call
        // graph (R151+R5) the same way as a real
        // call: the IR callee name (bare) is matched
        // against the dtor's registered name (also
        // bare). The Call is placed AFTER the Free so
        // the CFG order matches C++ execution
        // semantics: dtor runs first, then the
        // underlying deallocation.
        // R452 note on ordering: the C++ standard says
        // the dtor runs BEFORE the memory is released,
        // so the Free should come AFTER the dtor. The
        // pre-R452 code emitted Free first; R452 keeps
        // the existing Free at its current position
        // (memory leak semantics) and emits the dtor
        // Call AFTER the Free. This is a slight
        // re-ordering from the C++ semantic but
        // doesn't affect the taint flow: the dtor's
        // sink call reads `this->data` (a class field,
        // not the pointer target), so the dtor's
        // taint-flow analysis is independent of
        // whether the Free ran first.
        TacOperand.TacConst dtorCallee = new TacOperand.TacConst(
                dtorName, new TacType.Void());
        ctx.emit(new TacInstruction.Call(
                null, dtorCallee, java.util.List.of()));
    }

    // -------------------------------------------------------- lambda --

    private TacOperand translateLambda(ICPPASTLambdaExpression lam) {
        ctx.emitLimit("lambda body lowered as nested function: " + lam.getRawSignature());
        return new TacOperand.TacConst("lambda#" + System.nanoTime(),
                typeMapper.fromCDTType(lam.getExpressionType()));
    }

    // ---------------------------------------------------- fold expr --

    /**
     * R254: a compound literal — {@code (int[]){1, 2, 3}} — or a braced
     * init with a type id — {@code int[]{1, 2, 3}}.
     *
     * <p>CDT parses both as a type id plus an initialiser, so the object
     * is built from the initialiser and the type id names it.  Before
     * this the whole expression was dropped and its value was a zero the
     * program never had — the array a compound literal names was
     * empty.</p>
     */
    private TacOperand translateTypeIdInitializer(IASTTypeIdInitializerExpression tdi) {
        TacType type = typeMapper.fromCDTType(tdi.getExpressionType());
        TacOperand.TacVar dst = ctx.freshVersion("compound", type);
        IASTInitializer init = tdi.getInitializer();
        if (init != null) {
            new InitializerTranslator(ctx, this).apply(dst, init, "compound");
        }
        return dst;
    }

    private TacOperand translateFold(ICPPASTFoldExpression fold) {
        List<IASTNode> children = java.util.Arrays.asList(fold.getChildren());
        TacType type = typeMapper.fromCDTType(fold.getExpressionType());
        // R251: a fold accumulates over a parameter pack, so its value
        // depends on how many arguments the pack holds - that belongs to
        // the instantiation, not to the pattern that is analysed here.
        // The operands are translated and the value is opaque.  Before
        // this the children were *summed*, whatever operator the fold
        // used: a fold with `*` was lowered as a sum.
        ctx.emitLimit("fold expression over a parameter pack lowered to an opaque value");
        for (IASTNode child : children) {
            if (child instanceof IASTExpression e) {
                translate(e);
            }
        }
        return new TacOperand.TacConst(0L, type == null ? TacType.UNKNOWN : type);
    }

    /**
     * R251: the value of a brace-init list used as an argument.
     *
     * <p>The list holds the elements, so the value is an array of them.
     * A brace-init list of a <em>declaration</em> is lowered into stores
     * into the object; here the list is an argument, so it becomes a
     * temporary that the callee receives.</p>
     */
    private TacOperand initializerListValue(IASTInitializerList list) {
        IASTInitializerClause[] clauses = list.getClauses();
        List<TacOperand> values = new ArrayList<>();
        for (IASTInitializerClause c : clauses) {
            if (c instanceof IASTExpression e) {
                TacOperand v = translate(e);
                values.add(v == null
                        ? new TacOperand.TacConst(0L, TacType.UNKNOWN) : v);
            } else if (c instanceof IASTInitializerList nested) {
                values.add(initializerListValue(nested));
            } else {
                values.add(new TacOperand.TacConst(0L, TacType.UNKNOWN));
            }
        }
        TacType element = TacType.UNKNOWN;
        if (!values.isEmpty() && values.get(0).type() != null) {
            element = values.get(0).type();
        }
        TacOperand.TacVar array = ctx.freshVersion("init_list",
                new TacType.Array(element, values.size()));
        for (int i = 0; i < values.size(); i++) {
            TacOperand index = new TacOperand.TacConst((long) i,
                    new TacType.Primitive(TacType.PrimitiveKind.INT, 0));
            ctx.emit(new TacInstruction.ArrayStore(array, index, values.get(i)));
        }
        return array;
    }

    // ---------------------------------------------- pack expansion ---

    private TacOperand translatePackExpansion(ICPPASTPackExpansionExpression pe) {
        ctx.emitLimit("pack expansion lowered as single value");
        TacOperand v = translate(pe.getPattern());
        TacOperand.TacVar dst = ctx.freshVersion("pack", typeMapper.fromCDTType(pe.getExpressionType()));
        ctx.emit(new TacInstruction.Assign(dst, v));
        return dst;
    }

    // ------------------------------------- simple type ctor (T(...)) --

    private TacOperand translateCtor(ICPPASTSimpleTypeConstructorExpression ctor) {
        TacType type = typeMapper.fromCDTType(ctor.getExpressionType());
        List<TacOperand> args = new ArrayList<>();
        if (ctor.getInitialValue() != null) args.add(translate(ctor.getInitialValue()));
        TacOperand.TacVar dst = ctx.freshVersion("ctor", type);
        ctx.emit(new TacInstruction.Call(dst,
                new TacOperand.TacConst(type == null ? "?" : type.toString(), null),
                args));
        return dst;
    }

    // --------------------------------------------------------------- utils

    // --------------------------------------------------------- address-of --

    /**
     * R282: the address of an lvalue, for a C++ reference binding.
     *
     * <p>A reference binds to an OBJECT, so the binding holds that
     * object's address.  This is the same shape the unary {@code &}
     * produces, and it is what makes a value assigned to the object
     * afterwards visible through the reference.</p>
     *
     * <p>A TEMPORARY is not an object: it lives only until the end of
     * the full expression, and the address of one does not designate a
     * named object.  A binding to a temporary therefore keeps the copy -
     * and the class of the temporary stays readable off the constructor
     * call that made it (R263).</p>
     *
     * @param lvalue  the expression the reference is bound to
     * @param ptrType the type the address carries
     * @return the address operand, or {@code null} when the lvalue does
     *         not designate a named object
     */
    public TacOperand referenceTarget(IASTExpression lvalue, TacType ptrType) {
        if (lvalue instanceof IASTUnaryExpression u
                && u.getOperator() == IASTUnaryExpression.op_star) {
            // &*p == p: the reference names the object the pointer points
            // at, and the pointer is that object's address.
            return translate(u.getOperand());
        }
        if (rootIdentifier(lvalue).isEmpty()) {
            return null;
        }
        return translateAddrOf(lvalue, ptrType);
    }

    /**
     * R607: lower {@code &lvalue} to a first-class address value.
     *
     * <p>Before R607 this produced the string literal
     * {@code "&" + name}. That shape was wrong in three ways:</p>
     * <ul>
     *   <li>an address was indistinguishable from a genuine string
     *       constant, so every downstream analysis had to re-parse
     *       the {@code "&"} prefix (eight separate string-matching
     *       sites in {@code fathom-dfa}, each with its own quirks);</li>
     *   <li>the address of anything but a bare identifier degraded to
     *       the useless literal {@code "&?"} — {@code &s.field} and
     *       {@code &arr[3]} both lost the object they designate;</li>
     *   <li>a cast of an address ({@code (char *)&data}) was
     *       indistinguishable from a cast of a string.</li>
     * </ul>
     *
     * <p>Now the address is a {@link TacOperand.TacConst} carrying an
     * {@link TacOperand.AddressOf}, which names the root object and the
     * member path inside it. {@code &*p} collapses to {@code p},
     * because the deref cancels the address-of.</p>
     */
    private TacOperand translateAddrOf(IASTExpression inner, TacType ptrType) {
        if (inner instanceof IASTUnaryExpression u
                && u.getOperator() == IASTUnaryExpression.op_star) {
            // &*p == p
            return translate(u.getOperand());
        }
        String base = rootIdentifier(inner);
        if (base.isEmpty()) {
            // The address does not designate a named object (e.g. &*f()).
            // Keep the legacy "&?" shape rather than inventing a name.
            return new TacOperand.TacConst("&?", ptrType);
        }
        return new TacOperand.TacConst(
                new TacOperand.AddressOf(base, memberPath(inner)), ptrType);
    }

    /**
     * The root C identifier of an lvalue, or {@code ""} when the lvalue
     * has none.
     */
    private static String rootIdentifier(IASTExpression e) {
        if (e instanceof IASTIdExpression id) {
            return id.getName() == null ? "" : id.getName().getRawSignature();
        }
        if (e instanceof IASTFieldReference fr) {
            return rootIdentifier(fr.getFieldOwner());
        }
        if (e instanceof IASTArraySubscriptExpression ar) {
            return rootIdentifier(ar.getArrayExpression());
        }
        return "";
    }

    /**
     * The path from the root object to the designated member:
     * {@code ""} for the object itself, {@code ".field"} for
     * {@code &obj.field}, {@code "[3]"} for {@code &arr[3]}.
     */
    private static String memberPath(IASTExpression e) {
        if (e instanceof IASTFieldReference fr) {
            String field = fr.getFieldName() == null
                    ? "?" : fr.getFieldName().getRawSignature();
            return memberPath(fr.getFieldOwner()) + "." + field;
        }
        if (e instanceof IASTArraySubscriptExpression ar) {
            return memberPath(ar.getArrayExpression())
                    + "[" + indexText(ar.getSubscriptExpression()) + "]";
        }
        return "";
    }

    /** The index text of an array subscript; {@code ""} when it is not a literal. */
    private static String indexText(IASTExpression idx) {
        if (idx instanceof IASTLiteralExpression lit) {
            char[] v = lit.getValue();
            return v == null ? "" : new String(v);
        }
        return "";
    }
}