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

import org.eclipse.cdt.core.dom.ast.IASTArrayDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTArrayModifier;
import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTTypeId;
import org.eclipse.cdt.core.dom.ast.IASTTypeIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFieldDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTPointer;
import org.eclipse.cdt.core.dom.ast.IASTPointerOperator;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTPointerToMember;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTReferenceOperator;

import java.util.List;

import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * Translates {@link IASTDeclarator} subclasses into a typed variable slot
 * and identifies the variable's source-level name.
 *
 * <p>Called by {@link DeclarationTranslator}.</p>
 */
public final class DeclaratorTranslator {

    private final TacBuilderContext ctx;

    public DeclaratorTranslator(TacBuilderContext ctx) { this.ctx = ctx; }

    /** Return the source-level name of the variable declared by {@code d}. */
    public String name(IASTDeclarator d) {
        if (d == null || d.getName() == null) return "?";
        String sig = d.getName().getRawSignature();
        if (sig == null || sig.isEmpty()) return "?";
        return sig;
    }

    /**
     * R276: the name of the variable a declarator declares, looking at
     * the whole declarator chain.
     *
     * <p>For a pointer-to-function declarator the name does not sit on
     * the declarator itself but on the nested one: {@code void (*fp)(char
     * *)} arrives as a function declarator with an empty name whose
     * nested declarator carries the {@code *} and the name {@code fp}.
     * Looking only at the outer declarator loses the name, and then the
     * parameter list says {@code ?} while the body says {@code fp} - so
     * the two never meet, and the analysis cannot tell that the
     * function pointer the body calls through is the parameter the
     * caller filled in.</p>
     *
     * @return the name, or {@code null} when the declarator names no
     *         variable
     */
    public static String declaratorName(IASTDeclarator d) {
        IASTDeclarator cur = d;
        for (int depth = 0; cur != null && depth < 8; depth++) {
            IASTName n = cur.getName();
            if (n != null) {
                String sig = n.getRawSignature();
                if (sig != null && !sig.isEmpty()) return sig;
            }
            cur = cur.getNestedDeclarator();
        }
        return null;
    }

    /** Wrap {@code base} in any pointer/reference operators on {@code d}. */
    public TacType wrapType(IASTDeclarator d, TacType base) {
        if (d == null || base == null) return base;
        TacType t = base;

        // R5.E.6 / R6 fix-up: if this declarator's nested child is a
        // function declarator, this is a pointer-to-function variable
        // like `void (*funcPtr)(int*)`. Wrap base in TacType.Function
        // BEFORE applying the outer pointer so the final type is
        // `Pointer(Function(...))` rather than `Function(Pointer(...))`.
        // Without this gate, wrapping function declarations and
        // parameters (`int x` in `void foo(int x)`) would corrupt
        // their types.
        IASTDeclarator nested = d.getNestedDeclarator();
        if (nested instanceof IASTStandardFunctionDeclarator
                || nested instanceof IASTFunctionDeclarator) {
            List<TacType> paramTypes = extractParamTypes(nested);
            t = new TacType.Function(t, paramTypes);
        } else if (d instanceof IASTFunctionDeclarator
                && nested != null
                && nested.getPointerOperators().length > 0) {
            // R276: `void (*fp)(char *)` arrives the other way round -
            // the function declarator is the outer node and the pointer
            // belongs to the nested one.  The pointer applies to the
            // function type, so the result is Pointer(Function(...))
            // and not the bare decl-spec type.  Before R276 the
            // parameter was typed `void`, which said nothing about the
            // pointer the body calls through.
            List<TacType> paramTypes = extractParamTypes(d);
            t = new TacType.Function(t, paramTypes);
            for (IASTPointerOperator op : nested.getPointerOperators()) {
                if (op instanceof IASTPointer) {
                    t = new TacType.Pointer(t);
                } else if (op instanceof ICPPASTReferenceOperator) {
                    t = new TacType.Reference(t);
                } else {
                    ctx.emitDegradation("unknown pointer-operator: "
                            + op.getClass().getSimpleName());
                }
            }
        }

        for (IASTPointerOperator op : d.getPointerOperators()) {
            if (op instanceof IASTPointer p) {
                t = new TacType.Pointer(t);
            } else if (op instanceof ICPPASTReferenceOperator) {
                t = new TacType.Reference(t);
            } else if (op instanceof ICPPASTPointerToMember) {
                ctx.emitDegradation("pointer-to-member owner type not resolved");
                t = new TacType.MemberPointer(TacType.UNKNOWN, t);
            } else {
                ctx.emitDegradation("unknown pointer-operator: " + op.getClass().getSimpleName());
            }
        }
        if (d instanceof IASTArrayDeclarator ad) {
            // R276: a multi-dimensional declarator carries one array
            // modifier per dimension, in source order.  `char slot[4][64]`
            // is an array of four arrays of 64 chars, so its type is
            // Array(Array(char, 64), 4) - the FIRST modifier is the
            // outer dimension and the type is built from the last
            // modifier inwards.
            //
            // Before R276 only the first modifier was read and only one
            // array wrapper was applied, so a two-dimensional array came
            // out as `char[4]`: the inner dimension was gone, the
            // element type of a row was wrong and the out-of-bounds
            // checker saw a buffer four times too small.
            IASTArrayModifier[] mods = ad.getArrayModifiers();
            if (mods.length == 0) {
                t = new TacType.Array(t, 0);
            } else {
                for (int i = mods.length - 1; i >= 0; i--) {
                    t = new TacType.Array(t, extractArrayLength(mods[i]));
                }
            }
        }
        if (d instanceof IASTStandardFunctionDeclarator || d instanceof IASTFunctionDeclarator) {
            // Function-typed declarator: caller uses this for parameters; for
            // a bare pointer-to-function variable, wrap in TacType.Function.
            //
            // R5.E.6 / R6: a naive `t = new TacType.Function(t, ...)` here
            // breaks function-PARAMETER type inference (`int x` would get
            // wrapped as `Function(int)`). The correct fix requires
            // distinguishing "nested in pointer declarator" from "top-level
            // function declarator" via getNestedDeclarator() — deferred
            // until we add a dedicated `void (*fp)(int*) = badSink` test.
            ctx.emitComment("function-typed declarator: " + name(d));
        }
        if (d instanceof IASTFieldDeclarator fd) {
            ctx.emitComment("field declarator: " + name(fd));
        }
        return t;
    }

    /** True if the declarator is an array. */
    public boolean isArray(IASTDeclarator d) { return d instanceof IASTArrayDeclarator; }

    /**
     * Extract the array length from {@code ad}. Tries the constant
     * expression's raw signature first, then falls back to
     * walking the expression to find a numeric literal. Returns
     * 0 if the length cannot be determined.
     *
     * <p>R41.1: extended to evaluate the constant integer
     * arithmetic expressions that show up in Juliet's
     * CWE-121/122/193/805 families. The previous version only
     * handled the bare-literal / unary-minus shapes and silently
     * returned 0 for {@code char buf[10+1]} / {@code int arr[100-1]}
     * / {@code wchar_t data[100*sizeof(wchar_t)]} /
     * {@code char dst[5<<1]}, which made the OOB checker see a
     * 0-length array and over-report every strcpy/memcpy into
     * the buffer as an overflow. The fold is exact and bounded:
     * we only fold when BOTH sides resolve to a non-negative
     * integer literal that fits in 31 bits; if either side is
     * symbolic (e.g. {@code sizeof(x)} where x is opaque, or a
     * non-constant id) we return 0 (the previous behaviour) so
     * the caller falls back to the size-bytes or the per-var
     * type fallback.</p>
     */
    private static int extractArrayLength(IASTArrayDeclarator ad) {
        IASTArrayModifier[] mods = ad.getArrayModifiers();
        if (mods.length == 0) return 0;
        return extractArrayLength(mods[0]);
    }

    /**
     * R276: the length of ONE array dimension.
     *
     * <p>Split out of {@link #extractArrayLength(IASTArrayDeclarator)}
     * because a multi-dimensional declarator carries one modifier per
     * dimension and each of them has to be read on its own.</p>
     */
    private static int extractArrayLength(IASTArrayModifier mod) {
        if (mod == null) return 0;
        IASTExpression expr = mod.getConstantExpression();
        if (expr == null) {
            // Some CDT nodes expose the size only via raw signature
            String s = mod.getRawSignature();
            try { return Integer.parseInt(s.trim()); } catch (NumberFormatException ignored) { }
            return 0;
        }
        // Literal integer.
        if (expr instanceof IASTLiteralExpression le
                && le.getKind() == IASTLiteralExpression.lk_integer_constant) {
            char[] v = le.getValue();
            try { return Integer.parseInt(new String(v)); } catch (NumberFormatException ignored) { }
        }
        // Char literal.
        if (expr instanceof IASTLiteralExpression le
                && le.getKind() == IASTLiteralExpression.lk_char_constant) {
            char[] v = le.getValue();
            if (v != null && v.length >= 3 && v[0] == '\'' && v[v.length - 1] == '\'') {
                return v[1];   // crude but works for 'A' style
            }
        }
        // Unary minus on a literal: [-N]
        if (expr instanceof IASTUnaryExpression ue
                && ue.getOperand() instanceof IASTLiteralExpression inner) {
            int v = literalValue(inner);
            if (ue.getOperator() == IASTUnaryExpression.op_minus) v = -v;
            return v;
        }
        // R41.1: constant integer arithmetic. Walk the AST
        // recursively; only fold when both sides are non-negative
        // integer literals that fit in 31 bits. We deliberately
        // do NOT evaluate sizeof() here (the operand is a
        // type/expr, not a numeric literal; the v1 translator
        // doesn't expose the size), nor do we evaluate
        // identifier references (e.g. `buf[LEN]` where LEN is a
        // macro defined elsewhere) — those would need a
        // preprocessor-aware pass and are out of scope for the
        // single-file constant fold.
        Long folded = foldConstInt(expr);
        if (folded != null && folded > 0 && folded <= Integer.MAX_VALUE) {
            return folded.intValue();
        }
        // Fall back to raw signature.
        String s = expr.getRawSignature();
        try { return Integer.parseInt(s.trim()); } catch (NumberFormatException ignored) { }
        return 0;
    }

    /**
     * R41.1: best-effort constant-integer fold for array-size
     * expressions. Recognises:
     * <ul>
     *   <li>{@code int_literal} → value (positive only;
     *       negative literals come through as a unary minus
     *       with a positive operand, so a negative here
     *       returns null and the caller bails).</li>
     *   <li>{@code -int_literal} → -value, but only when the
     *       resulting length is &gt; 0. CDT lowers
     *       {@code [-5]} to a unary minus, so a size of
     *       {@code [-1]} would surface as -1 here; we treat
     *       any non-positive result as "not a valid length"
     *       and return null.</li>
     *   <li>{@code K1 OP K2} → fold the four arithmetic ops
     *       (PLUS, MINUS, MULT, DIV) plus the bit ops (SHL,
     *       SHR, BITAND, BITOR, BITXOR) which occasionally
     *       appear in Juliet's CWE-805 family as
     *       {@code [5<<1]}. The fold is bounded: any
     *       overflow is treated as "not constant" and the
     *       caller bails.</li>
     * </ul>
     * Returns null for anything that doesn't fit the above
     * shapes (symbolic identifiers, sizeof() of a non-literal
     * type, function calls, ternary expressions, casts, etc.).
     */
    private static Long foldConstInt(IASTExpression expr) {
        if (expr == null) return null;
        if (expr instanceof IASTLiteralExpression le) {
            if (le.getKind() == IASTLiteralExpression.lk_integer_constant) {
                char[] v = le.getValue();
                if (v == null) return null;
                try {
                    long parsed = Long.parseLong(new String(v).trim());
                    return parsed >= 0 ? parsed : null;
                } catch (NumberFormatException e) {
                    return null;
                }
            }
            return null;
        }
        if (expr instanceof IASTUnaryExpression ue
                && ue.getOperator() == IASTUnaryExpression.op_minus) {
            Long inner = foldConstInt(ue.getOperand());
            if (inner == null) return null;
            long v = -inner;
            return v > 0 ? v : null;
        }
        if (expr instanceof IASTBinaryExpression be) {
            Long l = foldConstInt(be.getOperand1());
            Long r = foldConstInt(be.getOperand2());
            if (l == null || r == null) return null;
            int op = be.getOperator();
            try {
                long folded = switch (op) {
                    case IASTBinaryExpression.op_plus  -> Math.addExact(l, r);
                    case IASTBinaryExpression.op_minus -> Math.subtractExact(l, r);
                    case IASTBinaryExpression.op_multiply -> Math.multiplyExact(l, r);
                    case IASTBinaryExpression.op_divide -> r == 0 ? Long.MIN_VALUE : l / r;
                    case IASTBinaryExpression.op_modulo -> r == 0 ? Long.MIN_VALUE : l % r;
                    case IASTBinaryExpression.op_shiftLeft  -> r >= 64 ? Long.MIN_VALUE : l << r;
                    case IASTBinaryExpression.op_shiftRight -> r >= 64 ? Long.MIN_VALUE : l >>> r;
                    case IASTBinaryExpression.op_binaryAnd -> l & r;
                    case IASTBinaryExpression.op_binaryOr  -> l | r;
                    case IASTBinaryExpression.op_binaryXor -> l ^ r;
                    default -> Long.MIN_VALUE;
                };
                if (folded == Long.MIN_VALUE) return null;
                return folded > 0 ? folded : null;
            } catch (ArithmeticException e) {
                return null;
            }
        }
        // R42: handle `sizeof(<type>)` in array-size expressions.
        // CDT parses top-level `sizeof(int)` / `sizeof(struct Foo)`
        // as IASTTypeIdExpression (no UnaryExpression wrapper).
        // The ExpressionTranslator already does the same fold via
        // tryEvaluateTypeIdSizeof; here we duplicate the lookup
        // against a fresh TypeMapper so the array-length fold stays
        // self-contained and works even when DeclaratorTranslator is
        // invoked outside a full ExpressionTranslator context.
        if (expr instanceof IASTTypeIdExpression tid
                && tid.getOperator() == IASTTypeIdExpression.op_sizeof) {
            return tryEvaluateTypeIdSizeof(tid);
        }
        // R42: handle `sizeof(<var>)` where the operand is an
        // IASTIdExpression of a known type. CDT parses
        // `sizeof(data)` as IASTUnaryExpression(op_sizeof,
        // IASTIdExpression(data)). The unary's
        // getExpressionType() returns the *result* type of
        // sizeof (size_t / unsigned long), not the operand's
        // type, so we have to recurse into the operand and
        // ask it for its own type. The AST dump test
        // (ArraySizeAstDumpTest#dumpMacroSizeofExpr) shows
        // `CPPASTIdExpression  sig=data  type=int` for the
        // innermost node, so calling getExpressionType()
        // on the operand yields `int` which maps to 4 via
        // primitiveTypeSize.
        if (expr instanceof IASTUnaryExpression ue
                && ue.getOperator() == IASTUnaryExpression.op_sizeof) {
            IASTExpression inner = ue.getOperand();
            if (inner == null) return null;
            // Path A: the inner is a type-id (sizeof(int) wrapped
            // in a unary for some CDT versions). Re-use the
            // type-id path.
            if (inner instanceof IASTTypeIdExpression tid) {
                return tryEvaluateTypeIdSizeof(tid);
            }
            // Path B: the inner is an id-expression of a known
            // type. Map the IType to a byte size. We use a
            // fresh TypeMapper so the fold doesn't depend on
            // the enclosing builder's state.
            try {
                org.eclipse.cdt.core.dom.ast.IType opType = inner.getExpressionType();
                if (opType != null) {
                    io.github.maijunsec.fathom.tac.ir.TypeMapper tm = new io.github.maijunsec.fathom.tac.ir.TypeMapper();
                    io.github.maijunsec.fathom.tac.ir.TacType tacType = tm.fromCDTType(opType);
                    if (tacType != null) {
                        int sz = tacType.sizeBytes();
                        if (sz > 0) return (long) sz;
                    }
                }
            } catch (Throwable ignored) { }
            // Path C: fall back to the raw signature of the
            // inner expression (handles `sizeof(char)` style
            // when the type isn't resolved yet).
            if (inner instanceof IASTIdExpression id) {
                String sig = id.getName().getRawSignature();
                // The signature may be a typedef name; without
                // a type-system round-trip we can't resolve it.
                // Return null so the caller falls back to
                // raw-signature parsing, which will also fail
                // for the same reason.
                return null;
            }
            return null;
        }
        return null;
    }

    /**
     * R42: resolve a {@code sizeof(<type-id>)} expression to a
     * concrete byte count. Returns null when the operand's size
     * is not statically determinable (e.g. a forward-declared
     * struct, a function type, an opaque pointer to an
     * undefined type). Recognises:
     * <ul>
     *   <li>The full TypeMapper fold (struct/typedef/primitive
     *       sizes via the CDT type system).</li>
     *   <li>Hard-coded fallback for the C primitive types whose
     *       size is fixed by the language
     *       ({@code char}=1, {@code short}=2, {@code int}=4,
     *       {@code long}=4 on ILP32 / 8 on LP64, etc.) so the
     *       Juliet corpus's {@code char buf[10*sizeof(char)]}
     *       and {@code int arr[5*sizeof(int)]} patterns fold
     *       without a full type-mapper round-trip.</li>
     * </ul>
     */
    private static Long tryEvaluateTypeIdSizeof(IASTTypeIdExpression tid) {
        if (tid == null) return null;
        // Path A: TypeMapper round-trip (struct sizes, typedef
        // sizes, declared-type lookup). The TypeMapper needs the
        // current TranslationUnit which the DeclaratorTranslator
        // doesn't track; a full round-trip would require plumbing
        // the TU through ctx. We do a best-effort: check the
        // binding first.
        try {
            IASTTypeId typeId = tid.getTypeId();
            if (typeId != null) {
                // Hard-coded fallback for C primitive types.
                // We look at the raw signature of the decl-spec
                // and map known C type names to fixed sizes.
                org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier ds = typeId.getDeclSpecifier();
                if (ds != null) {
                    String sig = new String(ds.getRawSignature()).trim();
                    Long sz = primitiveTypeSize(sig);
                    if (sz != null) return sz;
                }
            }
        } catch (Throwable ignored) { }
        return null;
    }

    private static Long primitiveTypeSize(String sig) {
        // Strip any leading `unsigned` / `signed` / `struct` /
        // `enum` / `class` and trailing `*` (we don't expect
        // pointer types here but be defensive).
        String s = sig;
        // Drop trailing pointer operators (rare in sizeof operand
        // but harmless).
        int star = s.indexOf('*');
        if (star >= 0) s = s.substring(0, star);
        s = s.trim();
        if (s.startsWith("unsigned ")) s = s.substring("unsigned ".length()).trim();
        else if (s.startsWith("signed "))   s = s.substring("signed ".length()).trim();
        if (s.startsWith("struct ") || s.startsWith("class ") || s.startsWith("enum ")) {
            return null; // forward-declared size; defer to typeMapper
        }
        return switch (s) {
            case "char"  -> 1L;
            case "short", "short int"  -> 2L;
            case "int"   -> 4L;
            case "long"  -> 4L;       // ILP32 / LP64 is 4 for 32-bit, 8 for 64-bit.
                                     // We pick 4 (most common) because the
                                     // Juliet corpus is built for 32-bit;
                                     // 64-bit would need a build-time
                                     // configure-time query.
            case "long long", "long long int" -> 8L;
            case "float" -> 4L;
            case "double" -> 8L;
            case "long double" -> 16L;
            case "wchar_t" -> 4L;     // 4 on Linux/ILP32, 2 on Windows; pick 4
            case "void" -> 1L;        // sizeof(void) is 0 in C23 but earlier
                                     // compilers report 1; we pick 1 to keep
                                     // the array non-empty.
            default -> null;
        };
    }

    /**
     * R276: the numeric value of an integer or character literal, or 0
     * when the expression is not one.
     */
    private static int literalValue(IASTExpression expr) {
        if (!(expr instanceof IASTLiteralExpression le)) return 0;
        if (le.getKind() == IASTLiteralExpression.lk_integer_constant) {
            char[] v = le.getValue();
            try { return Integer.parseInt(new String(v)); } catch (NumberFormatException ignored) { }
            return 0;
        }
        if (le.getKind() == IASTLiteralExpression.lk_char_constant) {
            char[] v = le.getValue();
            if (v != null && v.length >= 3 && v[0] == '\'' && v[v.length - 1] == '\'') {
                return v[1];
            }
        }
        return 0;
    }

    /**
     * R5.E.6 / R6 fix-up: extract the parameter types from a
     * function-typed declarator. Conservative v1: returns an empty
     * list because (a) the exact param types are not needed by any
     * downstream checker yet, and (b) walking CDT's parameter
     * declaration API is brittle across CDT versions (the
     * {@code IASTStandardFunctionDeclarator#getParameters()} /
     * {@code IASTFunctionDeclarator#getParameters()} shape varies).
     * Future R6.M2 (Steensgaard points-to) can refine this by
     * resolving each parameter's decl-specifier via {@code TypeMapper}.
     */
    private static List<TacType> extractParamTypes(IASTDeclarator fnDecl) {
        return java.util.List.of();
    }
}