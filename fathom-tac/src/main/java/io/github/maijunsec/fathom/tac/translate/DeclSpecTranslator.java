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

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTEnumerationSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTNamedTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTDecltypeSpecifier;

import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.tac.ir.TypeMapper;

/**
 * Translates {@link IASTDeclSpecifier} subclasses into {@link TacType}s.
 *
 * <p>Called by {@link DeclaratorTranslator} and {@link DeclarationTranslator}.
 * For declarations that introduce a new type (struct / class / enum), the
 * type is also added to the program's type table so subsequent references
 * can look it up.</p>
 */
public final class DeclSpecTranslator {

    private final TacBuilderContext ctx;
    /**
     * R607: shared with the rest of the build via
     * {@link TacBuilderContext#typeMapper()} — see the note in
     * {@link ExpressionTranslator} for why each translator must NOT
     * own a private mapper.
     */
    private final TypeMapper typeMapper;

    public DeclSpecTranslator(TacBuilderContext ctx) {
        this.ctx = ctx;
        TypeMapper shared = ctx == null ? null : ctx.typeMapper();
        this.typeMapper = shared != null ? shared : new TypeMapper();
    }

    public TacType translate(IASTDeclSpecifier spec) {
        if (spec == null) return TacType.UNKNOWN;
        if (spec instanceof IASTSimpleDeclSpecifier s)   return translateSimple(s);
        if (spec instanceof IASTNamedTypeSpecifier n)    return translateNamed(n);
        if (spec instanceof ICPPASTDecltypeSpecifier dt) return translateDecltype(dt);
        if (spec instanceof ICPPASTCompositeTypeSpecifier cs) {
            // R16: a `struct Foo { ... }` declaration is a typed-name
            // with an embedded body. Map the IBinding into a
            // TacType.Struct so subsequent `typedef struct Foo Bar;`
            // and `sizeof(struct Foo)` see a real, sized type.
            TacType structType = TacType.UNKNOWN;
            try {
                org.eclipse.cdt.core.dom.ast.IASTName name = cs.getName();
                if (name != null && name.getRawSignature() != null && !name.getRawSignature().isEmpty()) {
                    String typeName = new String(name.getRawSignature());
                    org.eclipse.cdt.core.dom.ast.IBinding bind = name.resolveBinding();
                    if (bind instanceof org.eclipse.cdt.core.dom.ast.ICompositeType ct) {
                        structType = typeMapper.fromCDTType(ct);
                    } else {
                        // R452 (2026-08-10): forward-declared or
                        // cross-TU class. The binding may be null
                        // when the class is defined in another
                        // translation unit that hasn't been seen by
                        // the parser yet (the Juliet CWE-78 _84
                        // family: `bad()` in 84a.cpp references
                        // `CWE78_..._84_bad` whose definition is in
                        // 84_bad.cpp). Without this fallback the
                        // `delete obj` on a local var of this class
                        // type is later downgraded to int* and the
                        // R452 dtor-call synthesis has no class
                        // name to invoke. Return a placeholder
                        // Struct with the class name (no fields
                        // until the def-site TU is processed).
                        //
                        // R607: prefer the AST-harvested layout —
                        // the class may well be defined in THIS
                        // translation unit while its binding is
                        // still unresolvable. The field-less
                        // placeholder is now only the last resort.
                        structType = typeMapper.structTypeByName(typeName);
                        if (structType == null) {
                            structType = new TacType.Struct(
                                    typeName,
                                    java.util.List.of(),
                                    java.util.List.of(),
                                    0);
                        }
                    }
                    ctx.recordDeclaredType(typeName, structType);
                    ctx.recordDeclaredType("struct " + typeName, structType);
                    ctx.recordDeclaredType("class " + typeName, structType);
                    ctx.recordDeclaredType("union " + typeName, structType);
                    // Also record the name with any leading
                    // "struct"/"class"/"union" prefix
                    String rawSig = cs.getRawSignature();
                    if (rawSig != null) {
                        ctx.recordDeclaredType(rawSig.trim(), structType);
                    }
                    return structType;
                }
            } catch (Throwable ignored) { }
            ctx.emitComment("composite-type specifier: " + cs.getRawSignature());
            return TacType.UNKNOWN;
        }
        if (spec instanceof IASTEnumerationSpecifier enumSpec) {
            // R131: an enum declaration's decl-spec (`enum Color {...}`)
            // resolves to a TacType.Enum (the new first-class enum
            // type introduced in R131), not TacType.UNKNOWN. The
            // pre-R131 behaviour collapsed every enum to UNKNOWN and
            // the value range (the whole point of the enum type for
            // CWE-190 / BAD_EQ analysis) was lost. R134 added the
            // EnumDeclInfo side table; R131 promotes the range to a
            // field on TacType so the value is visible to every
            // analysis that already iterates over the IR.
            String enumName = enumSpec.getName() == null
                    ? null
                    : enumSpec.getName().getRawSignature();
            if (enumName != null && enumName.isEmpty()) enumName = null;
            return resolveEnumType(enumName);
        }
        if (spec instanceof org.eclipse.cdt.core.dom.ast.IASTElaboratedTypeSpecifier elabSpec
                && elabSpec.getKind()
                        == org.eclipse.cdt.core.dom.ast.IASTElaboratedTypeSpecifier.k_enum) {
            // R131: a use-site elaborated enum specifier
            // (`enum Color c;` referencing a previously-declared
            // enum tag) also resolves to TacType.Enum, not
            // TacType.UNKNOWN. The EnumDeclInfo side table is
            // populated by the def-site (above) or the
            // forward-decl (R134), so we can look up the range
            // from the name alone. The def-site arm is keyed on
            // IASTEnumerationSpecifier; this arm is keyed on
            // IASTElaboratedTypeSpecifier with kind=ENUM.
            String enumName = elabSpec.getName() == null
                    ? null
                    : elabSpec.getName().getRawSignature();
            if (enumName != null && enumName.isEmpty()) enumName = null;
            return resolveEnumType(enumName);
        }
        if (spec instanceof org.eclipse.cdt.core.dom.ast.IASTElaboratedTypeSpecifier elabSpecClass
                && (elabSpecClass.getKind()
                        == org.eclipse.cdt.core.dom.ast.IASTElaboratedTypeSpecifier.k_struct
                    || elabSpecClass.getKind()
                        == org.eclipse.cdt.core.dom.ast.IASTElaboratedTypeSpecifier.k_union)) {
            // R452 (2026-08-10): elaborated class / struct
            // type specifier. The Juliet CWE-78 _84 family
            // uses `CWE78_..._84_bad * badObject;` (no
            // `struct` or `class` keyword in front of the
            // class name), so the parser produces an
            // IASTElaboratedTypeSpecifier with kind=CLASS.
            // The class definition is in a separate TU
            // (84_bad.cpp) that the parser may not have
            // visited, so resolveBinding may be null. The
            // placeholder Struct (class name only, no
            // fields) is enough for the R452 dtor-call
            // synthesis on `delete badObject` to recover
            // the class name and emit a Call to `~Class`.
            String className = elabSpecClass.getName() == null
                    ? null
                    : elabSpecClass.getName().getRawSignature();
            if (className == null || className.isEmpty()) return TacType.UNKNOWN;
            // R607: prefer the AST-harvested layout over the
            // field-less placeholder — the class is often defined in
            // this very translation unit even when its binding is
            // unresolvable.
            TacType placeholder = typeMapper.structTypeByName(className);
            if (placeholder == null) {
                placeholder = new TacType.Struct(
                        className,
                        java.util.List.of(),
                        java.util.List.of(),
                        0);
            }
            ctx.recordDeclaredType(className, placeholder);
            ctx.recordDeclaredType("struct " + className, placeholder);
            ctx.recordDeclaredType("class " + className, placeholder);
            String rawSig = elabSpecClass.getRawSignature();
            if (rawSig != null) ctx.recordDeclaredType(rawSig.trim(), placeholder);
            return placeholder;
        }
        ctx.emitDegradation("unhandled decl-spec: " + spec.getClass().getSimpleName());
        return TacType.UNKNOWN;
    }

    private TacType translateSimple(IASTSimpleDeclSpecifier s) {
        // IASTSimpleDeclSpecifier carries an int "type" code (t_int, t_char, …),
        // not an IType. We map the most common codes by hand. Anything
        // unknown falls through to TacType.UNKNOWN.
        //
        // R107: the integer type carries width modifiers as separate
        // boolean accessors (`isShort`, `isLong`, `isLongLong`,
        // `isUnsigned`, `isSigned`). The previous version of this
        // switch returned TacType.UNKNOWN for every `short` /
        // `long` / `unsigned int` / `long long` declaration because
        // the modifiers were not consulted. The downstream
        // cost was severe: `short result = data + 1` left the
        // Assign target's type as TacType.UNKNOWN (sizeBytes
        // 0), which then forced the CWE-190 narrowing checker
        // to fall back to a too-permissive int-range const-fold
        // (R99) and to silently over-approximate the overflow
        // bounds. The same root cause dropped the
        // `unsigned_int_*` and `int64_t_*` Juliet families
        // from the R98 cross-TU const-suppress because the
        // R91-2 propagated parameter's declared type was
        // UNKNOWN (R99 fallback) instead of the actual
        // USHORT / LONG / LONGLONG.
        int code = s.getType();
        boolean isShort = s.isShort();
        boolean isLong = s.isLong();
        boolean isLongLong = s.isLongLong();
        boolean isUnsigned = s.isUnsigned();
        // (isSigned is the default; we don't need to query it
        // for the kinds we materialise here — every kind below
        // is implicitly signed unless isUnsigned is set, and
        // the CHAR special case picks CHAR vs UCHAR.)
        //
        // R269: CDT reports an integer type that is spelled WITHOUT
        // the `int` keyword as t_unspecified plus the corresponding
        // width / signedness modifier flags. Measured shapes:
        //
        //   short              -> t_unspecified, isShort
        //   signed short       -> t_unspecified, isShort + isSigned
        //   unsigned short     -> t_unspecified, isShort + isUnsigned
        //   signed             -> t_unspecified, isSigned
        //   unsigned           -> t_unspecified, isUnsigned
        //   long               -> t_unspecified, isLong
        //   unsigned long      -> t_unspecified, isLong + isUnsigned
        //   long long          -> t_unspecified, isLongLong
        //   unsigned long long -> t_unspecified, isLongLong + isUnsigned
        //
        // while the same types spelled WITH `int` come back as
        // t_int plus the same flags, and `long double` comes back
        // as t_double. The t_int arm below therefore only fired for
        // the `... int` spellings — every bare `short` / `long` /
        // `unsigned` declaration fell through to the default arm and
        // degraded to TacType.UNKNOWN (sizeBytes 0).
        //
        // The downstream cost was the same one R107 fixed for the
        // `... int` spellings, only wider: the declared type of
        // `short data;` was UNKNOWN, so every use of `data` resolved
        // to a width-unknown type, the CWE-190/191 narrowing checker
        // could not pick the narrow-source predicate, and the Juliet
        // `short_min_*` / `unsigned_*` / `long_*` families lost their
        // true positives. The t_unspecified arm below restores the
        // same type ladder for the bare spellings.
        switch (code) {
            case IASTSimpleDeclSpecifier.t_void:
                return new TacType.Void();
            case IASTSimpleDeclSpecifier.t_char:
                // C: `char` is implementation-defined signedness
                // but is commonly treated as signed in the
                // Juliet suite. The C++ standard introduced
                // `signed char` for SCHAR semantics. The TAC
                // builder materialises UCHAR only when
                // `isUnsigned` is explicitly set.
                if (isUnsigned) return new TacType.Primitive(TacType.PrimitiveKind.UCHAR, 1);
                return new TacType.Primitive(TacType.PrimitiveKind.CHAR, 1);
            case IASTSimpleDeclSpecifier.t_int:
                // R107: width modifiers. The order of the
                // checks matters: `long long` first (most
                // specific), then `long`, then `short`,
                // then the default 4-byte int. This matches
                // the C standard's typedef ladder.
                TacType intSpelling = integerType(isShort, isLong, isLongLong, isUnsigned);
                if (intSpelling != null) return intSpelling;
                return new TacType.Primitive(
                        isUnsigned ? TacType.PrimitiveKind.UINT : TacType.PrimitiveKind.INT, 4);
            case IASTSimpleDeclSpecifier.t_unspecified:
                // R269: the bare integer spellings (`short`, `long`,
                // `unsigned`, `long long`, ...) — see the note at the
                // top of this method for the measured CDT shapes.
                TacType bare = integerType(isShort, isLong, isLongLong, isUnsigned);
                if (bare != null) return bare;
                // `unsigned` / `signed` on their own carry no width
                // flag: they are the plain 4-byte int, signed or not.
                if (isUnsigned) return new TacType.Primitive(TacType.PrimitiveKind.UINT, 4);
                if (s.isSigned()) return new TacType.Primitive(TacType.PrimitiveKind.INT, 4);
                ctx.emitLimit("simple decl-spec code " + code + " -> UNKNOWN");
                return TacType.UNKNOWN;
            case IASTSimpleDeclSpecifier.t_float:       return new TacType.Primitive(TacType.PrimitiveKind.FLOAT, 4);
            case IASTSimpleDeclSpecifier.t_double:      return new TacType.Primitive(TacType.PrimitiveKind.DOUBLE,8);
            case IASTSimpleDeclSpecifier.t_bool:        return new TacType.Primitive(TacType.PrimitiveKind.BOOL,  1);
            case IASTSimpleDeclSpecifier.t_wchar_t:     return new TacType.Primitive(TacType.PrimitiveKind.WCHAR, 4);
            case IASTSimpleDeclSpecifier.t_char16_t:    return new TacType.Primitive(TacType.PrimitiveKind.CHAR16,2);
            case IASTSimpleDeclSpecifier.t_char32_t:    return new TacType.Primitive(TacType.PrimitiveKind.CHAR32,4);
            case IASTSimpleDeclSpecifier.t_int128:      return new TacType.Primitive(TacType.PrimitiveKind.INT128,16);
            case IASTSimpleDeclSpecifier.t_float128:    return new TacType.Primitive(TacType.PrimitiveKind.FLOAT128,16);
            default:
                ctx.emitLimit("simple decl-spec code " + code + " -> UNKNOWN");
                return TacType.UNKNOWN;
        }
    }

    /**
     * R269: the integer type ladder shared by the {@code t_int} and the
     * {@code t_unspecified} arms of {@link #translateSimple}.
     *
     * <p>The order of the checks matters: {@code long long} first (most
     * specific), then {@code long}, then {@code short}, then the plain
     * 4-byte int. This matches the C standard's typedef ladder.</p>
     *
     * <p>C: {@code long} is at-least-as-wide-as int and is 64-bit on LP64
     * (most modern Unix) and 32-bit on LLP64 (Windows x64). The Juliet
     * suite uses {@code long} in 4-byte contexts on Windows (LLP64). We
     * model {@code long} as 8 bytes (LP64 default) so any analysis that
     * compares against int's signed max still gets the safe answer.</p>
     *
     * @return the materialised type, or {@code null} when no width flag
     *         is set (i.e. the plain 4-byte int, which the caller
     *         materialises itself so it can pick INT vs UINT)
     */
    private static TacType integerType(boolean isShort, boolean isLong,
                                        boolean isLongLong, boolean isUnsigned) {
        if (isLongLong) {
            return new TacType.Primitive(
                    isUnsigned ? TacType.PrimitiveKind.ULONGLONG : TacType.PrimitiveKind.LONGLONG, 8);
        }
        if (isLong) {
            return new TacType.Primitive(
                    isUnsigned ? TacType.PrimitiveKind.ULONG : TacType.PrimitiveKind.LONG, 8);
        }
        if (isShort) {
            return new TacType.Primitive(
                    isUnsigned ? TacType.PrimitiveKind.USHORT : TacType.PrimitiveKind.SHORT, 2);
        }
        return null;
    }

    private TacType translateNamed(IASTNamedTypeSpecifier n) {
        // R15: IASTNamedTypeSpecifier DOES carry a name — use it as a key
        // for declared-type lookup. Without this, `typedef struct Foo Bar`
        // reduces `Bar` to UNKNOWN forever, which then breaks
        // `sizeof(Bar)` and any analysis that needs the struct's size.
        if (n == null) return TacType.UNKNOWN;
        // Bare "charVoid" / "Foo" — try getName() then getNameCharArray().
        try {
            org.eclipse.cdt.core.dom.ast.IASTName nm = n.getName();
            if (nm != null && nm.getRawSignature() != null && !nm.getRawSignature().isEmpty()) {
                // R223: recognise the C/C++ standard typedefs
                // (size_t, ssize_t, ptrdiff_t, intptr_t, etc.)
                // before falling through to the declared-type
                // table. Without this, the parser sees `size_t s`
                // and materialises a plain IASTSimpleDeclSpecifier
                // (t_int, isUnsigned=false), which the type system
                // maps to Primitive(INT, 4). That collapses
                // `size_t` to signed int, which in turn lets
                // Cwe191/Cwe190 over-fire on `size_t - 1` (a
                // classic open-source underflow false positive).
                String bareName = new String(nm.getRawSignature());
                TacType std = standardTypedef(bareName);
                if (std != null) return std;
                TacType dt = ctx.declaredType(bareName);
                if (dt != null && !(dt instanceof TacType.Primitive && ((TacType.Primitive) dt).sizeBytes() == 0))
                    return dt;
                // R452: try the prefixed forms (`class X`, `struct
                // X`, `union X`). The Juliet CWE-78 _84 family
                // declares `class CWE78_..._84_bad {...};` in
                // 84_bad.cpp (which records `class X` in the
                // declaredType map), and then uses the bare
                // `CWE78_..._84_bad * badObject;` in 84a.cpp.
                // Without this fall-through, the bare form
                // misses the registered name and falls through
                // to TacType.UNKNOWN, which then defaults to
                // Primitive(INT, 0) for the pointer and loses
                // the class identity needed for the R452
                // dtor-call synthesis on `delete badObject`.
                for (String prefix : new String[]{"class ", "struct ", "union "}) {
                    TacType dtPrefixed = ctx.declaredType(prefix + bareName);
                    if (dtPrefixed != null
                            && !(dtPrefixed instanceof TacType.Primitive
                                    && ((TacType.Primitive) dtPrefixed).sizeBytes() == 0)) {
                        return dtPrefixed;
                    }
                }
                // R452: the class name is known but not
                // registered (forward-declared across TUs, or
                // the parser never saw the def-site — common
                // for the Juliet _84 family when 84.h is not
                // on the include path). Return a placeholder
                // Struct with the class name so downstream
                // type-aware code (R452 dtor-call synthesis
                // on `delete obj`) can recover the class name.
                // The placeholder has no fields, so any
                // analysis that needs the class layout
                // (sizeof, field access) will fall back to
                // TacType.UNKNOWN semantically; the dtor-name
                // recovery is the only consumer that needs the
                // bare class name to fire.
                if (looksLikeClassName(bareName)) {
                    // R607: prefer the AST-harvested layout.
                    TacType placeholder = typeMapper.structTypeByName(bareName);
                    if (placeholder == null) {
                        placeholder = new TacType.Struct(
                                bareName,
                                java.util.List.of(),
                                java.util.List.of(),
                                0);
                    }
                    ctx.recordDeclaredType("class " + bareName, placeholder);
                    ctx.recordDeclaredType("struct " + bareName, placeholder);
                    return placeholder;
                }
            }
        } catch (Throwable ignored) { }
        // "struct Foo" / "class Foo" / "union Foo" — try with prefix stripped.
        try {
            String raw = n.getRawSignature();
            if (raw != null) {
                String stripped = raw.replaceFirst("^(struct|union|class|enum)\\s+", "").trim();
                TacType dt2 = ctx.declaredType(stripped);
                if (dt2 != null && !(dt2 instanceof TacType.Primitive && ((TacType.Primitive) dt2).sizeBytes() == 0))
                    return dt2;
                // And the prefixed form too.
                TacType dt3 = ctx.declaredType(raw.trim());
                if (dt3 != null && !(dt3 instanceof TacType.Primitive && ((TacType.Primitive) dt3).sizeBytes() == 0))
                    return dt3;
            }
        } catch (Throwable ignored) { }
        // Last resort: ask the type mapper what CDT thinks it is.
        try {
            org.eclipse.cdt.core.dom.ast.IASTName nm2 = n.getName();
            if (nm2 != null) {
                Object rb = nm2.resolveBinding();
                if (rb instanceof IType) {
                    return typeMapper.fromCDTType((IType) rb);
                }
            }
        } catch (Throwable ignored) { }
        return TacType.UNKNOWN;
    }

    /**
     * R452: heuristic check for "this is a class name, not a
     * typedef / primitive". A name starting with an uppercase
     * letter or containing the Juliet {@code __} convention is
     * a class; lowercase / underscore-only names are usually
     * variables or primitives and should NOT trigger the
     * placeholder-Struct path. The check is intentionally
     * permissive (false positives are harmless — the
     * placeholder Struct is only used to recover a class name
     * for the R452 dtor-call synthesis; downstream field /
     * layout analyses will see an empty Struct and skip the
     * site).
     */
    private static boolean looksLikeClassName(String name) {
        if (name == null || name.isEmpty()) return false;
        if (Character.isUpperCase(name.charAt(0))) return true;
        // Juliet convention: CWE_..., CWE78_..., etc.
        if (name.contains("__") || name.startsWith("CWE")) return true;
        // std:: types (handled in practice by the earlier
        // lookup; this is a backstop for std-qualified
        // names that the parser never resolved).
        if (name.startsWith("std::")) return true;
        return false;
    }

    private TacType translateDecltype(ICPPASTDecltypeSpecifier dt) {
        // ICPPASTDecltypeSpecifier exposes getDecltypeExpression() which is the
        // unevaluated operand expression. We do not try to fold it here;
        // the type is left as UNKNOWN for downstream passes to handle.
        ctx.emitLimit("decltype: operand expression not evaluated");
        return TacType.UNKNOWN;
    }

    /**
     * R131: shared helper for both the def-site
     * {@code IASTEnumerationSpecifier} arm and the use-site
     * {@code IASTElaboratedTypeSpecifier (k_enum)} arm. Looks
     * up the enum name in the R134
     * {@link io.github.maijunsec.fathom.tac.ir.EnumDeclInfo} side table; if
     * found, returns a {@link io.github.maijunsec.fathom.tac.ir.TacType.Enum}
     * with the [minValue, maxValue] range inferred from the
     * enumerator list. If the name is null, empty, or
     * unknown, returns {@link TacType#UNKNOWN} as a
     * conservative fallback.
     */
    private TacType resolveEnumType(String enumName) {
        if (enumName == null) {
            // Anonymous enum (e.g. `enum { A, B } x;`). The
            // enumerators' value range is still useful (it's
            // the only thing we have), so build an Enum with a
            // synthetic name and the [min, max] of the
            // enumerator list. Falls back to UNKNOWN if the
            // side table hasn't seen this enum yet (the bare
            // decl-site might not have called recordEnumDecl
            // in the right order; conservative default).
            return TacType.UNKNOWN;
        }
        io.github.maijunsec.fathom.tac.ir.EnumDeclInfo info = ctx.enumDecl(enumName);
        if (info == null) {
            // R131 perf / compat: the decl side table is keyed
            // on the enum name and is populated by
            // DeclarationTranslator.translateEnum (R134). If
            // the side table hasn't been populated yet (e.g.
            // we're being called from a forward-declared
            // `enum Color c;` where the actual def comes
            // later in the TU), fall back to UNKNOWN rather
            // than throwing. The R134 enumTags side table
            // still records the enum name for MixedEnumsChecker,
            // so the detection piece is unaffected.
            return TacType.UNKNOWN;
        }
        long min = Long.MAX_VALUE;
        long max = Long.MIN_VALUE;
        for (Long v : info.values()) {
            if (v == null) continue;
            if (v < min) min = v;
            if (v > max) max = v;
        }
        if (min > max) {
            // No numeric values (all enumerators are exotic
            // non-constant expressions). Defensive default.
            return TacType.UNKNOWN;
        }
        return new io.github.maijunsec.fathom.tac.ir.TacType.Enum(enumName, min, max);
    }

    /**
     * Storage-class analysis. Returns the {@link TacProgram.Linkage} implied
     * by {@code sc_static}, {@code sc_extern}, etc., or {@code null} if the
     * declaration has no explicit linkage.
     */
    public TacProgram.Linkage inferLinkage(IASTSimpleDeclSpecifier s) {
        if (s == null) return null;
        switch (s.getStorageClass()) {
            case IASTDeclSpecifier.sc_static:  return TacProgram.Linkage.INTERNAL;
            case IASTDeclSpecifier.sc_extern:  return TacProgram.Linkage.EXTERNAL;
            default: return null;
        }
    }

    /**
     * Returns true if the given decl specifier carries the
     * {@code static} storage class. Used by
     * {@link DeclarationTranslator} to mark stack-allocated
     * aggregates whose lifetime is actually program-wide, so
     * the {@code ReturnStackAddressChecker} (CWE-562) does not
     * report them as dangling.
     */
    public boolean isStatic(IASTDeclSpecifier spec) {
        if (spec == null) return false;
        if (spec.getStorageClass() == IASTDeclSpecifier.sc_static) return true;
        // R449: CDT exposes the storage class only on a SIMPLE decl
        // specifier (`static int x;` - one node carrying both the type
        // and the storage class).  A declaration with a NAMED type
        // (`static struct S s;`) has an elaborated type specifier, and
        // that node has no storage-class field at all - so the API
        // answered "not static" for every static aggregate, and the
        // storage duration the IR published for such an object was wrong
        // (AUTOMATIC for a STATIC object).
        //
        // The keyword is therefore read from the specifier's own text,
        // which is where CDT left it.  The check is on the FIRST word
        // only, so a type whose name starts with "static" is not
        // mistaken for a static declaration.
        String sig = spec.getRawSignature();
        if (sig == null) return false;
        String trimmed = sig.trim();
        if (!trimmed.startsWith("static")) return false;
        return trimmed.length() == 6
                || !Character.isJavaIdentifierPart(trimmed.charAt(6));
    }

    // ───────────────────────── R223 standard-typedef map ─────────────────────────

    /**
     * R223: C / C++ standard-library typedef names that the parser
     * cannot resolve via header-file inclusion (because Fathom's
     * MacroAugmentedParser only injects text macros, not type
     * definitions). The CDT parser then materialises
     * {@code size_t s} as either an {@code IASTNamedTypeSpecifier}
     * with an unresolved binding or, worse, an
     * {@code IASTSimpleDeclSpecifier(t_int, isUnsigned=false)}
     * that downstream code maps to {@code Primitive(INT, 4)} —
     * a silent FP source for the integer-overflow / underflow
     * checkers (Cwe190, Cwe191, R218, R222).
     *
     * <p>The map below encodes the LP64 defaults (x86_64 Linux,
     * the project's target). Other targets should override the
     * {@link TargetConfig} at the engine layer; the typedef map
     * itself stays at LP64 because the Fathom checker contract
     * treats size_t as "the unsigned result of sizeof", which
     * is at-least-as-wide as unsigned int everywhere and is
     * effectively never narrower than 4 bytes.</p>
     *
     * <p>Adding a new entry here fixes FP across every corpus at
     * once. Removing an entry would re-introduce the FP on every
     * C source that uses the typedef, so entries are conservative
     * and limited to the C / POSIX / C++ standard names.</p>
     */
    private static final Map<String, TacType> STANDARD_TYPEDEFS = buildStandardTypedefs();

    private static Map<String, TacType> buildStandardTypedefs() {
        Map<String, TacType> m = new HashMap<>();
        // <stddef.h> / <stdlib.h> / <string.h> — size_t family
        m.put("size_t",   new TacType.Primitive(TacType.PrimitiveKind.ULONG, 8));
        m.put("rsize_t",  new TacType.Primitive(TacType.PrimitiveKind.ULONG, 8));
        // <sys/types.h> / POSIX — ssize_t (signed counterpart of size_t)
        m.put("ssize_t",  new TacType.Primitive(TacType.PrimitiveKind.LONG, 8));
        // <stddef.h> — pointer difference
        m.put("ptrdiff_t", new TacType.Primitive(TacType.PrimitiveKind.LONG, 8));
        // <stdint.h> — integer types capable of holding pointers
        m.put("intptr_t",  new TacType.Primitive(TacType.PrimitiveKind.LONG, 8));
        m.put("uintptr_t", new TacType.Primitive(TacType.PrimitiveKind.ULONG, 8));
        // gcc / clang internal typedefs (CFront-style)
        m.put("__SIZE_TYPE__",   new TacType.Primitive(TacType.PrimitiveKind.ULONG, 8));
        m.put("__SSIZE_TYPE__",  new TacType.Primitive(TacType.PrimitiveKind.LONG, 8));
        m.put("__PTRDIFF_TYPE__", new TacType.Primitive(TacType.PrimitiveKind.LONG, 8));
        m.put("__INTPTR_TYPE__", new TacType.Primitive(TacType.PrimitiveKind.LONG, 8));
        m.put("__UINTPTR_TYPE__", new TacType.Primitive(TacType.PrimitiveKind.ULONG, 8));
        // C23 <stdbit.h> / <stdio.h> — modern exact-width and offset typedefs
        m.put("max_align_t", TacType.UNKNOWN); // would be a Struct, leave UNKNOWN for now
        return Collections.unmodifiableMap(m);
    }

    /**
     * R223: returns the canonical {@link TacType} for a
     * C / C++ standard-library typedef name, or {@code null}
     * if the name is not a recognised standard typedef.
     * Called from {@link #translateNamed} before the
     * declared-type table lookup, so the standard typedefs
     * take precedence over any user-defined shadow.
     */
    private static TacType standardTypedef(String name) {
        if (name == null || name.isEmpty()) return null;
        return STANDARD_TYPEDEFS.get(name);
    }
}