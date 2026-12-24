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
package io.github.maijunsec.fathom.tac.ir;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IBasicType;
import org.eclipse.cdt.core.dom.ast.ICompositeType;
import org.eclipse.cdt.core.dom.ast.IField;
import org.eclipse.cdt.core.dom.ast.IPointerType;
import org.eclipse.cdt.core.dom.ast.IQualifierType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPBasicType;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPReferenceType;

import io.github.maijunsec.fathom.tac.ir.TacType.Primitive;
import io.github.maijunsec.fathom.tac.ir.TacType.PrimitiveKind;
import io.github.maijunsec.fathom.tac.ir.TacType.Qualified;
import io.github.maijunsec.fathom.tac.ir.TacType.Reference;

/**
 * Bridge between the CDT type system (which is what the parser hands us)
 * and the TAC type system (which is what the IR carries).
 *
 * <p>Two directions:</p>
 * <ul>
 *   <li>{@link #fromCDTType(IType)} — turn a parsed {@code IType} into a
 *       fresh {@code TacType}, sizing primitives according to the
 *       supplied {@link TargetConfig}.</li>
 *   <li>{@link #toCDTType(TacType)} — best-effort conversion back to a CDT
 *       type, used by tests that need a printable representation.</li>
 * </ul>
 *
 * <p>The mapping is intentionally conservative: every CDT type is mapped
 * to at least a {@link TacType.Primitive} of the right kind, so no
 * information is lost. Anything we cannot recognise falls through to
 * {@link TacType#UNKNOWN}.</p>
 *
 * <p>Primitive sizes come from the {@link TargetConfig} first, and from
 * the CDT-supplied size as a fallback.</p>
 */
public final class TypeMapper {

    private final TargetConfig targetConfig;
    private final Map<IType, TacType> cache = new HashMap<>();
    /** R235: the ordinals handed out for members of an unknown layout. */
    private final FieldOrdinals fieldOrdinals = new FieldOrdinals();

    /** Default: X86-64 Linux sizes, matches the historical behaviour. */
    public TypeMapper() { this(TargetConfig.X86_64_LINUX); }

    /** Use a custom {@link TargetConfig} (e.g. an i2-int DSP). */
    public TypeMapper(TargetConfig targetConfig) { this.targetConfig = targetConfig; }

    /** Convert a CDT {@code IType} into a TAC type. Caches per instance. */
    public TacType fromCDTType(IType t) {
        if (t == null) return TacType.UNKNOWN;
        TacType cached = cache.get(t);
        if (cached != null) return cached;
        TacType result = map(t);
        cache.put(t, result);
        return result;
    }

    /**
     * R607: peel a TAC type down to the aggregate (struct) it ultimately
     * describes, or {@code null} if it is not an aggregate.
     *
     * <p>Unwraps, in order: {@link TacType.Qualified} (const/volatile),
     * {@link TacType.Atomic}, {@link TacType.Pointer} (pointee),
     * {@link TacType.Reference} (referent). The loop is bounded so a
     * self-referential type ({@code struct node { struct node *next; }})
     * cannot spin forever.</p>
     *
     * <p>Used by the field-access lowering to resolve a field's ordinal
     * position inside its owning struct. Before R607 the frontend hard-coded
     * index {@code 0} for every field access, so all fields of a struct
     * aliased each other in the IR.</p>
     */
    public static TacType aggregateOf(TacType t) {
        TacType cur = t;
        for (int depth = 0; depth < 16 && cur != null; depth++) {
            if (cur instanceof TacType.Struct) return cur;
            if (cur instanceof TacType.Union) return cur;
            if (cur instanceof TacType.Qualified q) { cur = q.inner(); continue; }
            if (cur instanceof TacType.Atomic a) { cur = a.base(); continue; }
            if (cur instanceof TacType.Pointer p) { cur = p.pointee(); continue; }
            if (cur instanceof TacType.Reference r) { cur = r.referent(); continue; }
            return null;
        }
        return null;
    }

    /**
     * R607: resolve a field's ordinal position inside its owning struct.
     *
     * <p>R284: the ordinal of a member of a union is {@code 0} — the
     * members of a union share one storage slot, so a write through one
     * of them is a write through all of them.</p>
     *
     * @return the zero-based index of {@code fieldName} in the struct's
     *         declaration order, or {@code -1} when the aggregate is not a
     *         struct / the field is not present (anonymous unions, inherited
     *         C++ base-class fields, and unresolved layouts all land here).
     */
    public static int fieldIndexOf(TacType aggregateType, String fieldName) {
        if (fieldName == null) return -1;
        if (aggregateType instanceof TacType.Struct s) {
            return s.fieldNames().indexOf(fieldName);
        }
        // R235: a union names its members the way a struct does.
        // R284: and they all live at ordinal 0, because a union's members
        // share one storage slot.
        if (aggregateType instanceof TacType.Union u) {
            return u.memberNames().contains(fieldName) ? 0 : -1;
        }
        return -1;
    }

    // ------------------------------------------------------------------
    //  R607 — AST-harvested struct layouts
    // ------------------------------------------------------------------

    /**
     * R607: a struct's member layout, harvested from the AST.
     *
     * <p>{@code fieldTypes} holds the CDT {@link IType} of each member, in
     * declaration order. The list is parallel to {@code fieldNames}.</p>
     *
     * <p>R284: {@code isUnion} says the composite is a union rather than a
     * struct.  A union's members share one storage slot, so they all live
     * at ordinal {@code 0} - see {@link #indexOf(String)}.</p>
     */
    public record StructLayout(String name, List<String> fieldNames,
                                List<IType> fieldTypes, boolean isUnion) {
        public StructLayout {
            if (name == null || name.isEmpty()) throw new IllegalArgumentException("name");
            fieldNames = List.copyOf(fieldNames);
            fieldTypes = List.copyOf(fieldTypes);
            if (fieldNames.size() != fieldTypes.size()) {
                throw new IllegalArgumentException("fieldNames / fieldTypes size mismatch");
            }
        }
        /**
         * Ordinal of {@code field}, or -1.
         *
         * <p>R284: the members of a union share one storage slot, so a
         * member of a union is at ordinal {@code 0} whichever member it
         * is.  A write through one member is a write through all of them
         * - that is what a union is.</p>
         */
        public int indexOf(String field) {
            if (field == null) return -1;
            int idx = fieldNames.indexOf(field);
            if (idx < 0) return -1;
            return isUnion ? 0 : idx;
        }
    }

    /** Struct layouts harvested from the AST, keyed by the struct's name. */
    private final Map<String, StructLayout> structLayouts = new HashMap<>();

    /**
     * R607: structs currently being mapped. Guards the recursion that a
     * self-referential struct would otherwise cause
     * ({@code struct node { struct node *next; }}) — the inner reference
     * resolves to a field-less shell, exactly as it did before R607.
     */
    private final java.util.Set<String> mappingStructs = new java.util.HashSet<>();

    /**
     * R607: walk the translation unit once and record every struct /
     * class member layout.
     *
     * <p>Must run <em>before</em> any type mapping, because
     * {@link #mapComposite} consults the harvested layouts when CDT's own
     * {@code IType.getFields()} comes back empty.</p>
     */
    public void harvestStructLayouts(org.eclipse.cdt.core.dom.ast.IASTTranslationUnit tu) {
        if (tu == null) return;
        try {
            tu.accept(new org.eclipse.cdt.core.dom.ast.ASTVisitor() {
                {
                    shouldVisitDeclarations = true;
                }
                @Override
                public int visit(org.eclipse.cdt.core.dom.ast.IASTDeclaration d) {
                    if (d instanceof org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration sd) {
                        org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier ds = sd.getDeclSpecifier();
                        if (ds instanceof org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier cts) {
                            recordLayout(cts);
                        }
                    }
                    return super.visit(d);
                }
            });
        } catch (Throwable ignored) {
            // A layout harvest failure must never abort the build — the
            // pre-R607 behaviour (index 0 for every field) is the
            // fallback.
        }
    }

    private void recordLayout(org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier cts) {
        String name = null;
        try {
            if (cts.getName() != null) name = cts.getName().getRawSignature();
        } catch (Throwable ignored) { }
        if (name == null) name = "";

        // R284: a union is not a struct with one layout.  Its members
        // share one storage slot, and the aggregate is as large as its
        // largest member.
        boolean isUnion = false;
        try {
            isUnion = cts.getKey()
                    == org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier.k_union;
        } catch (Throwable ignored) { }

        List<String> names = new ArrayList<>();
        List<IType> types = new ArrayList<>();
        org.eclipse.cdt.core.dom.ast.IASTDeclaration[] members = cts.getMembers();
        if (members == null) return;
        for (org.eclipse.cdt.core.dom.ast.IASTDeclaration m : members) {
            if (!(m instanceof org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration sd)) continue;
            for (org.eclipse.cdt.core.dom.ast.IASTDeclarator d : sd.getDeclarators()) {
                if (d == null || d.getName() == null) continue;
                String fname = d.getName().getRawSignature();
                if (fname == null || fname.isEmpty()) continue;
                IType ftype = null;
                try {
                    org.eclipse.cdt.core.dom.ast.IBinding b = d.getName().resolveBinding();
                    if (b instanceof IField f) ftype = f.getType();
                } catch (Throwable ignored) { }
                names.add(fname);
                types.add(ftype);
            }
        }
        if (names.isEmpty()) return;

        if (!name.isEmpty()) {
            registerLayout(name, names, types, isUnion);
            return;
        }
        // R607: an anonymous struct. `typedef struct { int a; } S;` —
        // the struct itself has no name, but the typedef does. Register
        // it under the typedef name so the type is addressable, and
        // under "<anon>" so mapComposite() (which sees the anonymous
        // type) finds the layout too.
        String tdName = typedefNameFor(cts);
        if (tdName != null && !tdName.isEmpty()) {
            registerLayout(tdName, names, types, isUnion);
            registerLayout("<anon>", names, types, isUnion);
        }
    }

    private void registerLayout(String name, List<String> names, List<IType> types,
                                boolean isUnion) {
        if (structLayouts.containsKey(name)) return; // first definition wins
        structLayouts.put(name, new StructLayout(name, names, types, isUnion));
    }

    /**
     * R607: the typedef name of an anonymous struct, i.e. the name in
     * {@code typedef struct { ... } S;}. Walks up the AST from the
     * composite type specifier looking for the typedef declaration.
     */
    private static String typedefNameFor(
            org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier cts) {
        try {
            org.eclipse.cdt.core.dom.ast.IASTNode p = cts.getParent();
            // typedef struct { ... } S;  — the specifier sits inside the
            // declarator's initializer.
            if (p instanceof org.eclipse.cdt.core.dom.ast.IASTInitializer init) {
                org.eclipse.cdt.core.dom.ast.IASTNode dp = init.getParent();
                if (dp instanceof org.eclipse.cdt.core.dom.ast.IASTDeclarator d
                        && d.getName() != null) {
                    return d.getName().getRawSignature();
                }
            }
            // struct { ... } var;  — not a typedef, no name to borrow.
            // For `typedef struct { ... } S;` the composite type
            // specifier IS the decl-specifier of the typedef
            // declaration, and the `typedef` keyword shows up as the
            // specifier's storage class (the specifier itself, not a
            // separate simple decl-specifier).
            for (org.eclipse.cdt.core.dom.ast.IASTNode cand :
                    new org.eclipse.cdt.core.dom.ast.IASTNode[]{p, (p == null) ? null : p.getParent()}) {
                if (!(cand instanceof org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration sd)) continue;
                boolean isTypedef = false;
                org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier ds = sd.getDeclSpecifier();
                if (ds instanceof org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier sds) {
                    isTypedef = sds.getStorageClass()
                            == org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier.sc_typedef;
                } else if (ds == cts) {
                    // The composite specifier is the decl-specifier
                    // itself — its own storage class carries the
                    // `typedef` marker.
                    try {
                        isTypedef = cts.getStorageClass()
                                == org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier.sc_typedef;
                    } catch (Throwable ignored) { }
                }
                if (!isTypedef) continue;
                for (org.eclipse.cdt.core.dom.ast.IASTDeclarator d : sd.getDeclarators()) {
                    if (d.getName() != null) return d.getName().getRawSignature();
                }
            }
        } catch (Throwable ignored) { }
        return null;
    }

    /**
     * R607: build the TAC type for a harvested layout.
     *
     * <p>R284: a union becomes a {@link TacType.Union}, sized like its
     * largest member rather than the sum of them - the members share
     * one storage slot.</p>
     */
    private TacType mapLayout(StructLayout layout) {
        if (!mappingStructs.add(layout.name())) {
            // Self-referential struct — emit a field-less shell so the
            // recursive field reference terminates.
            if (layout.isUnion()) {
                return new TacType.Union(layout.name(), List.of(), List.of(), 0);
            }
            return new TacType.Struct(layout.name(), List.of(), List.of(), 0);
        }
        try {
            List<TacType> fieldTypes = new ArrayList<>(layout.fieldTypes().size());
            List<String> fieldNames = new ArrayList<>(layout.fieldTypes().size());
            long totalSize = 0L;
            int maxSize = 0;
            int realFieldCount = 0;
            for (int i = 0; i < layout.fieldTypes().size(); i++) {
                IType cdtType = layout.fieldTypes().get(i);
                TacType ft = TacType.UNKNOWN;
                if (cdtType != null) {
                    try { ft = fromCDTType(cdtType); } catch (Throwable t) { ft = TacType.UNKNOWN; }
                }
                int fsz = ft.sizeBytes();
                if (fsz <= 0) {
                    fsz = (TargetConfig.X86_64_LINUX.equals(targetConfig)) ? 8 : 4;
                }
                totalSize += fsz;
                maxSize = Math.max(maxSize, fsz);
                realFieldCount++;
                fieldTypes.add(ft);
                fieldNames.add(layout.fieldNames().get(i));
            }
            if (realFieldCount == 0) {
                totalSize = (TargetConfig.X86_64_LINUX.equals(targetConfig)) ? 8 : 4;
                maxSize = (int) totalSize;
            }
            if (layout.isUnion()) {
                return new TacType.Union(layout.name(), fieldTypes, fieldNames, maxSize);
            }
            return new TacType.Struct(layout.name(), fieldTypes, fieldNames, (int) totalSize);
        } finally {
            mappingStructs.remove(layout.name());
        }
    }

    /**
     * R607: resolve a field's ordinal inside the aggregate it belongs to.
     *
     * <p>Tries the aggregate's own {@link TacType.Struct} layout first;
     * falls back to the AST-harvested layout by struct name for the case
     * where the aggregate's type was produced before the harvest (or from
     * a recorded declared type that carries no field list).</p>
     *
     * @return the zero-based ordinal, or -1 when it cannot be resolved.
     */
    public int fieldOrdinalOf(TacType aggregateType, String fieldName) {
        TacType s = aggregateOf(aggregateType);
        int idx = fieldIndexOf(s, fieldName);
        if (idx >= 0) return idx;
        if (s instanceof TacType.Struct st) {
            StructLayout layout = structLayouts.get(st.name());
            if (layout != null) return layout.indexOf(fieldName);
        }
        return -1;
    }

    /**
     * R235: the ordinal of a member, with a synthetic ordinal for a
     * member whose position cannot be resolved.
     *
     * <p>The exact lookup is {@link #fieldOrdinalOf}.  When it fails, the
     * member gets an ordinal of its own instead of the ordinal {@code 0}
     * every unresolved member used to share — so two unresolved members
     * of the same aggregate no longer alias each other.</p>
     *
     * @return the ordinal, or {@code -1} when the member has no name.
     */
    public int resolvedFieldOrdinal(TacType aggregateType, String fieldName) {
        int idx = fieldOrdinalOf(aggregateType, fieldName);
        if (idx >= 0) return idx;
        return fieldOrdinals.resolve(aggregateOf(aggregateType), fieldName);
    }

    /** R607: the harvested layout for {@code structName}, or null. */
    public StructLayout structLayout(String structName) {
        return structName == null ? null : structLayouts.get(structName);
    }

    /**
     * R607: build the TAC type of a struct / class by name from the
     * AST-harvested layout.
     *
     * <p>Used by the decl-spec translator, which resolves a use-site
     * type name ({@code struct S x;}) to a binding it cannot map
     * directly. Before R607 it fell back to a field-less placeholder
     * {@code TacType.Struct(name, [], [], 0)} — which is why every
     * struct in the IR was reported as having no fields (and hence
     * why every field access aliased field 0).</p>
     *
     * @return the mapped struct type, or {@code null} when the name is
     *         unknown to the harvested layouts.
     */
    public TacType structTypeByName(String structName) {
        StructLayout layout = structLayout(structName);
        if (layout == null) return null;
        return mapLayout(layout);
    }

    private TacType map(IType t) {
        // Strip qualifiers (we'll re-add them at the end if any).
        if (t instanceof IQualifierType qt) {
            return wrap(qt.getType() == null ? TacType.UNKNOWN : map(qt.getType()),
                    qt.isConst(), qt.isVolatile(), false);
        }
        if (t instanceof ITypedef td) {
            // R14: unwrap typedef so `typedef struct Foo Bar;`
            // returns the actual Foo struct (sized via mapComposite).
            TacType inner = td.getType() == null ? TacType.UNKNOWN : map(td.getType());
            // R607: an anonymous struct behind a typedef (`typedef
            // struct { int a; int b; } S;`) maps to a field-less
            // "<anon>" struct. Give it the typedef's name so the type
            // is addressable by name downstream (and so the harvested
            // layout — which is registered under the typedef name —
            // is found).
            if (inner instanceof TacType.Struct st
                    && (st.name() == null || st.name().isEmpty()
                        || "<anon>".equals(st.name()))) {
                String tdName = td.getName();
                if (tdName != null && !tdName.isEmpty()) {
                    return new TacType.Struct(tdName, st.fields(), st.fieldNames(),
                            st.sizeBytes());
                }
            }
            // R284: the same for an anonymous union behind a typedef
            // (`typedef union { char *a; char *b; } U;`).
            if (inner instanceof TacType.Union u
                    && (u.name() == null || u.name().isEmpty()
                        || "<anon>".equals(u.name()))) {
                String tdName = td.getName();
                if (tdName != null && !tdName.isEmpty()) {
                    return new TacType.Union(tdName, u.alternatives(), u.memberNames(),
                            u.sizeBytes());
                }
            }
            return inner;
        }
        if (t instanceof IPointerType pt) {
            return new TacType.Pointer(
                    pt.getType() == null ? TacType.UNKNOWN : map(pt.getType()));
        }
        if (t instanceof ICPPReferenceType rt) {
            return new Reference(rt.getType() == null ? TacType.UNKNOWN : map(rt.getType()));
        }
        if (t instanceof IBasicType bt) return mapBasic(bt);
        if (t instanceof ICPPBasicType cbt) return mapCppBasic(cbt);
        if (t instanceof ICompositeType ct) return mapComposite(ct);
        // C/C++ array type. v1 returns length 0 here &mdash; the
        // length is more reliably recovered at the declarator
        // level (see DeclaratorTranslator.wrapType) where the
        // IASTArrayModifier's constant expression is still in
        // raw form. The DeclarationTranslator wires that length
        // into the TacVar's type when it is created.
        if (t instanceof org.eclipse.cdt.core.dom.ast.IArrayType at) {
            TacType elem = at.getType() == null ? TacType.UNKNOWN : map(at.getType());
            // R12: recover array length from the IArrayType's modifier
            // (used to be hard-coded 0 — which broke struct field access
            // like `structVar->charFirst` because the OOB checker then
            // saw bound=1 instead of 16). Falls back to 0 when the
            // length can't be statically determined.
            long len = extractArrayLength(at);
            return new TacType.Array(elem, len);
        }
        return TacType.UNKNOWN;
    }

    private TacType.Primitive mapBasic(IBasicType bt) {
        IBasicType.Kind k = bt.getKind();
        // R52: CDT's C++ parser frequently mis-reports the Kind enum
        // for typedef-unwrapped types — `long long int` arrives as
        // kind=eInt (with toString() carrying the real width).
        // Without the toString fix-up, every int64_t / int32_t / etc.
        // collapses to a 4-byte INT and the OOB checker silently
        // under-counts the element size of pointer-to-int64_t
        // (50*8 = 400 bytes becomes 50*4 = 200 in the size
        // summary). Fix: prefer the toString() for the well-known
        // integer widths and only fall back to the enum when the
        // string is missing or ambiguous.
        String s = bt.toString();
        TacType.PrimitiveKind kk = kindFromToString(s, k, bt.isUnsigned());
        if (kk != null) return newPrimitive(kk, primitiveSize(kk));
        return newPrimitive(toPrimitiveKind(k, bt.isUnsigned()), sizeOfBasicKind(k));
    }

    /** R52: best-effort kind recovery from {@code toString()} when
     *  CDT's {@link IBasicType.Kind} enum is unreliable. Returns
     *  null when the string is missing or doesn't match a known
     *  width (so the caller falls through to the enum-based
     *  mapping). */
    private static TacType.PrimitiveKind kindFromToString(String s, IBasicType.Kind fallback, boolean unsigned) {
        if (s == null) return null;
        String lo = s.toLowerCase(java.util.Locale.ROOT);
        // R153: wchar_t must be matched BEFORE the generic "char"
        // check below — CDT's wchar_t.toString() is the literal
        // string "wchar_t" which contains the substring "char",
        // so the pre-R153 check would map wchar_t to CHAR (1 byte)
        // instead of WCHAR (4 bytes). That mismatch silently broke
        // the GEP size arithmetic for every wide-char Juliet test
        // (e.g. CWE-78 / CWE-36 / CWE-134 __wchar_t_*_w32 files,
        // where `data` is `wchar_t*` and `data + dataLen` is a
        // 4-byte stride) and made taint propagation through
        // `(char *)(data + dataLen)` casts produce wrong memory
        // locations. The Kind-enum fallback path was already
        // correct (eWChar → WCHAR); the toString short-circuit
        // just needed a wchar_t check to run first.
        if (lo.contains("wchar_t") || lo.equals("wchar")) {
            return TacType.PrimitiveKind.WCHAR;
        }
        // Order matters: check "long long" before "long".
        if (lo.contains("long long") || lo.contains("__int64")) {
            return unsigned ? TacType.PrimitiveKind.ULONGLONG : TacType.PrimitiveKind.LONGLONG;
        }
        if (lo.contains("unsigned long") || (lo.contains("long") && !lo.contains("long long"))) {
            return unsigned ? TacType.PrimitiveKind.ULONG : TacType.PrimitiveKind.LONG;
        }
        if (lo.contains("unsigned short")) return TacType.PrimitiveKind.USHORT;
        if (lo.contains("short")) return TacType.PrimitiveKind.SHORT;
        if (lo.contains("unsigned char")) return TacType.PrimitiveKind.UCHAR;
        if (lo.equals("char") || lo.contains("char")) return TacType.PrimitiveKind.CHAR;
        if (lo.contains("__int128")) return TacType.PrimitiveKind.INT128;
        if (lo.contains("double")) return TacType.PrimitiveKind.DOUBLE;
        if (lo.contains("long double")) return TacType.PrimitiveKind.LONGDOUBLE;
        if (lo.contains("float")) return TacType.PrimitiveKind.FLOAT;
        if (lo.contains("bool")) return TacType.PrimitiveKind.BOOL;
        return null;
    }

    /** R52: size in bytes for our PrimitiveKind, used by the
     *  toString-driven fallback in {@link #mapBasic}. Mirrors
     *  the {@link TargetConfig#X86_64_LINUX} sizes so an int64_t
     *  reported as eInt still lands at 8 bytes. */
    private static int primitiveSize(TacType.PrimitiveKind k) {
        switch (k) {
            case BOOL: case CHAR: case SCHAR: case UCHAR: return 1;
            case CHAR16: case SHORT: case USHORT: case BFLOAT16: return 2;
            case CHAR32: case INT: case UINT: case WCHAR: case FLOAT: case HALF: return 4;
            case LONG: case ULONG: case LONGLONG: case ULONGLONG: case DOUBLE: return 8;
            case INT128: case LONGDOUBLE: case FLOAT128: return 16;
            default: return 0;
        }
    }

    private TacType.Primitive mapCppBasic(ICPPBasicType cbt) {
        IBasicType.Kind k = cbt.getKind();
        // R52: same toString-driven fix-up as mapBasic — the C++
        // parser also mis-reports Kind for some typedef bodies.
        String s = cbt.toString();
        TacType.PrimitiveKind kk = kindFromToString(s, k, cbt.isUnsigned());
        if (kk != null) return newPrimitive(kk, primitiveSize(kk));
        return newPrimitive(toPrimitiveKind(k, cbt.isUnsigned()), sizeOfBasicKind(k));
    }

    /**
     * R13: map CDT {@code struct}/{@code union} types to {@link TacType.Struct}
     * with recursive field-type mapping and a non-zero {@code sizeBytes()}.
     * The size walks the fields once and falls back to 0 if the layout
     * cannot be fully resolved (e.g. unknown field via opaque pointer).
     *
     * <p>R284: a {@code union} maps to {@link TacType.Union} instead, and
     * its size is that of its largest member rather than the sum - the
     * members share one storage slot.</p>
     */
    private TacType mapComposite(ICompositeType ct) {
        if (ct == null) return TacType.UNKNOWN;
        String name = "<anon>";
        try {
            char[] n = ct.getNameCharArray();
            if (n != null && n.length > 0) name = new String(n);
        } catch (Throwable ignored) { }
        IField[] fields;
        try { fields = ct.getFields(); } catch (Throwable t) { return TacType.UNKNOWN; }
        if (fields == null) fields = new IField[0];

        // R284: a union is an aggregate of its own, not a struct.
        boolean isUnion = false;
        try {
            isUnion = ct.getKey() == org.eclipse.cdt.core.dom.ast.ICompositeType.k_union;
        } catch (Throwable ignored) { }

        // R607: under this project's index-less parse (the parser is
        // handed `index=null` and an empty-files provider) CDT's
        // IType.getFields() comes back EMPTY even for structs whose
        // members are fully present in the AST — the member bindings
        // are not resolved on the type object. The AST itself is
        // authoritative, so fall back to the layout harvested by
        // {@link #harvestStructLayouts(IASTTranslationUnit)}.
        //
        // Without this the TAC type was `struct S{}` for every struct:
        //   * every field of every struct aliased field 0 (the frontend
        //     hard-coded index 0), and
        //   * every struct reported sizeBytes == 8, so sizeof(struct S)
        //     was wrong for anything but a single-pointer struct.
        if (fields.length == 0) {
            StructLayout layout = structLayouts.get(name);
            if (layout != null) {
                return mapLayout(layout);
            }
        }

        List<TacType> fieldTypes = new ArrayList<>(fields.length);
        List<String> fieldNames = new ArrayList<>(fields.length);
        long totalSize = 0L;
        int maxSize = 0;
        int realFieldCount = 0;
        for (IField f : fields) {
            if (f == null) continue;
            String fn;
            try { fn = new String(f.getNameCharArray()); } catch (Throwable t) { fn = "?"; }
            if (fn == null || fn.isEmpty()) continue;
            TacType ft = TacType.UNKNOWN;
            try { ft = fromCDTType(f.getType()); } catch (Throwable t) { ft = TacType.UNKNOWN; }
            int fsz = ft.sizeBytes();
            if (fsz <= 0) {
                // R14.2: defeat unknown members with POINTER_MIN when on
                // 64-bit — otherwise a single opaque field collapses the
                // struct's reported size to just the resolvable members.
                if (TargetConfig.X86_64_LINUX.equals(targetConfig)) fsz = 8;
                else fsz = 4;
            }
            totalSize += fsz;
            maxSize = Math.max(maxSize, fsz);
            realFieldCount++;
            fieldTypes.add(ft);
            fieldNames.add(fn);
        }
        if (realFieldCount == 0) {
            // No resolvable fields at all — give the struct at least
            // a pointer's worth of size, otherwise sizeof collapses
            // to 0 and downstream memcpy/struct-size checks are wrong.
            totalSize = (TargetConfig.X86_64_LINUX.equals(targetConfig)) ? 8 : 4;
            maxSize = (int) totalSize;
        }
        if (isUnion) {
            return new TacType.Union(name, fieldTypes, fieldNames, maxSize);
        }
        return new TacType.Struct(name, fieldTypes, fieldNames, (int) totalSize);
    }

    /**
     * Build a {@link Primitive} using the {@link TargetConfig}'s size
     * for the kind when available, otherwise the CDT-supplied size.
     */
    private Primitive newPrimitive(PrimitiveKind kind, int cdtSize) {
        int fromConfig = targetConfig.sizeOf(kind);
        int size = fromConfig > 0 ? fromConfig : cdtSize;
        return new Primitive(kind, size);
    }

    /** Map CDT basic-type kinds to our PrimitiveKind. */
    private static TacType.PrimitiveKind toPrimitiveKind(IBasicType.Kind k, boolean unsigned) {
        if (k == null) return TacType.PrimitiveKind.INT;
        String name = k.name();
        if (name.equals("eBoolean")) return TacType.PrimitiveKind.BOOL;
        if (name.equals("eChar"))    return TacType.PrimitiveKind.CHAR;
        if (name.equals("eChar16"))  return TacType.PrimitiveKind.CHAR16;
        if (name.equals("eChar32"))  return TacType.PrimitiveKind.CHAR32;
        if (name.equals("eWChar"))   return TacType.PrimitiveKind.WCHAR;
        if (name.equals("eInt"))     return unsigned ? TacType.PrimitiveKind.UINT : TacType.PrimitiveKind.INT;
        if (name.equals("eShort"))   return unsigned ? TacType.PrimitiveKind.USHORT : TacType.PrimitiveKind.SHORT;
        if (name.equals("eLong"))    return unsigned ? TacType.PrimitiveKind.ULONG : TacType.PrimitiveKind.LONG;
        if (name.equals("eLongLong"))return unsigned ? TacType.PrimitiveKind.ULONGLONG : TacType.PrimitiveKind.LONGLONG;
        if (name.equals("eInt128"))  return TacType.PrimitiveKind.INT128;
        if (name.equals("eFloat"))   return TacType.PrimitiveKind.FLOAT;
        if (name.equals("eDouble"))  return TacType.PrimitiveKind.DOUBLE;
        if (name.equals("eLongDouble")) return TacType.PrimitiveKind.LONGDOUBLE;
        if (name.equals("eFloat128"))return TacType.PrimitiveKind.FLOAT128;
        if (name.equals("eHalf"))    return TacType.PrimitiveKind.HALF;
        return TacType.PrimitiveKind.INT;
    }

    /** Best-effort size in bytes for the CDT basic-kind. */
    private static int sizeOfBasicKind(IBasicType.Kind k) {
        if (k == null) return 0;
        switch (k.name()) {
            case "eBoolean":
            case "eChar":        return 1;
            case "eChar16":      return 2;
            case "eChar32":      return 4;
            case "eWChar":       return 4;
            case "eShort":       return 2;
            case "eInt":         return 4;
            case "eLong":        return 8;
            case "eLongLong":    return 8;
            case "eInt128":      return 16;
            case "eFloat":       return 4;
            case "eDouble":      return 8;
            case "eLongDouble":  return 16;
            case "eFloat128":    return 16;
            case "eHalf":        return 2;
            default:             return 0;
        }
    }

    private TacType wrap(TacType inner, boolean isConst, boolean isVolatile, boolean isRestrict) {
        if (!isConst && !isVolatile && !isRestrict) return inner;
        java.util.Set<TacType.Qualifier> qs = new java.util.LinkedHashSet<>();
        if (isConst)    qs.add(TacType.Qualifier.CONST);
        if (isVolatile) qs.add(TacType.Qualifier.VOLATILE);
        if (isRestrict) qs.add(TacType.Qualifier.RESTRICT);
        return new Qualified(qs, inner);
    }

    /** Convert a TAC type back to a printable CDT representation. */
    public String toCDTType(TacType t) {
        return t == null ? "?" : t.toString();
    }

    /**
     * Best-effort extraction of the constant array length declared on an
     * {@code IArrayType}. Returns 0 when the length is unknown.
     *
     * <p>Recognises the common forms found in real C code:
     * <ul>
     *   <li>Constant value: {@code char buf[16]} → 16</li>
     *   <li>Integer literal via {@code IValue}/{@code IASTExpression}</li>
     *   <li>Macro reference: returns 0 (handled at macro resolution layer)</li>
     *   <li>Undefined / dynamic length: 0 (defensive default)</li>
     * </ul>
     */
    private static long extractArrayLength(org.eclipse.cdt.core.dom.ast.IArrayType at) {
        if (at == null) return 0L;
        // Path 1: IValue (numeric form already folded by CDT)
        try {
            org.eclipse.cdt.core.dom.ast.IValue v = at.getSize();
            if (v != null) {
                Number n = v.numberValue();
                if (n != null) return n.longValue();
                Long l = v.numericalValue();
                if (l != null) return l;
            }
        } catch (Throwable ignored) { }
        // Path 2: AST expression from getArraySizeExpression()
        try {
            IASTExpression expr = at.getArraySizeExpression();
            if (expr instanceof IASTLiteralExpression lit) {
                return constantFromLiteral(lit);
            }
            // Path 3: parse the raw signature (e.g. "[16]" → "16")
            String raw = expr == null ? null : expr.getRawSignature();
            if (raw != null) {
                raw = raw.trim();
                if (raw.startsWith("[") && raw.endsWith("]")) {
                    raw = raw.substring(1, raw.length() - 1).trim();
                }
                try {
                    return Long.parseLong(raw);
                } catch (NumberFormatException nfe) {
                    // Try as char literal "'A'" — strip quotes
                    if (raw.length() >= 3 && raw.charAt(0) == '\'' && raw.charAt(raw.length() - 1) == '\'') {
                        String inside = raw.substring(1, raw.length() - 1);
                        if (inside.length() == 1) return (long) inside.charAt(0);
                    }
                    return 0L;
                }
            }
        } catch (Throwable ignored) { }
        return 0L;
    }

    private static long constantFromLiteral(IASTLiteralExpression lit) {
        if (lit == null) return 0L;
        switch (lit.getKind()) {
            case IASTLiteralExpression.lk_integer_constant: {
                char[] v = lit.getValue();
                if (v == null) return 0L;
                String s = new String(v);
                // Strip C/C++ integer suffix (u, U, l, L, ll, LL, ul, lu)
                int end = s.length();
                while (end > 0) {
                    char c = s.charAt(end - 1);
                    if (c == 'u' || c == 'U' || c == 'l' || c == 'L') end--;
                    else break;
                }
                s = s.substring(0, end);
                try { return Long.decode(s); } catch (NumberFormatException e) { return 0L; }
            }
            case IASTLiteralExpression.lk_char_constant: {
                char[] v = lit.getValue();
                if (v == null || v.length == 0) return 0L;
                return (long) v[0];
            }
            default:
                return 0L;
        }
    }
}