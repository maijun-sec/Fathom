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
package io.github.maijunsec.fathom.clang.translate;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import io.github.maijunsec.fathom.clang.ast.AstType;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * Maps the compact Clang type encoding onto the backend-neutral
 * {@link TacType} IR.
 *
 * <p>The Clang sidecar already emits a cycle-free type tree (a
 * self-referential struct collapses its recursive reference to a
 * field-less shell), so the mapping here is a plain structural
 * translation.  A second guard is kept anyway: a record whose harvested
 * layout refers back to itself must not send the mapper into infinite
 * recursion.</p>
 */
public final class ClangTypeMapper {

    /** One harvested record layout. */
    private record Layout(String name, String kind, List<String> fieldNames,
                           List<AstType> fieldTypes, int size,
                           List<String> bases) {}

    private final Map<String, Layout> layouts = new HashMap<>();
    /** Records currently being mapped — guards against type cycles. */
    private final Set<String> mapping = new HashSet<>();
    /** R235: the ordinals handed out for members of an unknown layout. */
    private final io.github.maijunsec.fathom.tac.ir.FieldOrdinals fieldOrdinals =
            new io.github.maijunsec.fathom.tac.ir.FieldOrdinals();

    /**
     * Record the layouts the sidecar harvested for the whole translation
     * unit (including the ones declared in included headers).
     */
    public void harvest(JsonObject records) {
        if (records == null) {
            return;
        }
        for (Map.Entry<String, JsonElement> entry : records.entrySet()) {
            if (!entry.getValue().isJsonObject()) {
                continue;
            }
            JsonObject obj = entry.getValue().getAsJsonObject();
            String name = str(obj, "name", entry.getKey());
            String kind = str(obj, "kind", "struct");
            List<String> names = new ArrayList<>();
            List<AstType> types = new ArrayList<>();
            JsonElement fieldsEl = obj.get("fields");
            if (fieldsEl != null && fieldsEl.isJsonArray()) {
                for (JsonElement f : fieldsEl.getAsJsonArray()) {
                    if (!f.isJsonObject()) {
                        continue;
                    }
                    JsonObject fo = f.getAsJsonObject();
                    names.add(str(fo, "name", "?"));
                    types.add(AstType.of(fo.getAsJsonObject("type")));
                }
            }
            int size = intOf(obj, "size", 0);
            // R240: the base classes of a class, in declaration order.
            // The layout of a derived class is the base classes' layouts
            // followed by its own - that is where the inherited members
            // live.
            List<String> bases = new ArrayList<>();
            JsonElement basesEl = obj.get("bases");
            if (basesEl != null && basesEl.isJsonArray()) {
                for (JsonElement b : basesEl.getAsJsonArray()) {
                    if (b != null && b.isJsonPrimitive()) {
                        bases.add(b.getAsString());
                    }
                }
            }
            layouts.put(name, new Layout(name, kind, names, types,
                    Math.max(0, size), bases));
        }
    }

    /** The harvested layout of a record, or {@code null}. */
    public Layout layout(String name) {
        return name == null ? null : layouts.get(name);
    }

    /**
     * The TAC type of a harvested record, or {@code null} when the record
     * was never seen.
     *
     * <p>R240: the field list is the <em>flattened</em> layout — the base
     * classes' members first, then the record's own.  That is where the
     * inherited members actually live: a derived object holds its base
     * subobject at offset 0 and its own members after it.  Before this,
     * an inherited member was looked up in the derived class's own field
     * list, where it is not, and fell back to offset 0 — which made it
     * alias the first member.</p>
     */
    public TacType recordTypeOf(String name) {
        if (name == null) return null;
        Layout l = layouts.get(name);
        if (l == null) {
            return null;
        }
        List<TacType> types = new ArrayList<>();
        List<String> names = new ArrayList<>();
        for (Layout part : layoutChain(l, new HashSet<>())) {
            for (int i = 0; i < part.fieldTypes().size(); i++) {
                types.add(toTac(part.fieldTypes().get(i), 0));
                names.add(part.fieldNames().get(i));
            }
        }
        return "union".equals(l.kind())
                ? new TacType.Union(l.name(), types, names, l.size())
                : new TacType.Struct(l.name(), types, names, l.size());
    }

    /**
     * R240: the layouts whose members make up a record, base classes
     * first and the record itself last.
     *
     * <p>A derived object holds its base subobject at offset 0 and its
     * own members after it, so the members of the object are the base
     * classes' members followed by its own.  The {@code seen} set stops a
     * cycle (a class that somehow lists itself as a base) and a diamond
     * (the same base reached twice) from being counted twice.</p>
     */
    private List<Layout> layoutChain(Layout l, Set<String> seen) {
        List<Layout> out = new ArrayList<>();
        if (l == null || !seen.add(l.name())) {
            return out;
        }
        for (String base : l.bases()) {
            out.addAll(layoutChain(layouts.get(base), seen));
        }
        out.add(l);
        return out;
    }

    /** Convert a Clang type into the TAC type. */
    public TacType toTac(AstType t) {
        if (t == null) {
            return TacType.UNKNOWN;
        }
        return toTac(t, 0);
    }

    private TacType toTac(AstType t, int depth) {
        if (t == null || depth > 32) {
            return TacType.UNKNOWN;
        }
        switch (t.tag()) {
            case "void":
                return new TacType.Void();
            case "bool":
                return new TacType.Primitive(TacType.PrimitiveKind.BOOL, size(t, 1));
            case "char":
                return new TacType.Primitive(TacType.PrimitiveKind.CHAR, size(t, 1));
            case "uchar":
                return new TacType.Primitive(TacType.PrimitiveKind.UCHAR, size(t, 1));
            case "wchar":
                return new TacType.Primitive(TacType.PrimitiveKind.WCHAR, size(t, 4));
            case "char16":
                return new TacType.Primitive(TacType.PrimitiveKind.CHAR16, size(t, 2));
            case "char32":
                return new TacType.Primitive(TacType.PrimitiveKind.CHAR32, size(t, 4));
            case "short":
                return new TacType.Primitive(TacType.PrimitiveKind.SHORT, size(t, 2));
            case "ushort":
                return new TacType.Primitive(TacType.PrimitiveKind.USHORT, size(t, 2));
            case "int":
                return new TacType.Primitive(TacType.PrimitiveKind.INT, size(t, 4));
            case "uint":
                return new TacType.Primitive(TacType.PrimitiveKind.UINT, size(t, 4));
            case "long":
                return new TacType.Primitive(TacType.PrimitiveKind.LONG, size(t, 8));
            case "ulong":
                return new TacType.Primitive(TacType.PrimitiveKind.ULONG, size(t, 8));
            case "longlong":
                return new TacType.Primitive(TacType.PrimitiveKind.LONGLONG, size(t, 8));
            case "ulonglong":
                return new TacType.Primitive(TacType.PrimitiveKind.ULONGLONG, size(t, 8));
            case "int128":
                return new TacType.Primitive(TacType.PrimitiveKind.INT128, size(t, 16));
            case "uint128":
                return new TacType.Primitive(TacType.PrimitiveKind.INT128, size(t, 16));
            case "float":
                return new TacType.Primitive(TacType.PrimitiveKind.FLOAT, size(t, 4));
            case "double":
                return new TacType.Primitive(TacType.PrimitiveKind.DOUBLE, size(t, 8));
            case "ldouble":
                return new TacType.Primitive(TacType.PrimitiveKind.LONGDOUBLE, size(t, 12));
            case "nullptr":
                return new TacType.Pointer(new TacType.Void());
            case "ptr":
                return new TacType.Pointer(toTac(t.pointee(), depth + 1));
            case "blockptr":
                return new TacType.Pointer(toTac(t.pointee(), depth + 1));
            case "lref":
            case "rref":
                return new TacType.Reference(toTac(t.pointee(), depth + 1));
            case "array": {
                AstType elem = t.element();
                int len = t.size();
                return new TacType.Array(toTac(elem, depth + 1), Math.max(0, len));
            }
            case "record":
                return record(t, depth);
            case "enum":
                return new TacType.Enum(t.name(), Integer.MIN_VALUE, Integer.MAX_VALUE,
                        size(t, 4));
            case "typedef":
                return toTac(t.underlying(), depth + 1);
            case "func": {
                List<TacType> params = new ArrayList<>();
                JsonElement ps = t.json().get("params");
                if (ps != null && ps.isJsonArray()) {
                    for (JsonElement p : ps.getAsJsonArray()) {
                        params.add(toTac(AstType.of(p.getAsJsonObject()), depth + 1));
                    }
                }
                return new TacType.Function(toTac(t.result(), depth + 1), params);
            }
            case "memptr":
                return new TacType.MemberPointer(TacType.UNKNOWN, toTac(t.pointee(), depth + 1));
            case "complex":
                return new TacType.Complex(toTac(t.element(), depth + 1));
            case "vector":
                return new TacType.Vector(toTac(t.element(), depth + 1), 4);
            default:
                return TacType.UNKNOWN;
        }
    }

    private TacType record(AstType t, int depth) {
        String name = t.name();
        Layout layout = layouts.get(name);
        List<String> fieldNames;
        List<AstType> fieldTypes;
        int size;
        if (layout != null) {
            // R240: the members of a record are the base classes' members
            // first, then its own - that is the layout the object has.
            List<Layout> chain = layoutChain(layout, new HashSet<>());
            fieldNames = new ArrayList<>();
            fieldTypes = new ArrayList<>();
            for (Layout part : chain) {
                fieldNames.addAll(part.fieldNames());
                fieldTypes.addAll(part.fieldTypes());
            }
            size = layout.size();
        } else {
            fieldNames = new ArrayList<>();
            fieldTypes = new ArrayList<>();
            JsonElement fs = t.json().get("fields");
            if (fs != null && fs.isJsonArray()) {
                for (JsonElement f : fs.getAsJsonArray()) {
                    if (!f.isJsonObject()) {
                        continue;
                    }
                    JsonObject fo = f.getAsJsonObject();
                    fieldNames.add(str(fo, "name", "?"));
                    fieldTypes.add(AstType.of(fo.getAsJsonObject("type")));
                }
            }
            size = Math.max(0, t.size());
        }
        boolean isUnion = "union".equals(t.recordKind())
                || (layout != null && "union".equals(layout.kind()));
        if (name.isEmpty()) {
            name = "<anon>";
        }
        if (!mapping.add(name)) {
            // Recursive reference: hand out a field-less shell.
            return isUnion
                    ? new TacType.Union(name, List.of(), size)
                    : new TacType.Struct(name, List.of(), List.of(), size);
        }
        try {
            List<TacType> types = new ArrayList<>(fieldTypes.size());
            for (AstType ft : fieldTypes) {
                types.add(toTac(ft, depth + 1));
            }
            if (isUnion) {
                return new TacType.Union(name, types, fieldNames, size);
            }
            return new TacType.Struct(name, types, fieldNames, size);
        } finally {
            mapping.remove(name);
        }
    }

    /**
     * Resolve the ordinal of a field inside an aggregate, or {@code -1}
     * when the aggregate is not a struct / union or the field is unknown.
     *
     * <p>R235: a union is an aggregate like a struct, and its members are
     * named like a struct's.  Before R235 only a struct was considered, so
     * every union member resolved to {@code -1} and fell back to ordinal
     * {@code 0} &mdash; which made all members of the union alias.</p>
     */
    public static int lookupFieldOrdinal(TacType aggregate, String field) {
        return io.github.maijunsec.fathom.tac.ir.FieldOrdinals.lookup(aggregate, field);
    }

    /**
     * R235: the ordinal of a member inside its aggregate.
     *
     * <p>An exact position is returned when the harvested layout knows
     * it.  When it does not &mdash; an anonymous struct or union member, a
     * C++ base-class member whose base layout was not harvested, a record
     * the sidecar never saw &mdash; the member gets a synthetic ordinal of
     * its own, so that it does not alias member 0 the way every
     * unresolved member used to.</p>
     *
     * @return the ordinal, or {@code -1} when the member has no name.
     */
    public int fieldOrdinalOf(TacType aggregate, String field) {
        int idx = lookupFieldOrdinal(aggregate, field);
        if (idx >= 0) {
            return idx;
        }
        return fieldOrdinals.resolve(aggregate, field);
    }

    /** Peel a type down to the aggregate (struct / union) it describes. */
    public static TacType aggregateOf(TacType t) {
        TacType cur = t;
        for (int depth = 0; depth < 16 && cur != null; depth++) {
            if (cur instanceof TacType.Struct) {
                return cur;
            }
            if (cur instanceof TacType.Union) {
                return cur;
            }
            if (cur instanceof TacType.Qualified q) { cur = q.inner(); continue; }
            if (cur instanceof TacType.Atomic a) { cur = a.base(); continue; }
            if (cur instanceof TacType.Pointer p) { cur = p.pointee(); continue; }
            if (cur instanceof TacType.Reference r) { cur = r.referent(); continue; }
            return null;
        }
        return null;
    }

    private static int size(AstType t, int fallback) {
        int s = t.size();
        return s > 0 ? s : fallback;
    }

    private static String str(JsonObject o, String name, String def) {
        JsonElement e = o.get(name);
        return (e == null || e.isJsonNull()) ? def : e.getAsString();
    }

    private static int intOf(JsonObject o, String name, int def) {
        JsonElement e = o.get(name);
        if (e == null || e.isJsonNull()) {
            return def;
        }
        try {
            return e.getAsInt();
        } catch (RuntimeException ex) {
            return def;
        }
    }
}
