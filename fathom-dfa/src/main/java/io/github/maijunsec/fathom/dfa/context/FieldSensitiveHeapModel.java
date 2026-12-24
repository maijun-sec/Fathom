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
package io.github.maijunsec.fathom.dfa.context;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.pointer.AbstractLoc;
import io.github.maijunsec.fathom.dfa.analyze.pointer.HeapModel;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;

/**
 * R30: field-sensitive heap model -- layers a field-path dimension on
 * top of {@link HeapModel}.
 *
 * <p>Key capabilities:
 * <ol>
 *   <li>Every {@link AbstractLoc} (alloc site) can be expanded along a
 *       field path: {@code obj.x.y} is an independent abstract sub-object.</li>
 *   <li>Within the k-limit: sub-objects are tracked precisely; beyond: they
 *       fold to {@link AccessPath#TOP}.</li>
 *   <li>For NullPtrDereferenceChecker: whether {@code p.x} is null is
 *       decided on {@code pts(p.x)} rather than {@code pts(p)}, avoiding
 *       "p is null but p.x looks safe" false positives.</li>
 *   <li>For UseAfterFreeChecker: use-after-free is decided strictly per
 *       sub-object, so {@code p.y} is still usable after {@code p.x} is freed.</li>
 * </ol>
 *
 * <p>v1 simplification: only two query entry points are exposed,
 * {@link #mayFieldBeNull(String, String)} and
 * {@link #mayAliasAtField(String, String, String, String)}; the
 * concrete field-dimension points-to is shared via
 * {@link FieldSensitivePointsTo}.
 */
public final class FieldSensitiveHeapModel {

    private final GlobalTACStore store;
    private final FieldSensitivePointsTo pointsTo;
    private final int fieldDepthLimit;
    /** field-path "freed" set -- alloc site + field -> freed? */
    private final Map<String, Boolean> freedFieldPaths = new LinkedHashMap<>();

    public FieldSensitiveHeapModel(GlobalTACStore store, FieldSensitivityConfig config) {
        this.store = Objects.requireNonNull(store, "store");
        this.fieldDepthLimit = config.fieldDepthLimit();
        // share the baseline PointsToEngine (used for heap-model dimension)
        this.pointsTo = new FieldSensitivePointsTo(store, config);
    }

    public FieldSensitivePointsTo pointsTo() { return pointsTo; }
    public int fieldDepthLimit() { return fieldDepthLimit; }

    /**
     * R30: check whether {@code var.field} may be null (conservatively
     * returns true -- actual null checks need var-level points-to; this
     * is the R30 v1 simplification).
     *
     * <p>R30 v1 semantics: if the points-to set of var.field is known
     * and every entry is an ALLOC, return false (definitely non-null);
     * otherwise conservatively return true.
     */
    public boolean mayFieldBeNull(String varName, String field) {
        if (!pointsTo.isFieldSensitive()) {
            // baseline behaviour: defer to HeapModel.isHeapAlloc
            return true;
        }
        AccessPath path = AccessPath.of(varName, field);
        Set<AbstractLoc> ps = pointsTo.pointsTo(path);
        if (ps.isEmpty()) return true; // unknown -> conservatively null
        // safe only if every entry is an alloc loc
        for (AbstractLoc loc : ps) {
            if (loc.kind() != AbstractLoc.Kind.ALLOC) return true;
        }
        return false;
    }

    /**
     * R30: check whether two var-fields may alias.
     * I.e., pts(p1.field1) intersect pts(p2.field2) is non-empty.
     */
    public boolean mayAliasAtField(String p1, String field1, String p2, String field2) {
        if (!pointsTo.isFieldSensitive()) return true; // conservative
        AccessPath path1 = AccessPath.of(p1, field1);
        AccessPath path2 = AccessPath.of(p2, field2);
        Set<AbstractLoc> s1 = pointsTo.pointsTo(path1);
        Set<AbstractLoc> s2 = pointsTo.pointsTo(path2);
        if (s1.isEmpty() || s2.isEmpty()) return true; // unknown -> conservative
        for (AbstractLoc a : s1) {
            if (s2.contains(a)) return true;
        }
        return false;
    }

    /**
     * R30: mark a field-path as freed. Subsequent
     * {@link #mayUseAfterFree} checks consult this set.
     * pathKey = {@code varName + "|" + field}.
     */
    public void markFreed(String varName, String field) {
        freedFieldPaths.put(pathKey(varName, field), Boolean.TRUE);
    }

    /**
     * R30: check whether var.field is a use-after-free.
     * I.e., it was previously markFreed with a matching pathKey, and
     * pts(var.field) is non-empty.
     */
    public boolean mayUseAfterFree(String varName, String field) {
        String key = pathKey(varName, field);
        if (!Boolean.TRUE.equals(freedFieldPaths.get(key))) return false;
        if (!pointsTo.isFieldSensitive()) return true; // conservative
        AccessPath path = AccessPath.of(varName, field);
        Set<AbstractLoc> ps = pointsTo.pointsTo(path);
        return !ps.isEmpty();
    }

    private static String pathKey(String varName, String field) {
        return varName + "|" + field;
    }
}
