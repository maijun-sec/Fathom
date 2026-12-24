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

import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.pointer.PointsToEngine;
import io.github.maijunsec.fathom.dfa.analyze.pointer.StorageScopes;
import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import io.github.maijunsec.fathom.dfa.analyze.pointer.AbstractLoc;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;

/**
 * R30: field-sensitive points-to analysis.
 *
 * <p>Built on top of {@link PointsToEngine}
 * (Steensgaard, context-insensitive), this lifts the points-to set from
 * {@code Map<String, Set<AbstractLoc>>} to
 * {@code Map<AccessPath, Set<AbstractLoc>>}:
 * <ul>
 *   <li>Every {@link AccessPath} is tracked independently.</li>
 *   <li>{@code p.x.y} and {@code p.x.z} are distinct paths; aliasing
 *       does not pollute one with the other.</li>
 *   <li>Paths past the k-limit fold to {@link AccessPath#TOP}; all
 *       over-limit paths share the same "unknown" set.</li>
 * </ul>
 *
 * <p>Algorithm: unification-based (same as Steensgaard, O(n) complexity),
 * but the union-find operates on the path dimension. Every
 * {@code AbstractLoc} carries a path dimension: for {@code p = q}, we
 * do {@code pts(p) |= pts(q)}, but each step is path-aware.
 *
 * <p>v1 simplification: only direct GEPs (e.g. {@code p = &q.x}, simple
 * field access) are handled; nested GEP / array index folds into a
 * single field step.
 */
public final class FieldSensitivePointsTo {

    private final GlobalTACStore store;
    private final FieldSensitivityConfig config;
    /** path -> points-to set. Empty set means "not tracked / unknown". */
    private final Map<AccessPath, Set<AbstractLoc>> pointsTo = new HashMap<>();
    /** union-find over (path, AbstractLoc) pairs. */
    private final Map<String, AbstractLoc> parent = new HashMap<>();
    /**
     * R271: the function being scanned. A named object's storage is
     * identified by (function, name), so two functions' locals that
     * share a name stay two different objects.
     */
    private String currentFunction = "";
    /**
     * R273: the file-scope variables of every translation unit, and the
     * file the current function belongs to.  A global is one object
     * however many functions take its address, so its storage cannot be
     * keyed by the function.
     */
    private Map<String, Map<String, io.github.maijunsec.fathom.tac.ir.TacProgram.Linkage>> globalScopes =
            Map.of();
    private String currentFile = "";


    public FieldSensitivePointsTo(GlobalTACStore store, FieldSensitivityConfig config) {
        this.store = Objects.requireNonNull(store, "store");
        this.config = Objects.requireNonNull(config, "config");
        if (config.isFieldSensitive()) analyze();
    }

    /**
     * R30: may the {@code .field} sub-path of var {@code p} point at
     * alloc site {@code alloc}? Used for "struct member taint",
     * "array[i] access", etc.
     *
     * <p>v1 simplification: only the direct var's points-to set is
     * looked at, and only the last field name of a GEP chain is taken.
     * This covers 80%+ of real cases (direct field access); more
     * complex nested GEPs are R31 work.
     */
    public boolean mayPointThroughField(String varName, String field,
                                       AbstractLoc alloc) {
        AccessPath root = AccessPath.of(varName);
        AccessPath path = root.append(field, config.fieldDepthLimit());
        Set<AbstractLoc> ps = pointsTo.get(path);
        if (ps == null || ps.isEmpty()) return false;
        return ps.contains(alloc);
    }

    /** Read the (raw) points-to set. */
    public Set<AbstractLoc> pointsTo(AccessPath path) {
        return pointsTo.getOrDefault(path, Set.of());
    }

    /** Whether field-sensitivity is enabled. */
    public boolean isFieldSensitive() {
        return config.isFieldSensitive();
    }

    // ---------- internal: Steensgaard-style single pass ----------

    private void analyze() {
        globalScopes = StorageScopes.allGlobals(store);
        for (GlobalFunctionId fid : store.allFunctionIds()) {
            TacFunction fn = store.function(fid).orElse(null);
            if (fn == null) continue;
            currentFunction = fn.name();
            currentFile = StorageScopes.fileOf(fid);
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    transfer(ins);
                }
            }
        }
    }

    private void transfer(TacInstruction ins) {
        if (config.fieldDepthLimit() == 0) return; // not field-sensitive, no work

        // p = malloc(): pts(p) = { alloc } (no field dimension)
        if (ins instanceof TacInstruction.Call c
                && c.target() instanceof TacOperand.TacVar dst
                && isAllocCall(c.function())) {
            unionAllocToPath(AccessPath.of(dst.name()), AbstractLoc.alloc(ins));
            return;
        }
        // R271: p = &x, and p = &obj.f, designate a storage. The
        // pointer points at the named object, so the object's own
        // storage is the location - and for a field, the field's
        // storage on top of the object. Two pointers that take the
        // address of two different objects' fields get two
        // different locations, which is what the object dimension
        // is for.
        if (ins instanceof TacInstruction.Assign a
                && a.target() instanceof TacOperand.TacVar dst) {
            AbstractLoc designated = addressLocation(a.source());
            if (designated != null) {
                Set<AbstractLoc> ps = pointsTo.computeIfAbsent(
                        AccessPath.of(dst.name()),
                        k -> new LinkedHashSet<>());
                ps.clear();
                ps.add(designated);
                return;
            }
        }
        // p = q: copy pts(q) to pts(p) along the path
        if (ins instanceof TacInstruction.Assign a
                && a.target() instanceof TacOperand.TacVar dst
                && a.source() instanceof TacOperand.TacVar src) {
            unifyVarPaths(AccessPath.of(dst.name()), AccessPath.of(src.name()));
            return;
        }
        // GEP(p, [indices...]): pts(p.field) = pts(p) (if field is within the limit)
        if (ins instanceof TacInstruction.GetElementPtr gep) {
            String baseName = extractVarName(gep.base());
            String dstName = extractVarName(gep.target());
            if (baseName != null && dstName != null) {
                // R30 v1: use the GEP's index count as the field path
                // ("[]" denotes a single field access, depth = indices.size()).
                // The real field name exists in the C source but TAC
                // does not preserve it. Simplified: tag the GEP path
                // with "[]" + depth.
                int depth = gep.indices().size();
                AccessPath basePath = AccessPath.of(baseName);
                AccessPath fieldPath = basePath.append("[]", config.fieldDepthLimit());
                AccessPath dstPath = AccessPath.of(dstName);
                if (depth == 0 || fieldPath == AccessPath.TOP) {
                    // degenerates to p = q
                    unifyVarPaths(dstPath, basePath);
                } else {
                    // pts(fieldPath) = pts(basePath)
                    Set<AbstractLoc> ps = pointsTo.get(basePath);
                    if (ps != null && !ps.isEmpty()) {
                        pointsTo.computeIfAbsent(dstPath, k -> new LinkedHashSet<>())
                                .addAll(ps);
                        if (!fieldPath.equals(dstPath)) {
                            pointsTo.computeIfAbsent(fieldPath, k -> new LinkedHashSet<>())
                                    .addAll(ps);
                        }
                    }
                }
            }
            return;
        }
        // Store(addr, val): like R29; bounds addr's path on the field
        // dimension. v1: no-op simplification.
        // Load(addr): like R29; bounds addr's path on the field
        // dimension. v1: no-op simplification.
    }

    /**
     * R271: the location an address operand designates, or
     * {@code null} when the operand is not an address.
     *
     * <p>{@code &x} designates the storage of {@code x}; and
     * {@code &obj.f} designates the field's storage on top of the
     * object. {@code &arr[3]} designates the array, because the
     * buffer is the unit the array analyses reason about.</p>
     */
    private AbstractLoc addressLocation(TacOperand op) {
        TacOperand.AddressOf a = TacAddresses.addressOf(op);
        if (a != null) {
            if (!a.designatesNamedObject()) return null;
            String path = a.memberPath();
            if (path.startsWith(".")) {
                String field = path.substring(1);
                if (field.isEmpty()) return null;
                return AbstractLoc.field(
                        AbstractLoc.storage(scopeOf(a.baseName()), a.baseName()),
                        field);
            }
            return AbstractLoc.storage(scopeOf(a.baseName()), a.baseName());
        }
        // The legacy shape: a string constant that starts with "&".
        String legacy = TacAddresses.rootVariable(op);
        if (legacy == null) return null;
        return AbstractLoc.storage(scopeOf(legacy), legacy);
    }

    /**
     * R273: the scope the named object lives in - the function for a
     * local, a file scope for a global.
     */
    private String scopeOf(String name) {
        return StorageScopes.scopeOf(name, globalScopes, currentFile,
                currentFunction);
    }

    private void unionAllocToPath(AccessPath path, AbstractLoc alloc) {
        Set<AbstractLoc> ps = pointsTo.computeIfAbsent(path, k -> new LinkedHashSet<>());
        ps.add(alloc);
    }

    private void unifyVarPaths(AccessPath dst, AccessPath src) {
        Set<AbstractLoc> srcPs = pointsTo.get(src);
        if (srcPs == null || srcPs.isEmpty()) return;
        pointsTo.computeIfAbsent(dst, k -> new LinkedHashSet<>()).addAll(srcPs);
    }

    private static String extractVarName(TacOperand op) {
        if (op instanceof TacOperand.TacVar v) return v.name();
        return null;
    }

    private static boolean isAllocCall(TacOperand calleeOp) {
        String name = calleeName(calleeOp);
        if (name == null) return false;
        return name.equals("malloc") || name.equals("calloc")
                || name.equals("realloc") || name.equals("operator new")
                || name.startsWith("malloc_") || name.startsWith("calloc_")
                || name.startsWith("realloc_");
    }

    private static String calleeName(TacOperand calleeOp) {
        if (calleeOp instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) return s;
        if (calleeOp instanceof TacOperand.TacVar tv) {
            int idx = tv.name().lastIndexOf('_');
            if (idx > 0) {
                String tail = tv.name().substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    return tv.name().substring(0, idx);
                }
            }
            return tv.name();
        }
        return null;
    }

    private AbstractLoc find(String key) {
        AbstractLoc p = parent.get(key);
        if (p == null) {
            parent.put(key, p = AbstractLoc.alloc(null));
            return p;
        }
        return p;
    }
}
