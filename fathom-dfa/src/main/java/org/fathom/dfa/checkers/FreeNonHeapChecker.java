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
package org.fathom.dfa.checkers;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;

import org.fathom.dfa.analyze.FactKind;
import org.fathom.dfa.analyze.DfaChecker;
import org.fathom.dfa.analyze.DfaFunctionState;
import org.fathom.dfa.analyze.DfaState;
import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;

/**
 * CWE-590 / CWE-761 / CWE-762: free of non-heap memory / wrong offset
 * / allocator mismatch.
 *
 * <h3>Strategy (v1 + R84)</h3>
 *
 * <p>Track the "allocation kind" of each pointer:</p>
 *
 * <ul>
 *   <li>{@code MALLOC}: a {@code Call} into the glibc allocator
 *       (alloc family: {@code malloc, calloc, realloc, strdup, ...}) or
 *       C++ {@code new/new[]}.</li>
 *   <li>{@code STACK}: a {@code Call} into the stack family
 *       ({@code alloca}) or a C-style {@code TacInstruction.Alloca}.</li>
 *   <li>{@code STATIC}: everything else (globals / parameters).</li>
 *   <li>{@code NEW}: C++ {@code new T} (scalar, non-array).</li>
 *   <li>{@code NEW_ARRAY}: C++ {@code new T[]} (array form).</li>
 * </ul>
 *
 * <h4>R84: C++ delete / delete[] ambiguity</h4>
 *
 * <p>The C++ TAC builder lowers both {@code delete} and {@code delete[]}
 * to {@link TacInstruction.Free} without preserving the bracket suffix.
 * This makes the form ambiguous at the IR level. R84 takes a
 * conservative split:</p>
 *
 * <ul>
 *   <li>{@code Free} on a {@code MALLOC}/{@code calloc}/{@code realloc}
 *       pointer is <em>always</em> a mismatch: C/C++ require
 *       {@code free()} for those, not {@code delete}/{@code delete[]}.</li>
 *   <li>{@code Free} on a {@code NEW} / {@code NEW_ARRAY} pointer is
 *       ambiguous (could be the correct {@code delete}/{@code delete[]},
 *       or the wrong one). R84 does <em>not</em> flag this case — the
 *       source-level distinction is lost at the IR boundary, and
 *       flagging would create false positives on the G2B Juliet
 *       variants ({@code new[]} + {@code delete[]}, which is correct).</li>
 *   <li>{@code Call} to {@code free} on a {@code NEW}/{@code NEW_ARRAY}
 *       pointer is a mismatch (C++ requires {@code delete}/{@code delete[]}).</li>
 *   <li>{@code Call} to {@code operator delete[]} on a {@code MALLOC}/
 *       {@code NEW} (non-array) pointer is a mismatch.</li>
 *   <li>{@code Call} to {@code operator delete} (no {@code []}) on a
 *       {@code NEW_ARRAY} pointer is a mismatch.</li>
 *   <li>{@code Free}/{@code Call} on a {@code STACK} / {@code STATIC}
 *       pointer is the CWE-590 case ("free of non-heap memory").</li>
 * </ul>
 *
 * <p>The v1 path also ignores the wrong-offset variant (CWE-761)
 * because that requires tracking the freed pointer's offset relative
 * to a base pointer. R84 adds a partial CWE-761 detection by
 * recognising {@code free(data + N)} and {@code free(&data[N])} as
 * the canonical "free of offset pointer" pattern; the {@code data++}
 * in a loop case is not yet handled (loop induction tracking is
 * out of scope).</p>
 */
public final class FreeNonHeapChecker extends DfaChecker {

    public enum AllocKind { MALLOC, STACK, STATIC, NEW, NEW_ARRAY, UNKNOWN }

    private final FactKind freeSinkKind = CommonKinds.FREE_SINK;

    private final Map<TacFunction, Map<String, AllocKind>> allocKindByFunction = new LinkedHashMap<>();

    /** R384: cross-function alloc-kind hint table. When the
     *  caller (e.g. Juliet CWE-590 {@code _51a bad()}) calls a
     *  callee (e.g. {@code _51b badSink}) passing a
     *  non-heap-allocated arg, the callee's parameter is
     *  UNKNOWN by default (R84) and the {@code free(data)}
     *  sink check is skipped. The hint records the
     *  (callee name → param index → caller's arg kind) so
     *  {@link #postPass} can emit a deferred finding when the
     *  callee body actually frees the param.
     *
     *  <p>The table is built in {@link #initFunction} and
     *  consumed in {@link #postPass}. It's a
     *  {@code LinkedHashMap} for determinism and uses the
     *  callee's name (with the same SSA-stripping rules as
     *  the rest of the engine) as the key.</p> */
    private final Map<String, Map<Integer, AllocKind>>
            pendingCalleeParamKinds = new LinkedHashMap<>();

    /** R84: set of vars per function whose value has been modified
     *  by pointer arithmetic since allocation (e.g. via
     *  {@code data++} in a for-loop). Freeing such a var is the
     *  CWE-761 pattern. The CWE-761 check is heuristic — true
     *  offset tracking would also handle cases like
     *  {@code free(data + 5)} where the arg is computed inline at
     *  the free site (the CWE-761 arg-side check in
     *  {@link #isPointerArithmeticArg} handles that). */
    private final Map<TacFunction, Set<String>> advancedVarsByFunction = new LinkedHashMap<>();

    public FreeNonHeapChecker() {
        declareKinds(freeSinkKind);
    }

    @Override public String id() { return "FreeNonHeap"; }
    @Override public String description() {
        return "CWE-590 / CWE-761 / CWE-762: free of non-heap / wrong offset / allocator mismatch";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.HIGH; }

    @Override public Set<FactKind> readKinds() { return Set.of(freeSinkKind); }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        Set<String> alloc = SinkFamilyRegistry.defaults().family("alloc");
        Map<String, AllocKind> map = new LinkedHashMap<>();
        // R84: track the set of vars that have been modified by
        // pointer arithmetic (e.g. `data = data + 1` from
        // `data++`, or `data = data + k` from `data += k`).
        // Freeing such a var is the CWE-761 pattern (free of
        // pointer not at start of buffer). The TAC builder
        // lowers the increment to an Assign whose source is
        // a BinaryOp (PLUS / MINUS) of the same var.
        Set<String> advancedVars = new HashSet<>();

        // R384: collect cross-function alloc-kind hints. When
        // a Call site passes an arg with a non-UNKNOWN
        // non-heap kind (STACK / STATIC / NEW / NEW_ARRAY),
        // record the (callee name → arg index → kind) for the
        // postPass to consume. The callee's parameter map is
        // built before this caller runs (RPO), so the postPass
        // is the only safe time to emit findings against the
        // callee's free() of that param.
        // Skip the case where the arg is the result of a free-
        // returning call (e.g. `data = realloc(data, n)`)
        // because the kind after the call is what matters;
        // here the source `data` is the pre-call kind, which
        // is the conservative choice.
        Map<String, Map<Integer, AllocKind>> localHints =
                new LinkedHashMap<>();
        // First pass: build producerByName (R84 self-advance
        // detection).
        // R84: pre-pass to build a map from TacVar name (with SSA
        // version) → producing instruction. We need this to detect
        // the `p = p + k` pattern: the Assign's source is a
        // TacVar (the result of the BinaryOp), and the BinaryOp
        // is found by following the versioned name back to the
        // instruction that produced it.
        Map<String, TacInstruction> producerByName = new LinkedHashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp) {
                    TacInstruction.BinaryOp bo = (TacInstruction.BinaryOp) ins;
                    if (bo.target() instanceof TacOperand.TacVar) {
                        producerByName.put(((TacOperand.TacVar) bo.target()).name(), ins);
                    }
                } else if (ins instanceof TacInstruction.GetElementPtr) {
                    TacInstruction.GetElementPtr gep = (TacInstruction.GetElementPtr) ins;
                    if (gep.target() instanceof TacOperand.TacVar) {
                        producerByName.put(((TacOperand.TacVar) gep.target()).name(), ins);
                    }
                }
            }
        }
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Alloca a) {
                    map.put(a.target().name(), AllocKind.STACK);
                } else if (ins instanceof TacInstruction.Alloc al
                        && al.target() instanceof TacOperand.TacVar dst) {
                    // R13: C++ `new T` lowers to TacInstruction.Alloc
                    // (capital A). ctorArgs carry the initializers;
                    // the type name distinguishes array vs scalar.
                    // Scalars are tagged NEW, the "[]" array form is
                    // tagged NEW_ARRAY so a later delete[] mismatch
                    // can be flagged.
                    AllocKind kind = (al.typeName() != null && al.typeName().endsWith("[]"))
                            ? AllocKind.NEW_ARRAY
                            : AllocKind.NEW;
                    map.put(dst.name(), kind);
                } else if (ins instanceof TacInstruction.Call c
                        && c.target() instanceof TacOperand.TacVar dst) {
                    String name = calleeName(c.function());
                    if (name == null) continue;
                    String lower = name.toLowerCase(java.util.Locale.ROOT);
                    while (lower.startsWith("_")) lower = lower.substring(1);
                    if (lower.startsWith("operator new[]")) {
                        map.put(dst.name(), AllocKind.NEW_ARRAY);
                    } else if (lower.startsWith("operator new")) {
                        map.put(dst.name(), AllocKind.NEW);
                    } else if (lower.equals("alloca") || lower.startsWith("alloca_")
                            || lower.equals("__builtin_alloca") || lower.startsWith("__builtin_alloca_")) {
                        // R8.B3 / R13: `alloca` belongs to the alloc
                        // family but allocates on the stack rather
                        // than the heap. Tagged STACK so a later
                        // free() can be marked as free-of-stack.
                        // The C/C++ IR builder may keep the macro's
                        // original case (`ALLOCA` / `_alloca`), so
                        // we lowercase before matching.
                        map.put(dst.name(), AllocKind.STACK);
                    } else if (matchesAny(alloc, name)) {
                        map.put(dst.name(), AllocKind.MALLOC);
                    }
                } else if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar dst) {
                    // p = q -> inherit q's alloc kind (by base name)
                    if (a.source() instanceof TacOperand.TacVar sv) {
                        AllocKind k = map.get(sv.name());
                        if (k != null) map.put(dst.name(), k);
                    }
                    // R84: detect self-advance pattern. The Assign's
                    // source can be either a TacVar (the versioned
                    // result of a BinaryOp) or directly a TacVar
                    // (when the TAC builder elides the temp). We
                    // check both shapes.
                    if (a.source() instanceof TacOperand.TacVar src) {
                        TacInstruction producer = producerByName.get(src.name());
                        if (producer instanceof TacInstruction.BinaryOp bo
                                && (bo.op() == org.fathom.tac.ir.BinaryOperator.PLUS
                                    || bo.op() == org.fathom.tac.ir.BinaryOperator.MINUS)) {
                            String baseName = stripSuffix(dst.name());
                            // Match the same base var on either side
                            // of the binary op.
                            boolean leftMatch = bo.left() instanceof TacOperand.TacVar lv
                                    && stripSuffix(lv.name()).equals(baseName);
                            boolean rightMatch = bo.right() instanceof TacOperand.TacVar rv
                                    && stripSuffix(rv.name()).equals(baseName);
                            if (leftMatch || rightMatch) {
                                advancedVars.add(baseName);
                            }
                        } else if (producer instanceof TacInstruction.GetElementPtr gep
                                && gep.base() instanceof TacOperand.TacVar bv
                                && stripSuffix(bv.name()).equals(stripSuffix(dst.name()))) {
                            advancedVars.add(stripSuffix(dst.name()));
                        }
                    }
                } else if (ins instanceof TacInstruction.Cast c
                        && c.target() instanceof TacOperand.TacVar dst
                        && c.source() instanceof TacOperand.TacVar sv) {
                    AllocKind k = map.get(sv.name());
                    if (k != null) map.put(dst.name(), k);
                }
                // R384: cross-function alloc-kind hint
                // collection. Run for EVERY Call instruction
                // (whether or not the Call has a target), to
                // collect the caller's arg kind for the
                // callee. The earlier "Call with target"
                // branch (line ~155) handles producer-side
                // kinds; this branch records the same kind
                // as a caller-side hint for the callee.
                if (ins instanceof TacInstruction.Call cc) {
                    String calleeNameStr = calleeName(cc.function());
                    if (calleeNameStr == null) continue;
                    java.util.Map<Integer, AllocKind> perArg =
                            localHints.computeIfAbsent(
                                    calleeNameStr,
                                    k -> new LinkedHashMap<>());
                    for (int ai = 0;
                            ai < cc.arguments().size(); ai++) {
                        TacOperand argOp = cc.arguments().get(ai);
                        if (!(argOp instanceof TacOperand.TacVar av)) {
                            continue;
                        }
                        AllocKind ak = map.get(av.name());
                        if (ak == null) continue;
                        if (ak == AllocKind.UNKNOWN) continue;
                        if (ak == AllocKind.MALLOC) continue;
                        perArg.put(ai, ak);
                    }
                }
            }
        }
        // Parameters: default UNKNOWN — we don't know the
        // caller's allocation kind; tagging them STATIC would
        // make every "good" function that frees a parameter
        // report a false positive.
        for (TacOperand.TacVar p : fn.parameters()) {
            map.putIfAbsent(p.name(), AllocKind.UNKNOWN);
        }
        allocKindByFunction.put(fn, map);
        advancedVarsByFunction.put(fn, advancedVars);
        // R384: merge local hints into the global table.
        // Use synchronized block because the engine may
        // run initFunction concurrently (R171a parallel
        // mode); the hint table is shared.
        synchronized (pendingCalleeParamKinds) {
            for (var e : localHints.entrySet()) {
                pendingCalleeParamKinds
                        .computeIfAbsent(e.getKey(),
                                k -> new LinkedHashMap<>())
                        .putAll(e.getValue());
            }
        }
    }

    @Override
    public void initState(DfaState s) {
        TacInstruction ins = s.instruction();
        if (ins instanceof TacInstruction.Free f
                && f.operand() instanceof TacOperand.TacVar) {
            s.annotate(freeSinkKind);
        } else if (ins instanceof TacInstruction.Call c
                && matchesAny(Set.of("free", "free_0", "_free",
                        "operator delete", "operator delete[]"),
                        calleeName(c.function()))
                && !c.arguments().isEmpty()) {
            s.annotate(freeSinkKind);
        }
    }

    @Override
    public void checkState(DfaState s, FindingReporter reporter) {
        // Per-finding handling is centralized in checkFunction
        // below, to keep the logic in one place.
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        Map<String, AllocKind> map = allocKindByFunction.get(fn);
        if (map == null) return;
        Set<String> deleteForms = Set.of("operator delete", "operator delete[]");
        Set<String> deleteArray = Set.of("operator delete[]");
        Set<String> advanced = advancedVarsByFunction.getOrDefault(fn, Set.of());
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand target = null;
                String callee = null;
                boolean isFreeIrr = false;
                if (ins instanceof TacInstruction.Free f) {
                    target = f.operand();
                    isFreeIrr = true;
                } else if (ins instanceof TacInstruction.Call c
                        && matchesAny(Set.of("free", "free_0", "_free",
                                "operator delete", "operator delete[]"),
                                calleeName(c.function()))
                        && !c.arguments().isEmpty()) {
                    target = c.arguments().get(0);
                    callee = calleeName(c.function());
                } else {
                    continue;
                }
                if (!(target instanceof TacOperand.TacVar tv)) continue;
                AllocKind kind = map.get(tv.name());
                if (kind == null) continue;
                String msg = null;
                if (kind == AllocKind.STACK || kind == AllocKind.STATIC) {
                    msg = "free() called on " + kind + " memory: " + tv.name();
                } else if (kind == AllocKind.UNKNOWN) {
                    // Parameters default to UNKNOWN; we can't
                    // confirm a heap allocation, so don't report.
                } else if (isFreeIrr && kind == AllocKind.MALLOC) {
                    // R84: C++ `delete` / `delete[]` (both lowered to
                    // TacInstruction.Free by the TAC builder) on a
                    // malloc/calloc/realloc result is ALWAYS a
                    // mismatch — those need `free()`. This is the
                    // CWE-762 s01 basic family (calloc/delete[]) and
                    // the calloc/delete (no []) sibling. The check
                    // is unambiguous because `free` is a Call, not a
                    // Free, so the only way a Free sees a MALLOC var
                    // is through a C++ delete expression — always
                    // wrong.
                    msg = "delete/delete[] called on non-heap (malloc/calloc) pointer: "
                            + tv.name();
                } else if (callee != null && deleteArray.contains(callee)
                        && (kind == AllocKind.MALLOC || kind == AllocKind.NEW)) {
                    msg = "delete[] called on non-array allocation: " + tv.name();
                } else if (callee != null && deleteForms.contains(callee)
                        && kind == AllocKind.NEW_ARRAY) {
                    msg = "delete (no []) called on new[] allocation: " + tv.name();
                } else if (callee != null && matchesAny(Set.of("free", "free_0", "_free"), callee)
                        && (kind == AllocKind.NEW || kind == AllocKind.NEW_ARRAY)) {
                    // R84: C `free()` on a C++ `new` / `new[]` pointer
                    // is a mismatch — C++ requires delete / delete[].
                    // The TAC builder lowers both delete forms to
                    // `TacInstruction.Free` (covered above), but a
                    // C-style `free()` call stays as a Call to
                    // `free`/`free_0`/`_free`. The Juliet CWE-762
                    // `new_free_*` and `new_array_free_*` families
                    // hit this branch.
                    msg = "free() called on C++ new/new[] allocation: " + tv.name();
                } else if (ins instanceof TacInstruction.Call c2
                        && isPointerArithmeticArg(c2.arguments().get(0))) {
                    // R84: CWE-761 partial — `free(data + N)` or
                    // `free(&data[N])` where `data` is a heap (MALLOC)
                    // pointer. The freed pointer is offset from the
                    // start of the buffer; `free()` requires the
                    // exact start address.
                    msg = "free() called on offset pointer (not at start of buffer): "
                            + tv.name();
                } else if (kind == AllocKind.MALLOC
                        && (advanced.contains(tv.name())
                            || advanced.contains(stripSuffix(tv.name())))) {
                    // R84: CWE-761 — the pointer was modified by
                    // `p = p + k` (e.g. `data++` in a for-loop
                    // increment), and the freed var is MALLOC.
                    // Stripping the SSA-version suffix is needed
                    // because `advanced` may record the var under
                    // its base name (the Assign's LHS), while
                    // the Free instruction sees a versioned name
                    // like `data_2`. `stripSuffix` handles both
                    // directions.
                    msg = "free() called on advanced pointer (not at start of buffer): "
                            + tv.name();
                }
                if (msg != null) {
                    reporter.report(new Finding(
                            Finding.Kind.SUSPICIOUS_PATH,
                            defaultSeverity(),
                            msg, fn, ins, null, null));
                }
            }
        }
    }

    @Override
    public void postPass(FindingReporter reporter) {
        // R384: cross-function alloc-kind resolution. The
        // initFunction pass left hints in
        // {@link #pendingCalleeParamKinds}. For each hinted
        // (callee name, arg index, kind), find the callee
        // function body, look for a `free()` / `delete` /
        // `delete[]` call on the corresponding formal
        // parameter, and emit a finding if the body's
        // existing check missed it (i.e. param kind is
        // UNKNOWN in the body). We do NOT mutate the body's
        // map because checkFunction has already run;
        // instead we directly inspect the callee body and
        // emit a finding with the original sink call site.
        // The hint table is cleared at the end so the next
        // engine run starts clean.
        synchronized (pendingCalleeParamKinds) {
            if (pendingCalleeParamKinds.isEmpty()) return;
            for (var entry : pendingCalleeParamKinds.entrySet()) {
                String calleeNameStr = entry.getKey();
                Map<Integer, AllocKind> argHints = entry.getValue();
                // Skip hints with no actual arg-kind
                // information (a Call to a void function
                // like free() leaves argHints empty).
                if (argHints.isEmpty()) continue;
                for (TacFunction calleeFn
                        : findFunctionsByName(calleeNameStr)) {
                    Map<String, AllocKind> calleeMap =
                            allocKindByFunction.get(calleeFn);
                    if (calleeMap == null) continue;
                    java.util.List<TacOperand.TacVar> params =
                            calleeFn.parameters();
                    if (params.isEmpty()) continue;
                    for (TacBasicBlock block : calleeFn.blocks()) {
                        for (TacInstruction ins : block.instructions()) {
                            TacOperand freeArg = null;
                            String freeCallee = null;
                            boolean isFreeIrr = false;
                            if (ins instanceof TacInstruction.Free f) {
                                freeArg = f.operand();
                                isFreeIrr = true;
                            } else if (ins instanceof TacInstruction.Call c
                                    && matchesAny(Set.of("free", "free_0",
                                            "_free", "operator delete",
                                            "operator delete[]"),
                                            calleeName(c.function()))
                                    && !c.arguments().isEmpty()) {
                                freeArg = c.arguments().get(0);
                                freeCallee = calleeName(c.function());
                            } else {
                                continue;
                            }
                            if (!(freeArg
                                    instanceof TacOperand.TacVar tv)) {
                                continue;
                            }
                            // Only consider frees of a
                            // parameter. Otherwise the
                            // intra-function check already
                            // covered it.
                            int matchedParamIdx = -1;
                            for (int pi = 0; pi < params.size(); pi++) {
                                if (params.get(pi).name().equals(
                                        stripSuffix(tv.name()))) {
                                    matchedParamIdx = pi;
                                    break;
                                }
                            }
                            if (matchedParamIdx < 0) continue;
                            AllocKind hintKind =
                                    argHints.get(matchedParamIdx);
                            if (hintKind == null) continue;
                            if (hintKind == AllocKind.UNKNOWN
                                    || hintKind == AllocKind.MALLOC) {
                                continue;
                            }
                            AllocKind bodyKind = calleeMap.get(
                                    tv.name());
                            if (bodyKind != null
                                    && bodyKind != AllocKind.UNKNOWN) {
                                // The body's check already
                                // handled this. Don't double-emit.
                                continue;
                            }
                            String msg = null;
                            if (hintKind == AllocKind.STACK
                                    || hintKind == AllocKind.STATIC) {
                                msg = "free() called on " + hintKind
                                        + " memory: " + tv.name();
                            } else {
                                // Some other non-heap kind
                                // (shouldn't happen with
                                // current AllocKind set).
                                continue;
                            }
                            reporter.report(new Finding(
                                    Finding.Kind.SUSPICIOUS_PATH,
                                    defaultSeverity(),
                                    msg, calleeFn, ins, null, null));
                        }
                    }
                }
            }
            pendingCalleeParamKinds.clear();
        }
    }

    /**
     * R384: find every {@link TacFunction} in the global store
     * whose name (post SSA-strip) matches {@code calleeName}.
     * The same trick as {@link ReverseTaintWalker#resolveCallee}
     * but operates on the store directly so we don't need the
     * CalleeResolver hook. Returns an empty list if no match.
     */
    private java.util.List<TacFunction> findFunctionsByName(
            String calleeName) {
        java.util.List<TacFunction> out = new java.util.ArrayList<>();
        if (calleeName == null) return out;
        for (TacFunction candidate : allocKindByFunction.keySet()) {
            if (candidate == null) continue;
            String n = candidate.name();
            if (n == null) continue;
            // Strip SSA-version suffix for comparison.
            String stripped = stripSuffix(n);
            if (stripped != null
                    && stripped.equals(calleeName)) {
                out.add(candidate);
            }
        }
        return out;
    }

    /** R84: detect the CWE-761 pattern of a pointer-arithmetic
     *  argument to free() — either {@code data + N} (a
     *  {@link TacInstruction.BinaryOp} with op=PLUS) or
     *  {@code &data[N]} (a {@link TacInstruction.GetElementPtr}).
     *  These are the canonical "free-of-offset" signatures; the
     *  simpler in-loop {@code data++} form is not handled because
     *  loop induction tracking is out of scope.
     *
     *  The argument here is a {@link TacOperand}, but the
     *  pointer-arithmetic instructions are {@link TacInstruction}s.
     *  The TAC builder reuses the temporary name {@code binop_N}
     *  (and {@code gep_N}) for every pointer-arithmetic result in
     *  a function, so a name-prefix check on the {@code TacVar} is
     *  a sufficient proxy for "this operand was produced by a
     *  pointer-arithmetic instruction". */
    private static boolean isPointerArithmeticArg(TacOperand arg) {
        if (arg == null) return false;
        if (arg instanceof TacOperand.TacVar tv) {
            String n = tv.name();
            return n.startsWith("binop") || n.startsWith("gep");
        }
        return false;
    }

    private static boolean matchesAny(Set<String> family, String name) {
        if (name == null) return false;
        for (String f : family) {
            if (name.equals(f) || name.startsWith(f + "_")) return true;
        }
        return false;
    }

    /** R84: strip the trailing SSA version suffix (e.g. {@code data_2}
     *  → {@code data}). Used to canonicalise var names when the
     *  instruction-level representation carries a version (Assign
     *  LHS after the versioned Assign was emitted) and the
     *  free-side representation doesn't. */
    private static String stripSuffix(String name) {
        if (name == null) return null;
        int idx = name.lastIndexOf('_');
        if (idx < 0) return name;
        String tail = name.substring(idx + 1);
        if (tail.isEmpty()) return name;
        boolean allDigits = true;
        for (int i = 0; i < tail.length(); i++) {
            if (!Character.isDigit(tail.charAt(i))) { allDigits = false; break; }
        }
        return allDigits ? name.substring(0, idx) : name;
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
}
