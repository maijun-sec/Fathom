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

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;
import org.fathom.tac.ir.TacType;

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
 * <h4>R291: the delete / delete[] form is no longer lost</h4>
 *
 * <p>R291 keeps the bracket on {@link TacInstruction.Free}
 * ({@code arrayForm}) and marks an array allocation in the
 * {@link TacInstruction.Alloc} type name, so the two allocation forms
 * and the two release forms can be compared:</p>
 *
 * <ul>
 *   <li>{@code delete[]} on a scalar {@code new T} is a mismatch.</li>
 *   <li>{@code delete} on an array {@code new T[]} is a mismatch.</li>
 *   <li>{@code delete} on a scalar {@code new T} and {@code delete[]}
 *       on an array {@code new T[]} are the correct pairings and stay
 *       silent.</li>
 * </ul>
 *
 * <p>R291 also propagates the allocation kind across a call boundary:
 * a caller that hands a heap pointer to a callee tells the callee which
 * allocator owns it, so a {@code delete} of a {@code malloc} pointer
 * (or a {@code free} of a {@code new} pointer) is visible even when
 * the allocation and the release sit in different functions.</p>
 *
 * <h4>R294: a function pointer, and a C++ reference parameter</h4>
 *
 * <p>Two shapes of call were still invisible to the cross-function
 * view:</p>
 *
 * <ul>
 *   <li>a call through a <b>function pointer</b> names a variable, and
 *       the IR carries the function it points at as a string constant
 *       ({@code funcPtr = "badSink"}).  Resolving the pointer makes
 *       the call site reach the function it really calls - the Juliet
 *       CWE-762 flows 44 and 65 are that shape.</li>
 *   <li>a C++ <b>reference parameter</b> is the caller's own variable,
 *       so an assignment to it inside the callee changes what the
 *       caller holds.  The front end keeps the reference in the
 *       parameter's type ({@code char *&}), so the write is visible
 *       and the caller can learn the new pointer from it - the Juliet
 *       CWE-762 flows 43 and 62 are that shape.</li>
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

    /**
     * R291: how the memory was released.  The form is what decides
     * which allocation form the pointer may carry: {@code delete} and
     * {@code delete[]} are not interchangeable, and neither is
     * interchangeable with {@code free}.
     */
    private enum DeallocForm {
        /** {@code delete p} */
        DELETE,
        /** {@code delete[] p} */
        DELETE_ARRAY,
        /** {@code free(p)} */
        FREE,
        /** {@code operator delete(p)} */
        OPERATOR_DELETE,
        /** {@code operator delete[](p)} */
        OPERATOR_DELETE_ARRAY,
        /**
         * A C++ delete whose form could not be read.  The release is
         * then compatible with every allocation form: a wrong guess
         * would report a correct program.
         */
        UNKNOWN;

        /** The release form of an instruction, or {@code null} when the
         *  instruction does not release anything. */
        static DeallocForm of(TacInstruction ins) {
            if (ins instanceof TacInstruction.Free f) {
                if (!f.isFormKnown()) return UNKNOWN;
                return f.isArrayForm() ? DELETE_ARRAY : DELETE;
            }
            if (ins instanceof TacInstruction.Call c
                    && !c.arguments().isEmpty()) {
                String callee = calleeName(c.function());
                if (matchesAny(Set.of("free", "free_0", "_free"), callee)) {
                    return FREE;
                }
                if (matchesAny(Set.of("operator delete[]"), callee)) {
                    return OPERATOR_DELETE_ARRAY;
                }
                if (matchesAny(Set.of("operator delete"), callee)) {
                    return OPERATOR_DELETE;
                }
            }
            return null;
        }

        /** The released operand of an instruction, or {@code null}. */
        static TacOperand operandOf(TacInstruction ins) {
            if (ins instanceof TacInstruction.Free f) return f.operand();
            if (ins instanceof TacInstruction.Call c
                    && !c.arguments().isEmpty()) return c.arguments().get(0);
            return null;
        }
    }

    private final FactKind freeSinkKind = CommonKinds.FREE_SINK;

    /** R291: how many times the cross-function resolution may run
     *  before it is considered stable.  A pointer travels through at
     *  most a handful of functions, so a small bound is enough - and
     *  it keeps a pathological call graph from spinning. */
    private static final int MAX_RESOLUTION_ROUNDS = 16;

    private final Map<TacFunction, Map<String, AllocKind>> allocKindByFunction = new LinkedHashMap<>();

    /** R291: every call site of every analyzed function, with the
     *  <em>name</em> of the variable each argument reads.  The
     *  allocation kind of the argument is deliberately not resolved
     *  here: the argument may be a parameter whose own kind is only
     *  known once the call graph has been walked, so the resolution
     *  happens in {@link #postPass}. */
    private final Map<TacFunction, List<CallArgRef>> callArgsByFunction =
            new LinkedHashMap<>();

    /** R291: one argument of one call site. */
    private record CallArgRef(String calleeName, int argIndex, String argVarName) {}

    /** R293: the variable whose pointer a function hands back.
     *
     *  <p>A function that allocates and then returns the pointer
     *  ({@code char * f() { char * p = new char; return p; }}) tells
     *  its caller what the pointer is - but the caller only learns it
     *  across the call boundary, so the kind is resolved in
     *  {@link #postPass}.</p> */
    private final Map<TacFunction, String> returnSourceByFunction =
            new LinkedHashMap<>();

    /** R293: every call site whose result lands in a variable. */
    private final Map<TacFunction, List<CallResultRef>> callResultsByFunction =
            new LinkedHashMap<>();

    /** R293: one call result: the callee and the variable it lands in. */
    private record CallResultRef(String calleeName, String resultVarName) {}

    /** R294: the reference parameters of every analyzed function. */
    private final Map<TacFunction, ReferenceParams> referenceParamsByFunction =
            new LinkedHashMap<>();

    /**
     * R294: the reference parameters of a function, and what it writes
     * into them.
     *
     * <p>A C++ reference parameter <em>is</em> the caller's variable:
     * when the callee assigns to it, the caller's variable changes
     * too.  The front end keeps the reference in the parameter's type
     * ({@code char *&}), so the reference is visible in the IR even
     * though the assignment itself is lowered as an ordinary store.</p>
     */
    private static final class ReferenceParams {
        /** The base name of each reference parameter, by parameter index. */
        final Map<Integer, String> baseByIndex = new LinkedHashMap<>();
        /** The variable whose value is assigned to the parameter, by
         *  parameter index. */
        final Map<Integer, String> reboundFrom = new LinkedHashMap<>();
    }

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

        // R291: the call sites of this function, collected below and
        // published for the cross-function resolution in postPass.
        List<CallArgRef> callArgs = new ArrayList<>();
        // R293: the call sites whose result lands in a variable, and the
        // pointer this function hands back.
        List<CallResultRef> callResults = new ArrayList<>();
        String returnSource = null;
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
                    //
                    // R291: the array form is spelled `char[50]` (a
                    // constant bound) or `char[]` (a bound the
                    // translator could not fold), so the bracket -
                    // not the literal "[]" suffix - is what marks an
                    // array allocation.  The old `endsWith("[]")`
                    // test never matched the `char[50]` spelling and
                    // every `new T[N]` was tagged as a scalar.
                    AllocKind kind = isArrayAllocType(al.typeName())
                            ? AllocKind.NEW_ARRAY
                            : AllocKind.NEW;
                    map.put(dst.name(), kind);
                } else if (ins instanceof TacInstruction.Call c
                        && c.target() instanceof TacOperand.TacVar dst) {
                    String name = calleeName(c.function());
                    if (name == null) continue;
                    // R293: the result of the call carries the callee's
                    // return value into this function.  The kind is
                    // resolved in postPass - the callee may only learn
                    // it from its own caller.
                    //
                    // R294: the call may go through a function pointer,
                    // and then the callee is the function the pointer
                    // points at.
                    for (String resolved
                            : CalleeTargets.resolveCalleeNames(c, fn)) {
                        callResults.add(
                                new CallResultRef(resolved, dst.name()));
                    }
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
                } else if (ins instanceof TacInstruction.Return r
                        && r.value() instanceof TacOperand.TacVar rv) {
                    // R293: the pointer this function hands back.  Only
                    // the variable is recorded here; its kind is
                    // resolved across the call boundary in postPass.
                    if (returnSource == null) returnSource = rv.name();
                }
                // R291: record every call site, so the allocation
                // kind can be resolved across the call boundary in
                // postPass.  The kind of the argument is deliberately
                // NOT resolved here: the argument may be a parameter
                // whose own kind is only known after the call graph
                // has been walked (a pointer that travels through
                // several functions before it is released).
                if (ins instanceof TacInstruction.Call cc) {
                    // R294: the callee may be a function pointer, and
                    // the IR carries the function it points at - so the
                    // call site is recorded under the name of the
                    // function the call really reaches.
                    for (String calleeNameStr
                            : CalleeTargets.resolveCalleeNames(cc, fn)) {
                        for (int ai = 0;
                                ai < cc.arguments().size(); ai++) {
                            TacOperand argOp = cc.arguments().get(ai);
                            if (!(argOp instanceof TacOperand.TacVar av)) {
                                continue;
                            }
                            callArgs.add(new CallArgRef(
                                    calleeNameStr, ai, av.name()));
                        }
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

        // R294: the reference parameters of this function.  Only a
        // reference *to a pointer* can be rebound: for `T &obj` the
        // assignment writes the object's contents, it does not change
        // what the caller's variable points at.
        ReferenceParams referenceParams = new ReferenceParams();
        List<TacOperand.TacVar> params = fn.parameters();
        for (int i = 0; i < params.size(); i++) {
            TacType ptype = params.get(i).type();
            if (!(ptype instanceof TacType.Reference ref)) continue;
            if (!(ref.referent() instanceof TacType.Pointer)) continue;
            referenceParams.baseByIndex.put(i,
                    stripSuffix(params.get(i).name()));
        }
        // R294: the assignments that rebind them.  An assignment to a
        // reference parameter is a write through the caller's
        // variable, so the caller has to learn the new pointer from it.
        if (!referenceParams.baseByIndex.isEmpty()) {
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    TacOperand dst = null;
                    TacOperand src = null;
                    if (ins instanceof TacInstruction.Assign a) {
                        dst = a.target();
                        src = a.source();
                    } else if (ins instanceof TacInstruction.Cast c) {
                        dst = c.target();
                        src = c.source();
                    }
                    if (!(dst instanceof TacOperand.TacVar dv)
                            || !(src instanceof TacOperand.TacVar sv)) {
                        continue;
                    }
                    String base = stripSuffix(dv.name());
                    for (var e : referenceParams.baseByIndex.entrySet()) {
                        if (e.getValue().equals(base)) {
                            referenceParams.reboundFrom.putIfAbsent(
                                    e.getKey(), sv.name());
                        }
                    }
                }
            }
        }
        synchronized (referenceParamsByFunction) {
            referenceParamsByFunction.put(fn, referenceParams);
        }
        advancedVarsByFunction.put(fn, advancedVars);
        // R291: publish the call sites. Use a synchronized block
        // because the engine may run initFunction concurrently
        // (R171a parallel mode); the table is shared.
        synchronized (callArgsByFunction) {
            callArgsByFunction.put(fn, callArgs);
        }
        // R293: publish the returned pointer and the call results.
        synchronized (returnSourceByFunction) {
            if (returnSource != null) {
                returnSourceByFunction.put(fn, returnSource);
            }
        }
        synchronized (callResultsByFunction) {
            callResultsByFunction.put(fn, callResults);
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
        Set<String> advanced = advancedVarsByFunction.getOrDefault(fn, Set.of());
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                DeallocForm form = DeallocForm.of(ins);
                if (form == null) continue;
                TacOperand target = DeallocForm.operandOf(ins);
                if (!(target instanceof TacOperand.TacVar tv)) continue;
                AllocKind kind = map.get(tv.name());
                if (kind == null) continue;
                String msg = mismatchMessage(kind, form, tv.name());
                if (msg == null && kind == AllocKind.MALLOC
                        && form == DeallocForm.FREE) {
                    // R84: CWE-761 partial - `free(data + N)` or
                    // `free(&data[N])` where `data` is a heap (MALLOC)
                    // pointer, and `data++` in a for-loop. The freed
                    // pointer is offset from the start of the buffer;
                    // `free()` requires the exact start address.
                    // Stripping the SSA-version suffix is needed
                    // because `advanced` may record the var under
                    // its base name (the Assign's LHS), while the
                    // free site sees a versioned name like
                    // `data_2`. `stripSuffix` handles both
                    // directions.
                    if (isPointerArithmeticArg(target)) {
                        msg = "free() called on offset pointer (not at start of buffer): "
                                + tv.name();
                    } else if (advanced.contains(tv.name())
                            || advanced.contains(stripSuffix(tv.name()))) {
                        msg = "free() called on advanced pointer (not at start of buffer): "
                                + tv.name();
                    }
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
        // R291: cross-function alloc-kind resolution. A callee that
        // releases a pointer it received from a caller cannot know on
        // its own which allocator owns that pointer - the parameter
        // defaults to UNKNOWN. The call sites collected in
        // initFunction say who handed over what, so the parameter
        // kinds are resolved here and the mismatches the callee's own
        // body could not see are reported at the release site.
        //
        // R293: the same view has to cover the pointer that travels
        // the other way - the callee allocates and hands the pointer
        // back, and the caller releases it.
        Map<TacFunction, Map<String, AllocKind>> extraKinds = resolveKinds();
        reportCrossFunctionMismatches(reporter, extraKinds);
    }

    /**
     * R291/R293: the allocation kinds that only a cross-function view
     * can produce.
     *
     * <p>Three things travel across a call boundary:</p>
     * <ul>
     *   <li>a <b>parameter</b> - the caller hands a pointer over and the
     *       callee releases it;</li>
     *   <li>a <b>return value</b> - the callee allocates and hands the
     *       pointer back, and the caller releases it;</li>
     *   <li>a <b>call result</b> - the variable the call's return value
     *       lands in.</li>
     * </ul>
     *
     * <p>The resolution runs to a fixed point: a pointer that travels
     * through several functions before it is released only reaches the
     * last function after the intermediate ones have been resolved, so
     * one round over the call sites is not enough.</p>
     *
     * @return the kinds each function learned from outside its own body
     */
    private Map<TacFunction, Map<String, AllocKind>> resolveKinds() {
        Map<TacFunction, Map<String, AllocKind>> paramKinds =
                new LinkedHashMap<>();
        Map<TacFunction, Map<String, AllocKind>> callResultKinds =
                new LinkedHashMap<>();
        Map<TacFunction, AllocKind> returnKinds = new LinkedHashMap<>();
        // R294: the kind a function writes into a reference parameter,
        // and the kind that write hands back to the caller.
        Map<TacFunction, Map<Integer, AllocKind>> referenceWrites =
                new LinkedHashMap<>();
        Map<TacFunction, Map<String, AllocKind>> writeBackKinds =
                new LinkedHashMap<>();
        Map<String, List<TacFunction>> byName = indexByName();
        boolean changed = true;
        int rounds = 0;
        while (changed && rounds < MAX_RESOLUTION_ROUNDS) {
            changed = false;
            rounds++;
            for (var entry : callArgsByFunction.entrySet()) {
                TacFunction caller = entry.getKey();
                Map<String, AllocKind> local = allocKindByFunction.get(caller);
                if (local == null) continue;
                Map<String, AllocKind> callerParams = paramKinds.get(caller);
                for (CallArgRef ref : entry.getValue()) {
                    AllocKind kind = local.get(ref.argVarName());
                    if ((kind == null || kind == AllocKind.UNKNOWN)
                            && callerParams != null) {
                        kind = callerParams.get(ref.argVarName());
                    }
                    if (kind == null || kind == AllocKind.UNKNOWN) continue;
                    for (TacFunction callee : byName.getOrDefault(
                            ref.calleeName(), List.of())) {
                        List<TacOperand.TacVar> params = callee.parameters();
                        if (ref.argIndex() >= params.size()) continue;
                        String paramName = params.get(ref.argIndex()).name();
                        Map<String, AllocKind> kinds = paramKinds
                                .computeIfAbsent(callee,
                                        k -> new LinkedHashMap<>());
                        AllocKind current = kinds.get(paramName);
                        if (current == null || current == AllocKind.UNKNOWN) {
                            kinds.put(paramName, kind);
                            changed = true;
                        }
                    }
                }
            }
            // R293: the kind a function hands back.
            for (var entry : returnSourceByFunction.entrySet()) {
                TacFunction fn = entry.getKey();
                AllocKind kind = kindOf(fn, entry.getValue(),
                        paramKinds, callResultKinds, 0);
                if (kind == null || kind == AllocKind.UNKNOWN) continue;
                AllocKind current = returnKinds.get(fn);
                if (current == null || current == AllocKind.UNKNOWN) {
                    returnKinds.put(fn, kind);
                    changed = true;
                }
            }
            // R293: the kind a call site receives.
            for (var entry : callResultsByFunction.entrySet()) {
                TacFunction caller = entry.getKey();
                for (CallResultRef ref : entry.getValue()) {
                    for (TacFunction callee : byName.getOrDefault(
                            ref.calleeName(), List.of())) {
                        AllocKind kind = returnKinds.get(callee);
                        if (kind == null || kind == AllocKind.UNKNOWN) continue;
                        Map<String, AllocKind> kinds = callResultKinds
                                .computeIfAbsent(caller,
                                        k -> new LinkedHashMap<>());
                        AllocKind current = kinds.get(ref.resultVarName());
                        if (current == null || current == AllocKind.UNKNOWN) {
                            kinds.put(ref.resultVarName(), kind);
                            changed = true;
                        }
                    }
                }
            }
            // R294: the kind a function writes into a reference
            // parameter.  A reference parameter is the caller's own
            // variable, so the caller has to learn the pointer from
            // this edge.
            for (var entry : referenceParamsByFunction.entrySet()) {
                TacFunction fn = entry.getKey();
                for (var e : entry.getValue().reboundFrom.entrySet()) {
                    AllocKind kind = kindOf(fn, e.getValue(),
                            paramKinds, callResultKinds, 0);
                    if (kind == null || kind == AllocKind.UNKNOWN) continue;
                    Map<Integer, AllocKind> writes = referenceWrites
                            .computeIfAbsent(fn, k -> new LinkedHashMap<>());
                    AllocKind current = writes.get(e.getKey());
                    if (current == null || current == AllocKind.UNKNOWN) {
                        writes.put(e.getKey(), kind);
                        changed = true;
                    }
                }
            }
            // R294: the write reaches the caller.  The argument the
            // caller passed is the variable the callee rebound, so the
            // caller holds that pointer after the call.
            for (var entry : callArgsByFunction.entrySet()) {
                TacFunction caller = entry.getKey();
                for (CallArgRef ref : entry.getValue()) {
                    for (TacFunction callee : byName.getOrDefault(
                            ref.calleeName(), List.of())) {
                        Map<Integer, AllocKind> writes =
                                referenceWrites.get(callee);
                        if (writes == null) continue;
                        AllocKind kind = writes.get(ref.argIndex());
                        if (kind == null || kind == AllocKind.UNKNOWN) continue;
                        Map<String, AllocKind> kinds = writeBackKinds
                                .computeIfAbsent(caller,
                                        k -> new LinkedHashMap<>());
                        AllocKind current = kinds.get(ref.argVarName());
                        if (current == null || current == AllocKind.UNKNOWN) {
                            kinds.put(ref.argVarName(), kind);
                            changed = true;
                        }
                    }
                }
            }
        }
        Map<TacFunction, Map<String, AllocKind>> extra = new LinkedHashMap<>();
        for (var e : paramKinds.entrySet()) {
            extra.computeIfAbsent(e.getKey(), k -> new LinkedHashMap<>())
                    .putAll(e.getValue());
        }
        for (var e : callResultKinds.entrySet()) {
            extra.computeIfAbsent(e.getKey(), k -> new LinkedHashMap<>())
                    .putAll(e.getValue());
        }
        // R294: the kinds the caller learned from a callee's write
        // through a reference parameter.
        for (var e : writeBackKinds.entrySet()) {
            extra.computeIfAbsent(e.getKey(), k -> new LinkedHashMap<>())
                    .putAll(e.getValue());
        }
        return extra;
    }

    /**
     * R293: the allocation kind of a variable of a function, as far as
     * the cross-function view knows it.
     *
     * <p>The body's own kinds come first, then the kinds the function
     * received for a parameter or for a call result, and finally the
     * variable the name was copied from - the returned pointer is often
     * a copy of what the function received.</p>
     */
    private AllocKind kindOf(TacFunction fn, String varName,
                             Map<TacFunction, Map<String, AllocKind>> paramKinds,
                             Map<TacFunction, Map<String, AllocKind>> callResultKinds,
                             int depth) {
        if (depth > 4) return null;
        Map<String, AllocKind> local = allocKindByFunction.get(fn);
        AllocKind kind = local == null ? null : local.get(varName);
        if (kind == null || kind == AllocKind.UNKNOWN) {
            Map<String, AllocKind> p = paramKinds.get(fn);
            if (p != null) kind = p.get(varName);
        }
        if (kind == null || kind == AllocKind.UNKNOWN) {
            Map<String, AllocKind> c = callResultKinds.get(fn);
            if (c != null) kind = c.get(varName);
        }
        if (kind == null || kind == AllocKind.UNKNOWN) {
            String copyOf = copySource(fn, varName);
            if (copyOf != null && !copyOf.equals(varName)) {
                kind = kindOf(fn, copyOf, paramKinds, callResultKinds, depth + 1);
            }
        }
        return kind;
    }

    /**
     * R293: the variable a local was copied from, when the copy is the
     * last thing that happened to it.
     */
    private static String copySource(TacFunction fn, String varName) {
        String found = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand dst = null;
                TacOperand src = null;
                if (ins instanceof TacInstruction.Assign a) {
                    dst = a.target();
                    src = a.source();
                } else if (ins instanceof TacInstruction.Cast c) {
                    dst = c.target();
                    src = c.source();
                }
                if (dst instanceof TacOperand.TacVar d
                        && d.name().equals(varName)
                        && src instanceof TacOperand.TacVar s) {
                    found = s.name();
                }
            }
        }
        return found;
    }

    /**
     * R291/R293: report the mismatches a function could not see on its
     * own.
     *
     * <p>The finding lands on the function that holds the release: that
     * is where the mismatch is.  A release whose kind the function's
     * own body already knew is skipped - the body's own check reported
     * it.</p>
     */
    private void reportCrossFunctionMismatches(FindingReporter reporter,
            Map<TacFunction, Map<String, AllocKind>> extraKinds) {
        for (var entry : extraKinds.entrySet()) {
            TacFunction calleeFn = entry.getKey();
            Map<String, AllocKind> resolved = entry.getValue();
            if (resolved.isEmpty()) continue;
            Map<String, AllocKind> local = allocKindByFunction.get(calleeFn);
            if (local == null) continue;
            Map<String, AllocKind> effective =
                    effectiveKinds(calleeFn, local, resolved);
            for (TacBasicBlock block : calleeFn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    DeallocForm form = DeallocForm.of(ins);
                    if (form == null) continue;
                    TacOperand target = DeallocForm.operandOf(ins);
                    if (!(target instanceof TacOperand.TacVar tv)) continue;
                    AllocKind localKind = local.get(tv.name());
                    if (localKind != null
                            && localKind != AllocKind.UNKNOWN) {
                        // The body's own check already handled it.
                        continue;
                    }
                    AllocKind kind = effective.get(tv.name());
                    if (kind == null || kind == AllocKind.UNKNOWN) continue;
                    String msg = mismatchMessage(kind, form, tv.name());
                    if (msg == null) continue;
                    reporter.report(new Finding(
                            Finding.Kind.SUSPICIOUS_PATH,
                            defaultSeverity(),
                            msg, calleeFn, ins, null, null));
                }
            }
        }
    }

    /**
     * R291: the allocation kind of every variable of a function, with
     * the resolved parameter kinds folded in and the copies of a
     * parameter re-propagated.
     *
     * <p>A local copy of a parameter (`char *p = data; delete p;`)
     * inherits the parameter's kind, so the release of the copy is
     * seen as well.</p>
     */
    private static Map<String, AllocKind> effectiveKinds(TacFunction fn,
            Map<String, AllocKind> local,
            Map<String, AllocKind> paramKinds) {
        Map<String, AllocKind> out = new LinkedHashMap<>(local);
        for (var e : paramKinds.entrySet()) out.put(e.getKey(), e.getValue());
        boolean changed = true;
        int rounds = 0;
        while (changed && rounds < MAX_RESOLUTION_ROUNDS) {
            changed = false;
            rounds++;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    TacOperand.TacVar dst = null;
                    TacOperand src = null;
                    if (ins instanceof TacInstruction.Assign a) {
                        dst = a.target() instanceof TacOperand.TacVar d
                                ? d : null;
                        src = a.source();
                    } else if (ins instanceof TacInstruction.Cast c) {
                        dst = c.target() instanceof TacOperand.TacVar d
                                ? d : null;
                        src = c.source();
                    }
                    if (dst == null
                            || !(src instanceof TacOperand.TacVar sv)) {
                        continue;
                    }
                    AllocKind kind = out.get(sv.name());
                    if (kind == null || kind == AllocKind.UNKNOWN) continue;
                    AllocKind current = out.get(dst.name());
                    if (current == null || current == AllocKind.UNKNOWN) {
                        out.put(dst.name(), kind);
                        changed = true;
                    }
                }
            }
        }
        return out;
    }

    /**
     * R291: the mismatch message for an (allocation, release) pair, or
     * {@code null} when the pair is the correct one.
     *
     * <p>A C heap pointer ({@code malloc} / {@code calloc} /
     * {@code realloc}) is released with {@code free()}; a C++
     * {@code new T} with {@code delete}; a C++ {@code new T[]} with
     * {@code delete[]}. Every other combination is a CWE-762
     * mismatch.</p>
     */
    static String mismatchMessage(AllocKind kind, DeallocForm form,
            String varName) {
        switch (kind) {
            case STACK:
            case STATIC:
                return "free() called on " + kind + " memory: " + varName;
            case MALLOC:
                if (form == DeallocForm.FREE) return null;
                return "delete/delete[] called on non-heap (malloc/calloc) pointer: "
                        + varName;
            case NEW:
                switch (form) {
                    case DELETE:
                        return null;
                    case DELETE_ARRAY:
                        return "delete[] called on non-array new allocation: "
                                + varName;
                    case FREE:
                        return "free() called on C++ new/new[] allocation: "
                                + varName;
                    case OPERATOR_DELETE:
                        return null;
                    case OPERATOR_DELETE_ARRAY:
                        return "delete[] called on non-array allocation: "
                                + varName;
                    default:
                        return null;
                }
            case NEW_ARRAY:
                switch (form) {
                    case DELETE_ARRAY:
                        return null;
                    case DELETE:
                        return "delete (no []) called on new[] allocation: "
                                + varName;
                    case FREE:
                        return "free() called on C++ new/new[] allocation: "
                                + varName;
                    case OPERATOR_DELETE:
                        return "delete (no []) called on new[] allocation: "
                                + varName;
                    case OPERATOR_DELETE_ARRAY:
                        return null;
                    default:
                        return null;
                }
            default:
                // UNKNOWN: the caller's allocation is not known, so
                // nothing can be confirmed.
                return null;
        }
    }

    /**
     * R291: an array allocation spells its type with a bracket:
     * {@code char[50]} for a constant bound, {@code char[]} for a bound
     * the translator could not fold.
     */
    static boolean isArrayAllocType(String typeName) {
        return typeName != null && typeName.indexOf('[') >= 0;
    }

    /**
     * R384: find every {@link TacFunction} in the global store
     * whose name (post SSA-strip) matches {@code calleeName}.
     * The same trick as {@link ReverseTaintWalker#resolveCallee}
     * but operates on the store directly so we don't need the
     * CalleeResolver hook. Returns an empty list if no match.
     */
    /**
     * R291: the analyzed functions by their SSA-stripped name.
     *
     * <p>The index is built once per resolution: scanning every
     * analyzed function for every call site would make the
     * resolution quadratic in the size of the program, and a
     * codebase scan runs the checker over thousands of functions.</p>
     */
    private Map<String, List<TacFunction>> indexByName() {
        Map<String, List<TacFunction>> index = new LinkedHashMap<>();
        for (TacFunction candidate : allocKindByFunction.keySet()) {
            if (candidate == null) continue;
            String n = candidate.name();
            if (n == null) continue;
            // Strip the SSA-version suffix for comparison.
            String stripped = stripSuffix(n);
            if (stripped == null) continue;
            index.computeIfAbsent(stripped, k -> new ArrayList<>())
                    .add(candidate);
        }
        return index;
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
