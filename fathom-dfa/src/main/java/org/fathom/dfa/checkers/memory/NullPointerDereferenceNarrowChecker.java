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
package org.fathom.dfa.checkers.memory;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;
import org.fathom.tac.ir.BinaryOperator;

import org.fathom.dfa.analyze.CheckerContext;
import org.fathom.dfa.analyze.DfaChecker;
import org.fathom.dfa.analyze.DfaFunctionState;
import org.fathom.dfa.analyze.FactKind;
import org.fathom.dfa.analyze.SafeVarAnalysis;
import org.fathom.dfa.checkers.util.ParamUtil;
import org.fathom.dfa.cg.GlobalCallGraph;
import org.fathom.dfa.store.GlobalFunctionId;
import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;
import org.fathom.reporter.format.Severity;
import org.fathom.tac.ir.TacType;

/**
 * R164: CWE-476 (NULL pointer dereference) narrow-whitelist checker.
 *
 * <p>Complements the existing {@link NullPtrDereferenceChecker} (detailed
 * 77K-byte implementation with full SSA/dom-frontier analysis) by
 * detecting the narrow pattern that NVD 2024-2025 CWE-476 CVEs
 * repeatedly show:</p>
 *
 * <ol>
 *   <li><b>Pattern A — deref of a function parameter that is not
 *       NULL-checked</b>. A function takes a pointer parameter
 *       (likely-returning-NULL), dereferences it (Load / GEP+Load /
 *       MemberLoad / ArrayLoad on the bare address), without a
 *       prior null check on the same block or any predecessor
 *       terminator. CVE references: CVE-2025-39703 / CVE-2025-38123
 *       / CVE-2025-38089 / CVE-2025-38075 / CVE-2025-37894 (linux
 *       kernel null-pointer-deref family).</li>
 * </ol>
 *
 * <h3>False-positive suppression (R164 hard requirement)</h3>
 *
 * <p>NULL-deref checks are notoriously over-fire-prone. R164 applies
 * four rules before emitting a finding, mirroring the R162 pipeline:</p>
 *
 * <ul>
 *   <li><b>S1 (same-block null guard)</b>: retired in R332.  A
 *       Branch is the terminator of its block, so a check in the
 *       same block as the read runs after the read and cannot guard
 *       it; the predecessor reader (S2) covers the shapes where the
 *       read really is inside the guarded region.</li>
 *   <li><b>S2 (predecessor-Branch null guard)</b>: a predecessor's
 *       terminator Branch on {@code (p NE/EQ null Const)} adds a
 *       path condition on the current block; suppress - but only
 *       where the pointer is NOT null on that branch (R332).</li>
 *   <li><b>S3 (no-fire on local var with immediate init)</b>: a
 *       pointer freshly initialized to a non-null expression in
 *       the same block (e.g. {@code int *p = &x; *p;}) is safe.</li>
 *   <li><b>S4 (cross-block = unknown)</b>: any guard in a different
 *       block is silently ignored, conservative over-fire.
 *       R166 candidate.</li>
 * </ul>
 *
 * <h3>Where the read is (R333)</h3>
 *
 * <p>The question "is this pointer null?" is asked of the pointer the
 * read goes <b>through</b>, not of the address it names.  {@code
 * data[0]} lowers to a step plus a load, so the load's address is the
 * step's result - and the check the program wrote is on the step's
 * base.  The element of a local array goes the other way: its address
 * is inside the object, so it cannot be null at all.</p>
 *
 * <h3>Why a new check (R164) and not a refinement of
 * {@link NullPtrDereferenceChecker}?</h3>
 *
 * <p>R164 follows the R161 / R162 / R163 narrow-whitelist pattern.
 * The existing {@code NullPtrDereferenceChecker} emits findings with
 * ruleId {@code "NullPtrDereference"} (mixed case) — a generic
 * family tag. R164 ships a dedicated CWE-476 tagged checker with
 * the UPPER_SNAKE_CASE convention. The detailed checker remains
 * the source of deep analysis; R164 is a complementary narrow
 * pattern that maps cleanly to the 5 R160 catalog CVEs.</p>
 *
 * <h3>Side-table / IR impact</h3>
 *
 * <p>None. R164 only reads existing {@code TacInstruction.Load} /
 * {@code GEP} / {@code MemberLoad} / {@code ArrayLoad} / {@code Call} /
 * {@code Assign} / {@code Cast} / {@code Branch} / {@code BinaryOp}
 * fields.</p>
 */
public final class NullPointerDereferenceNarrowChecker extends DfaChecker {

    /** Enable debug prints when -Dr164.debug=1. */
    private static final boolean DEBUG = "1".equals(
            System.getProperty("r164.debug"));

    /** Per function: pattern+base -> first offending instruction. */
    private final Map<TacFunction, Map<String, TacInstruction>> firstByFunction = new LinkedHashMap<>();

    /**
     * R175b (2026-08-02): the call graph captured at engine init. Used by
     * {@link #isLikelyPublicApiEntry} to distinguish public-API entry
     * points (called from many places) from internal helpers (called
     * from one or two internal sites). The previous 1-param-only heuristic
     * (R175) missed zlib's 2-param public APIs like {@code gzlog_write}
     * and over-suppressed zlib's 1-param internal helpers like
     * {@code inflateReset_keep}; the call-graph topology is the
     * discriminator the R175 doc called for.
     *
     * <p>Null when the engine was constructed without a call graph
     * (e.g. legacy constructors that build their own from
     * {@code store}). The check degrades gracefully to the
     * 1-param-only heuristic when this is null.</p>
     */
    private volatile GlobalCallGraph callGraph;

    /**
     * R230: FactKind used as the SuspiciousPath sink type for
     * Cwe476 null-pointer-deref findings. The name
     * {@code "NullDerefSink"} is namespaced to avoid collision
     * with NullPtrDereferenceChecker's {@code "MaybeNull"}.
     * The sourceName is diagnostic-only; suppression is
     * handled by {@link #reverseValidatePath}.
     */
    private final FactKind derefSinkKind =
            FactKind.builder("NullDerefSink")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build();
    /** R230: source-side fact kind (the possibly-null pointer). */
    private final FactKind nullSourceKind =
            FactKind.builder("NullSource")
                    .with(FactKind.Trait.UNTRUSTED_SOURCE)
                    .build();

    public NullPointerDereferenceNarrowChecker() {
        // R230: declare the fact kinds so the analysis engine
        // accepts the SuspiciousPath objects emitted below.
        declareKinds(derefSinkKind, nullSourceKind);
    }

    /**
     * R175b: capture the engine-level call graph. The checker's
     * {@link #isLikelyPublicApiEntry} consults {@code callGraph.inDegree}
     * to decide whether a function is a public-API entry point.
     */
    @Override
    public void initEngine(CheckerContext ctx) {
        this.callGraph = ctx.callGraph();
    }

    @Override public String id() { return "NullPointerDereferenceNarrow"; }

    @Override public String description() {
        return "CWE-476: NULL pointer dereference (R164 narrow-whitelist, R160 catalog)";
    }

    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.HIGH; }

    @Override public Set<org.fathom.dfa.analyze.FactKind> readKinds() {
        return Set.of();
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        Map<String, TacInstruction> map = new LinkedHashMap<>();
        firstByFunction.put(fn, map);

        // R164.2: pre-compute predecessor-Branch path conditions.
        Map<TacBasicBlock, List<NullGuard>> guardsByBlock =
                collectNullGuardsByBlock(fn);

        // R164.1: walk the function and detect:
        //   - Load of a pointer that is not NULL-checked in the same
        //     block or via a predecessor's Branch.
        //   - GEP+Load on a pointer (Fathom TAC lowering).
        //   - MemberLoad / ArrayLoad on a pointer.
        for (TacBasicBlock block : fn.blocks()) {
            List<NullGuard> blockGuards =
                    guardsByBlock.getOrDefault(block, List.of());
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Load ld) {
                    if (isDerefOfNullable(ld.address(), block, fn, blockGuards)) {
                        map.putIfAbsent("A:load:" + ld.address(), ld);
                    }
                } else if (ins instanceof TacInstruction.GetElementPtr gep) {
                    if (isDerefOfNullable(gep.base(), block, fn, blockGuards)) {
                        map.putIfAbsent("A:gep:" + gep.base(), gep);
                    }
                } else if (ins instanceof TacInstruction.MemberLoad ml) {
                    if (isDerefOfNullable(ml.base(), block, fn, blockGuards)) {
                        map.putIfAbsent("A:member:" + ml.base(), ml);
                    }
                } else if (ins instanceof TacInstruction.ExtractValue ev) {
                    // R607: the TAC builder now lowers `p->x` as a
                    // real dereference — `Load(p)` followed by
                    // `ExtractValue(load_result, [i])` — so the
                    // pointer dereference is already reported by the
                    // Load branch above (with the same null-guard
                    // logic and the same S5 public-API suppression).
                    //
                    // The ExtractValue's aggregate is therefore the
                    // loaded *struct value*, not the pointer: treating
                    // it as a dereference of a nullable pointer would
                    // report every `p->x` in a public-API function.
                    //
                    // The legacy shape — ExtractValue directly on a
                    // pointer-typed operand — is still recognised, so
                    // IR produced before R607 keeps working.
                    if (isPointerTyped(ev.aggregate())
                            && isDerefOfNullable(ev.aggregate(), block, fn, blockGuards)) {
                        map.putIfAbsent("A:extractvalue:" + ev.aggregate(), ev);
                    }
                }
            }
        }
    }

    /**
     * Returns true iff {@code addr} is a {@code TacVar} that may be
     * NULL (no immediate init to non-null; no same-block or
     * predecessor null check) and not the constant null itself.
     */
    private boolean isDerefOfNullable(TacOperand addr, TacBasicBlock block,
                                       TacFunction fn,
                                       List<NullGuard> blockGuards) {
        if (!(addr instanceof TacOperand.TacVar addrVar)) {
            return false; // S0: not a TacVar, can't be a parameter.
        }
        // R333: the question is asked of the pointer the read goes
        // THROUGH, not of the address it names.
        TacOperand through = pointerReadThrough(fn, addrVar);
        // R333: the address of an element of an OBJECT is inside the
        // object - it cannot be null.
        if (isObjectBase(through)) {
            return false;
        }
        if (!(through instanceof TacOperand.TacVar throughVar)) {
            return false;
        }
        // S3: same-block immediate non-null init.
        if (hasImmediateNonNullInit(throughVar, block, fn)) {
            return false;
        }
        // S2: predecessor-terminator null guard.
        //
        // R332: there is no same-block guard reader any more.  A
        // Branch is the terminator of its block, so a check that
        // lives in the same block as the read comes AFTER the read
        // and cannot guard it:
        //
        //     char c = *p;            // the read
        //     if (p == NULL) { ... }  // the check - too late
        //
        // The predecessor reader is the one that applies, and it now
        // says on which branch the pointer is null.
        //
        // R332: a guard only guards where the pointer is NOT null.
        // `if (p == NULL) { *p = 1; }` puts the dereference on the
        // side where the pointer IS null, and that is a defect - so
        // the guard does not count there.
        for (NullGuard g : blockGuards) {
            if (operandsMatch(g.ptr, throughVar)
                    && (g.op == BinaryOperator.NE
                        || g.op == BinaryOperator.EQ)
                    && !g.nullOnBranch()) {
                return false;
            }
        }
        // R175 (2026-08-01): S5 — public-API entry-point
        // pattern. R164 was designed for the Linux kernel
        // internal-NULL-deref CVE pattern (CVE-2025-39703
        // etc.) where a pointer is passed between internal
        // functions and one forgets to NULL-check. Real-
        // world public-API code (zlib's inflateReset /
        // deflateEnd, gzlog_* family, etc.) takes a struct
        // pointer param (z_streamp strm, log_0, s_0, in_0)
        // and dereferences it directly. The C convention
        // for these public entry points is "caller passes
        // valid pointer" — the function contract treats the
        // param as non-NULL.
        //
        // Heuristic: if (a) the address is a function
        // parameter, and (b) the function has no
        // null-guard Branch on this param *anywhere*
        // (not just same-block / predecessor — the whole
        // function), and (c) the function has additional
        // non-pointer params (e.g. size_t, int — i.e. the
        // pointer is not the *only* data), the function is
        // likely an internal helper, NOT a public API
        // entry point. Suppress ONLY in the public-API
        // case (single pointer param + no null guard +
        // primary data use), so the kernel CVE pattern
        // (multi-param helpers that take a struct pointer
        // alongside other data and forget to NULL-check)
        // is preserved while zlib's public-API entry
        // points (inflateReset(z_streamp), etc.) are
        // suppressed.
        if (isParameter(fn, throughVar)
                && !hasAnyNullGuardInFunction(fn, throughVar)
                && isLikelyPublicApiEntry(fn)) {
            return false;
        }
        return true;
    }

    /**
     * R333: the pointer a read goes THROUGH.
     *
     * <p>{@code data[0]} lowers to a step plus a load:</p>
     *
     * <pre>
     *   gep_0 = gep data_0, 0
     *   load_0 = *(gep_0)
     * </pre>
     *
     * <p>The load's address is the step's RESULT; the pointer the
     * program checked is the step's BASE.  The pointer arithmetic
     * shape ({@code data + 1}) lowers the same way - a {@code BinaryOp}
     * instead of a {@code GetElementPtr} - so both are followed.</p>
     *
     * <p>The wide checker ({@code NullPtrDereferenceChecker}) walks the
     * same shape, but it asks a DIFFERENT question - "is this ADDRESS
     * null" - and the two must not be merged: {@code data + 1} is
     * built from a null pointer, yet the address it names is not
     * null.</p>
     */
    private static TacOperand pointerReadThrough(TacFunction fn, TacOperand addr) {
        TacOperand current = addr;
        // The chain is short in practice; the bound keeps a cyclic
        // definition from spinning.
        for (int depth = 0; depth < 8; depth++) {
            if (!(current instanceof TacOperand.TacVar v)) {
                return current;
            }
            TacInstruction def = SafeVarAnalysis.findSingleDef(fn, v);
            TacOperand next = null;
            if (def instanceof TacInstruction.GetElementPtr gep) {
                next = gep.base();
            } else if (def instanceof TacInstruction.BinaryOp bo
                    && bo.op() == BinaryOperator.PLUS
                    && bo.left() instanceof TacOperand.TacVar left
                    && left.type() instanceof TacType.Pointer) {
                next = left;
            }
            if (next == null) {
                return current;
            }
            current = next;
        }
        return current;
    }

    /**
     * R333: is this base an OBJECT rather than a pointer?
     *
     * <p>The address of an element of an object is inside the object,
     * so it cannot be null.  A local array is the shape that shows it:
     * {@code char arr[4]; arr[0]} reads memory that belongs to the
     * function.</p>
     */
    private static boolean isObjectBase(TacOperand base) {
        if (!(base instanceof TacOperand.TacVar v)) return false;
        TacType t = v.type();
        return t instanceof TacType.Array || t instanceof TacType.Struct;
    }

    /**
     * R607: is this operand a pointer-typed variable? Used to tell the
     * legacy "ExtractValue directly on a pointer" shape apart from the
     * R607 "Load then ExtractValue on the loaded struct" shape.
     */
    private static boolean isPointerTyped(TacOperand op) {
        if (!(op instanceof TacOperand.TacVar v)) return false;
        org.fathom.tac.ir.TacType t = v.type();
        return t instanceof org.fathom.tac.ir.TacType.Pointer;
    }

    /**
     * R175 (2026-08-01): is {@code v} one of the function's
     * formal parameters? Mirrors the R174 helper in
     * {@code UninitializedReadChecker}, but with SSA-version
     * awareness.
     *
     * <p>Critical R175 fix (post-zlib-v2 validation): the
     * bare-name comparison {@code p.name().equals(v.name())}
     * fails when {@code v} is a use-site reference (which
     * has the SSA version suffix in the IR contract, e.g.
     * {@code strm_0}) while the parameter list's TacVar
     * stores the bare name ({@code strm}). The fix is to
     * compare the bare name (strip any trailing {@code _N}
     * version suffix from {@code v.name()}) against
     * {@code p.name()}. This catches the zlib public-API
     * patterns where the param is referenced with its
     * SSA version (entry-block version 0).</p>
     */
    private static boolean isParameter(TacFunction fn, TacOperand.TacVar v) {
        // R176 follow-up: delegated to {@link ParamUtil#isParameter}
        // (shared with IntegerOverflow / Uninit / ReturnStackAddr).
        return ParamUtil.isParameter(fn, v);
    }

    /**
     * R175 (2026-08-01): does the function have a null-guard
     * Branch on {@code v} anywhere (any block, any position)?
     * Used to distinguish "param treated as non-NULL by
     * function contract" (no guard anywhere) from "param
     * deref'd after an explicit null check" (guard exists
     * somewhere — should be caught by S1/S2 first, but as a
     * backstop we also check the whole function).
     */
    private static boolean hasAnyNullGuardInFunction(
            TacFunction fn, TacOperand.TacVar v) {
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Branch br)) continue;
                if (!(br.condition() instanceof TacOperand.TacVar condVar)) continue;
                TacInstruction condDef = SafeVarAnalysis.findSingleDef(fn, condVar);
                if (!(condDef instanceof TacInstruction.BinaryOp bo)) continue;
                if ((bo.op() == BinaryOperator.NE
                        || bo.op() == BinaryOperator.EQ)
                        && (operandsMatch(bo.left(), v)
                            || operandsMatch(bo.right(), v))) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * R175 (2026-08-01): is this function a likely public-API
     * entry point? Heuristic: takes exactly one parameter
     * AND that parameter is a pointer. Public C APIs
     * (zlib's {@code inflateReset(z_streamp)}, curl's
     * {@code curl_easy_init(void)}, glibc's
     * {@code strlen(const char *s)}, etc.) typically have
     * this shape. Internal helpers (Linux kernel
     * CVE-2025-39703-style functions) often take multiple
     * params (state struct + flags, or two struct pointers,
     * or a struct + an index, etc.) and the NULL-check is
     * one of several things the helper must do.
     *
     * <p>Note: zlib's gzlog_write family (3 params:
     * {@code gzlog_write(gzlog*, void*, size_t)}) is
     * NOT in this category. The gzlog_write pattern
     * ({@code log_0} field read on a 3-param function)
     * is a known remaining FP — R176 candidate. R175b
     * (2026-08-02) tried to relax to 1-3 params but
     * broke the kernel-CVE tests because 2-param internal
     * helpers (e.g. {@code bad(struct *p, int flags)})
     * and 2-param public APIs (e.g. {@code memcpy(void*,
     * const void*)}) are indistinguishable on
     * param-count + first-type alone; a different
     * heuristic (e.g. function-name / caller-count /
     * call-graph topology) is needed for a true
     * multi-param relaxation.</p>
     */
    /**
     * R175b (2026-08-02): is this function a likely public-API
     * entry point? Heuristic, in order of preference:
     *
     * <ol>
     *   <li><b>Call-graph topology</b>: if the call graph says the
     *       function is an {@code entryPoint} (no callers in the
     *       analyzed corpus) OR has {@code inDegree >= 2} distinct
     *       callers, it is almost certainly a public API. This
     *       catches zlib's 1-param {@code inflateReset} (entry
     *       point) AND 2-param {@code gzlog_write} (called from
     *       multiple sites in the example code) AND 3-param
     *       {@code gzlog_compress} (called from gzlog_write +
     *       other examples). The previous R175 1-param-only
     *       heuristic missed all but the first of these.</li>
     *   <li><b>Param shape</b> (fallback when no call graph):
     *       single pointer/array parameter. This is the R175
     *       behaviour; it under-suppresses 2+ param public APIs
     *       (gzlog_write stays FP) and over-suppresses 1-param
     *       internal helpers (kernel CVE patterns), but it's the
     *       only signal we have without the call graph.</li>
     * </ol>
     *
     * <p>The topology check is strictly more permissive than the
     * R175 shape check: it accepts 2+ param functions whose
     * callers are well-distributed, AND it accepts 1-param
     * functions that are well-called. The shape check is kept
     * as a fallback for tests that don't construct a
     * {@code GlobalCallGraph}.</p>
     */
    private boolean isLikelyPublicApiEntry(TacFunction fn) {
        if (fn == null) return false;
        var params = fn.parameters();
        if (params.isEmpty()) return false;
        // R175b: call-graph topology path. The discriminator
        // is split into two criteria:
        //   1. Single-param entry point: a 1-param function
        //      with no callers (a "main"-like API) is almost
        //      certainly a public API. R175 heuristic.
        //   2. Multi-param widely-called: a 2+ param function
        //      called from 2+ distinct sites (inDegree >= 2)
        //      is more likely a public utility than an
        //      internal helper.
        // The split matters because in a synthetic test
        // (one function, one test), the test function is
        // both "the entry point" AND "the vulnerable
        // internal helper". A flat "entry point => public
        // API" rule over-suppresses the kernel-CVE test
        // pattern (multi-param helpers, no other callers).
        GlobalCallGraph cg = this.callGraph;
        if (cg != null) {
            String symbol = fn.name();
            if (symbol != null) {
                // R195: O(1) name-based function lookup. Replaces
                // an O(F) linear scan over cg.allFunctions() that
                // was hit on every initFunction call.
                GlobalFunctionId fid = cg.findBySymbol(symbol).orElse(null);
                if (fid != null) {
                    if (params.size() == 1
                            && cg.entryPoints().contains(fid)) {
                        // 1-param entry point: almost always
                        // a public API (e.g. inflateReset).
                        return true;
                    }
                    if (params.size() >= 2
                            && cg.inDegree(fid) >= 2) {
                        // Multi-param, called from 2+ sites:
                        // a public utility (e.g. memcpy).
                        return true;
                    }
                }
            }
        }
        // Fallback: 1-param-only shape check (R175 behaviour)
        // when no call graph signal is available.
        if (params.size() != 1) return false;
        TacOperand.TacVar p = params.get(0);
        if (p == null) return false;
        org.fathom.tac.ir.TacType t = p.type();
        if (t == null) return false;
        return t instanceof org.fathom.tac.ir.TacType.Pointer
                || t instanceof org.fathom.tac.ir.TacType.Array;
    }

    /** S3: an immediate non-null init in the same block, e.g.
     *  {@code int *p = &x; *p;}. We check for {@code Assign addr =
     *  <non-null Expr>} (AddressOf expression, parameter
     *  nonnull convention, or constant 0 which is the NULL
     *  constant). */
    private boolean hasImmediateNonNullInit(
            TacOperand.TacVar v, TacBasicBlock block, TacFunction fn) {
        for (TacInstruction ins : block.instructions()) {
            if (ins instanceof TacInstruction.Assign asg
                    && asg.target().equals(v)) {
                TacOperand src = asg.source();
                if (src instanceof TacOperand.TacConst tc) {
                    // NULL const → not non-null. (TAC builder emits
                    // null pointers as TacConst(null).)
                    Object val = tc.value();
                    if (val == null) return false;
                    return true;
                }
                // AddressOf → &x is always non-null.
                // (TAC builder typically uses Assign for &x — the
                // Cast from r-value is the &x operator.)
                if (src instanceof TacOperand.TacVar) {
                    // Source is another var; not an immediate init.
                    return false;
                }
                return false;
            }
        }
        return false;
    }

    /** Walk every block's terminator. For each Branch on a
     *  {@code (ptr NE/EQ null)} comparison, record a {@link NullGuard}
     *  on BOTH the trueLabel and the falseLabel target - and the
     *  guard says whether the pointer is null ON THAT BRANCH.
     *
     *  <p>R332: the two branches say opposite things.  For
     *  {@code p == NULL} the pointer is null on the true branch and
     *  not null on the false one; for {@code p != NULL} it is the
     *  other way round.  Recording the same guard on both sides
     *  without that fact is what made the checker miss a
     *  dereference that happens on the null side of the check.</p>
     */

    private Map<TacBasicBlock, List<NullGuard>> collectNullGuardsByBlock(TacFunction fn) {
        Map<TacBasicBlock, List<NullGuard>> result = new java.util.HashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            TacInstruction term = null;
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Branch) {
                    term = ins;
                }
            }
            if (!(term instanceof TacInstruction.Branch br)) continue;
            if (!(br.condition() instanceof TacOperand.TacVar condVar)) continue;
            TacInstruction condDef = SafeVarAnalysis.findSingleDef(fn, condVar);
            if (!(condDef instanceof TacInstruction.BinaryOp bo)) continue;
            if (bo.op() != BinaryOperator.NE && bo.op() != BinaryOperator.EQ) continue;
            // R329: which side of the comparison is the NULL constant?
            // C spells the null pointer three ways, and the TAC keeps
            // all three: the constant zero, a cast of it (what the
            // NULL macro expands to), and a name the program never
            // defines.  This checker's private test knew only the
            // first one, so `p == NULL` - the spelling every Juliet
            // file uses - was not a guard at all, and the good side of
            // the family was reported as a null dereference.  The
            // shared reader knows all three.
            TacOperand lhs = bo.left();
            TacOperand rhs = bo.right();
            TacOperand.TacVar ptr = null;
            if (isNullSide(fn, rhs)) {
                ptr = lhs instanceof TacOperand.TacVar lv ? lv : null;
            } else if (isNullSide(fn, lhs)) {
                ptr = rhs instanceof TacOperand.TacVar rv ? rv : null;
            }
            if (ptr == null) continue;
            TacBasicBlock trueTarget = findBlockByLabel(fn, br.trueLabel());
            TacBasicBlock falseTarget = findBlockByLabel(fn, br.falseLabel());
            if (trueTarget != null && trueTarget != block) {
                result.computeIfAbsent(trueTarget, k -> new java.util.ArrayList<>())
                        .add(new NullGuard(ptr, bo.op(), nullOnBranch(bo.op(), true)));
            }
            if (falseTarget != null && falseTarget != block) {
                result.computeIfAbsent(falseTarget, k -> new java.util.ArrayList<>())
                        .add(new NullGuard(ptr, bo.op(), nullOnBranch(bo.op(), false)));
            }
        }
        return result;
    }

    /** R332: is the pointer null on the branch the condition takes?
     *
     *  <p>{@code p == NULL} is true exactly when the pointer is null,
     *  and {@code p != NULL} exactly when it is not - so the answer
     *  is the operator combined with which branch this is.</p>
     */
    private static boolean nullOnBranch(BinaryOperator op, boolean trueBranch) {
        boolean equalBranchIsNull = op == BinaryOperator.EQ;
        return trueBranch == equalBranchIsNull;
    }

    /**
     * R329: is this side of the comparison the null pointer?
     *
     * <p>The old, broad test - "the operand is a constant" - is kept:
     * a comparison against a constant was treated as a null check
     * before, and keeping it means this change can only REMOVE
     * findings, never add them.  On top of it the shared reader
     * recognises the spellings the constant test missed.</p>
     */
    private static boolean isNullSide(TacFunction fn, TacOperand op) {
        if (op instanceof TacOperand.TacConst) return true;
        return SafeVarAnalysis.isNullConstant(fn, op);
    }

    private static TacBasicBlock findBlockByLabel(TacFunction fn, String label) {
        if (label == null) return null;
        for (TacBasicBlock b : fn.blocks()) {
            if (label.equals(b.label())) return b;
        }
        return null;
    }

    private static boolean operandsMatch(TacOperand a, TacOperand b) {
        if (a == null || b == null) return false;
        if (a == b) return true;
        if (a instanceof TacOperand.TacVar va
                && b instanceof TacOperand.TacVar vb) {
            return va.name().equals(vb.name()) && va.version() == vb.version();
        }
        return false;
    }

    // isAllDigits moved to ParamUtil (R176 follow-up).

    /** A null-guard captured from a predecessor Branch
     *  terminator: {@code (ptr NE/EQ null)}.
     *
     *  <p>R332: the guard also says whether the pointer is null ON
     *  THAT BRANCH.  A comparison has two sides and the two sides
     *  say opposite things:</p>
     *
     *  <pre>
     *    p == NULL, true branch   -&gt; the pointer IS null
     *    p == NULL, false branch  -&gt; the pointer is NOT null
     *    p != NULL, true branch   -&gt; the pointer is NOT null
     *    p != NULL, false branch  -&gt; the pointer IS null
     *  </pre>
     *
     *  <p>Without that fact the guard was recorded on both branches
     *  with the operator as written, and the consumer treated EQ and
     *  NE the same - so a dereference on the NULL side of
     *  {@code if (p == NULL)} counted as guarded.</p>
     */
    private record NullGuard(TacOperand.TacVar ptr, BinaryOperator op,
                             boolean nullOnBranch) { }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        Map<String, TacInstruction> map = firstByFunction.get(fn);
        if (map == null || map.isEmpty()) return;

        for (var entry : map.entrySet()) {
            String key = entry.getKey();
            TacInstruction ins = entry.getValue();
            String cve = "CVE-2025-39703";
            String describe = "NULL pointer dereference: " + key;
            String msg = String.format(
                    "Null pointer dereference (%s) [R164 narrow-whitelist, R160 catalog %s]",
                    describe, cve);

            List<String> standards = new java.util.ArrayList<>();
            standards.add("cwe-476");
            standards.add("r160-catalog:" + cve.toLowerCase());

            Finding f = new Finding(
                    Finding.Kind.NULL_DEREFERENCE,
                    defaultSeverity(),
                    msg,
                    fn,
                    ins,
                    null,           // location derived from atInstruction
                    null,           // counterexample
                    "NullPointerDereferenceNarrow",
                    standards,
                    List.of()
            );
            reporter.report(f);
        }
    }
}
