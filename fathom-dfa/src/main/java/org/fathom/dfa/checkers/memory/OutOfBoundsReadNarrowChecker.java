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
import org.fathom.tac.ir.BinaryOperator;

import org.fathom.dfa.analyze.Condition;
import org.fathom.dfa.analyze.DfaChecker;
import org.fathom.dfa.analyze.DfaFunctionState;
import org.fathom.dfa.analyze.FactKind;
import org.fathom.dfa.analyze.SuspiciousPath;
import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;
import org.fathom.reporter.format.Severity;

/**
 * R162: CWE-125 (Out-of-bounds read) narrow-whitelist checker.
 *
 * <p>Detects array reads whose index is non-const and not bounded by a
 * same-block path condition. Drawn from the R160 NVD 2024-2025 C/C++
 * catalog's CWE-125 pool (7 entries; see the per-CVE files in
 * {@code D:/work/benchmarks/r162_cwe125/}).</p>
 *
 * <h3>Two patterns</h3>
 * <ol>
 *   <li><b>Pattern A — read with attacker-controlled index</b>.
 *       {@link TacInstruction.ArrayLoad} (and GEP+Load form) whose
 *       index operand is a {@code TacVar} not reducible to a constant
 *       in the same block. CVE-2024-22004 (linux non-secure TA),
 *       CVE-2024-7971 (chromium v8), CVE-2024-7014 (chromium),
 *       CVE-2024-7021 (chromium) follow this shape.</li>
 *   <li><b>Pattern B — write with attacker-controlled index</b>.
 *       {@link TacInstruction.ArrayStore} (and GEP+Store form) with
 *       a same shape. CVE-2025-38139 (linux kernel netfs),
 *       CVE-2025-37879 (linux kernel 9p/net), CVE-2025-29913
 *       (CryptoLib CCSDS) are write-side OOB patterns.</li>
 * </ol>
 *
 * <h3>False-positive suppression (R162 hard requirement)</h3>
 *
 * <p>Out-of-bounds checks over-fire on trivially-safe code. R162
 * applies four same-block suppression rules before emitting a
 * finding. All four are deliberately <em>conservative</em>: when in
 * doubt, the finding fires (we err on the side of more TP).</p>
 *
 * <ul>
 *   <li><b>S1 (constant-fold index)</b>: if the index's SSA def is
 *       a literal constant (or a chain of Assign from one), suppress.
 *       Walks the def chain within the current block only.</li>
 *   <li><b>S2 (same-block bounds guard)</b>: if a {@link TacInstruction.Branch}
 *       with a {@code (LT, idx, N)} or {@code (LE, idx, N)} comparison
 *       is the block terminator and N is a literal constant, the
 *       path is conditional on {@code idx &lt; N} and the access is
 *       safe. Suppress.</li>
 *   <li><b>S3 (loop induction variable)</b>: if the index var is
 *       re-assigned to itself + 1 within the block (induction
 *       pattern) and the block's terminator is a {@code (LT, idx, N)}
 *       comparison, this is a canonical C {@code for} loop body and
 *       is safe. Suppress.</li>
 *   <li><b>S4 (cross-block is "unknown" — no suppression)</b>: any
 *       guard in a different block is silently ignored, and the
 *       finding fires. This is a known conservative over-fire
 *       (R166 candidate for cross-block path tracking).</li>
 * </ul>
 *
 * <h3>Why a new check (R162) and not a refinement of
 * {@link OutOfBoundsChecker}?</h3>
 *
 * <p>R162 follows the R148g / R151 / R152 / R156 / R161 narrow-
 * whitelist pattern. {@code OutOfBoundsChecker} (R148g) is the
 * detailed Z3-enabled analysis that emits findings tagged CWE-787
 * (out-of-bounds write) and the CWE-805 / CWE-129 / CWE-805
 * family. R162 ships a dedicated CWE-125 tagged checker so users
 * can route CWE-125 (read-side) findings to a dedicated dashboard.
 * R162 deliberately does <em>not</em> use Z3; the FP suppression is
 * pure pattern-walk on the TAC IR.</p>
 *
 * <h3>Side-table / IR impact</h3>
 *
 * <p>None. R162 only reads existing {@code TacInstruction.ArrayLoad}
 * / {@code ArrayStore} / {@code GetElementPtr} / {@code Load} /
 * {@code Store} / {@code Branch} / {@code BinaryOp} / {@code Assign}
 * fields. No new IR, no new {@code TacInstruction}, no new side-table.</p>
 */
public final class OutOfBoundsReadNarrowChecker extends DfaChecker {

    /** Enable debug prints when -Dr162.debug=1 (system property
     *  rather than env var — env vars are read at class-load time
     *  which can race the test runner). */
    private static final boolean DEBUG = "1".equals(
            System.getProperty("r162.debug"));

    /** R228: FactKind used as the SuspiciousPath sink type for
     *  Cwe125 array accesses. The name is
     *  {@code "ArrayAccessRead"} (vs. Cwe787's
     *  {@code "ArrayAccessWrite"} and OutOfBoundsChecker's
     *  {@code "ArrayAccess"}) so the global FactKind registry
     *  doesn't dedup-fail. The shared
     *  {@link OobReverseValidate#OOB_CONST_BOUND_RE} regex
     *  only looks at the {@code sourceName} field, so the
     *  fact-kind name doesn't affect suppression behaviour. */
    private final FactKind arrayAccessKind =
            FactKind.builder("ArrayAccessRead")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build();
    /** R228: source-side fact kind (the index). */
    private final FactKind indexKind =
            FactKind.builder("ArrayIndexRead")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();

    /** Per function: pattern+base -> first offending instruction. */
    private final Map<TacFunction, Map<String, TacInstruction>> firstByFunction = new LinkedHashMap<>();

    public OutOfBoundsReadNarrowChecker() {
        // R228: declare the fact kinds so the analysis engine
        // accepts the SuspiciousPath objects emitted below.
        declareKinds(arrayAccessKind, indexKind);
    }

    @Override public String id() { return "OutOfBoundsReadNarrow"; }

    @Override public String description() {
        return "CWE-125: out-of-bounds read (R162 narrow-whitelist, R160 catalog)";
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
        if (DEBUG) System.err.println("[R162-DEBUG] initFunction: " + fn.name());

        // Pre-compute, for every block, the set of (idx, op, N) bounds
        // guards that gate entry into the block. This implements S2
        // and S3 across the predecessor's terminator — the
        // BinaryOp `idx < N` is in the predecessor block, not the
        // current one.
        Map<TacBasicBlock, List<BoundsGuard>> guardsByBlock =
                collectGuardsByBlock(fn);

        for (TacBasicBlock block : fn.blocks()) {
            List<BoundsGuard> blockGuards =
                    guardsByBlock.getOrDefault(block, List.of());
            // Pattern A: ArrayLoad with non-const index (after FP suppression).
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.ArrayLoad al) {
                    if (isOobRead(al.index(), al.base(), block, fn, blockGuards)) {
                        if (DEBUG) System.err.println("[R162-DEBUG]   ArrayLoad OOB: " + al);
                        map.putIfAbsent("A:arrayload:" + al.base(), al);
                        // R228: emit SuspiciousPath so the R188a
                        // post-pass can call reverseValidatePath
                        // and drop the finding when the access is
                        // provably in-bounds (S1.5 / R212 path
                        // conditions). Without this, the OOB
                        // checker's sourceName-based suppression
                        // (R209/R210/R212) is never invoked.
                        emitOobSuspiciousPath(fs, al.index(), al.base(), block, fn);
                        break;
                    }
                } else if (ins instanceof TacInstruction.ArrayStore as) {
                    if (isOobRead(as.index(), as.base(), block, fn, blockGuards)) {
                        if (DEBUG) System.err.println("[R162-DEBUG]   ArrayStore OOB: " + as);
                        map.putIfAbsent("B:arraystore:" + as.base(), as);
                        // R228: same as above for the write path.
                        emitOobSuspiciousPath(fs, as.index(), as.base(), block, fn);
                        break;
                    }
                } else if (ins instanceof TacInstruction.GetElementPtr gep) {
                    if (gep.indices() != null && !gep.indices().isEmpty()
                            && isOobRead(gep.indices().get(0), gep.base(), block, fn, blockGuards)) {
                        if (DEBUG) System.err.println("[R162-DEBUG]   GEP OOB: " + gep);
                        map.putIfAbsent("A:gep:" + gep.base(), gep);
                        // R228: GEP uses the first index as the
                        // OOB candidate (multi-dim arrays get
                        // the inner-most index here; out of scope
                        // for this round).
                        emitOobSuspiciousPath(fs, gep.indices().get(0), gep.base(), block, fn);
                        break;
                    }
                }
            }
        }
    }

    /**
     * R228: register an OOB {@link SuspiciousPath} on the
     * analysis engine so the R188a post-pass can invoke
     * {@code reverseValidatePath} on us. The {@code sourceName}
     * format mirrors {@code OutOfBoundsChecker}:
     *
     * <ul>
     *   <li>{@code constant-index=N base-size=M} when the
     *       index resolves to a literal constant and the
     *       array's Alloca size is known. The R200/R209
     *       {@code OobReverseValidate.isProvablyInBounds}
     *       regex matches this shape and drops when
     *       {@code 0 <= N < M}.</li>
     *   <li>{@code constant-index=N} (no base-size) when the
     *       base's size is unknown (e.g. function
     *       parameter, dynamic VLA). The current
     *       {@code OobReverseValidate} regex requires the
     *       base-size token, so this shape is kept
     *       (conservative — the finding fires).</li>
     *   <li>{@code attacker-index base=unknown} when the
     *       index is a non-const {@code TacVar}. Same
     *       conservative behavior.</li>
     * </ul>
     *
     * <p>The {@link Condition#ANY} sink condition means the
     * OOB access is unconditionally reachable; future
     * R-rounds can wire predecessor-Branch path conditions
     * here for tighter R212-style suppression.</p>
     */
    private void emitOobSuspiciousPath(
            DfaFunctionState fs, TacOperand idx, TacOperand base,
            TacBasicBlock block, TacFunction fn) {
        String sourceName = buildOobSourceName(idx, base, block, fn);
        fs.addSuspiciousPath(new SuspiciousPath(
                this,
                arrayAccessKind,
                indexKind,
                sourceName,
                null,
                java.util.List.of(),
                Condition.ANY,
                SuspiciousPath.PathFlags.NONE));
    }

    /**
     * R228: build the {@code sourceName} for an OOB access.
     * Tries the {@code constant-index=N base-size=M} shape
     * first (most suppressible by
     * {@code OobReverseValidate}); falls back to
     * {@code constant-index=N} (constant but unknown size)
     * and {@code attacker-index base=unknown} (non-const).
     */
    private String buildOobSourceName(
            TacOperand idx, TacOperand base,
            TacBasicBlock block, TacFunction fn) {
        if (idx instanceof TacOperand.TacVar idxVar) {
            // R210: try constant-fold the index. If it's a
            // literal const, format as "constant-index=N" and
            // look up the Alloca size for the base.
            TacOperand.TacConst idxConst = resolveConstSameBlock(idxVar, block, fn);
            if (idxConst != null) {
                long n = constAsLong(idxConst);
                Long size = lookupAllocaArraySize(base, fn);
                if (size != null) {
                    return "constant-index=" + n + " base-size=" + size;
                }
                return "constant-index=" + n;
            }
        }
        return "attacker-index base=unknown";
    }

    /**
     * Walks every block's terminator. For each Branch on a
     * {@code BinaryOp (idx LT/LE N)} (or for-loop {@code (idx = idx + 1)
     * induction + Branch on {@code (idx LT/LE N)}), records a
     * {@link BoundsGuard} entry mapping the trueLabel target block
     * to the guarding triple. Then-block indices are "guarded";
     * else-block indices are not.
     */
    private Map<TacBasicBlock, List<BoundsGuard>> collectGuardsByBlock(TacFunction fn) {
        Map<TacBasicBlock, List<BoundsGuard>> result = new java.util.HashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            TacInstruction term = null;
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Branch) {
                    term = ins;
                }
            }
            if (!(term instanceof TacInstruction.Branch br)) continue;
            if (DEBUG) System.err.println("[R162-DEBUG]   guard-scan block=" + block.label()
                    + " branch=true:" + br.trueLabel() + " false:" + br.falseLabel()
                    + " cond=" + br.condition());
            if (!(br.condition() instanceof TacOperand.TacVar condVar)) {
                if (DEBUG) System.err.println("[R162-DEBUG]     cond is not TacVar, skip");
                continue;
            }
            TacInstruction condDef = findSingleDef(fn, condVar);
            if (DEBUG) System.err.println("[R162-DEBUG]     condDef=" + condDef);
            if (!(condDef instanceof TacInstruction.BinaryOp bo)) continue;
            BoundsGuard guard = boundsGuardFromBinaryOp(bo, block, fn);
            if (guard == null) continue;
            // Apply guard to trueLabel target only.
            TacBasicBlock trueTarget = findBlockByLabel(fn, br.trueLabel());
            if (DEBUG) System.err.println("[R162-DEBUG]     guard=" + guard
                    + " trueTarget=" + (trueTarget == null ? "null" : trueTarget.label()));
            if (trueTarget == null || trueTarget == block) continue;
            result.computeIfAbsent(trueTarget, k -> new java.util.ArrayList<>())
                    .add(guard);
        }
        return result;
    }

    private BoundsGuard boundsGuardFromBinaryOp(
            TacInstruction.BinaryOp bo, TacBasicBlock block, TacFunction fn) {
        if (bo.op() != BinaryOperator.LT && bo.op() != BinaryOperator.LE
                && bo.op() != BinaryOperator.GT && bo.op() != BinaryOperator.GE) {
            return null;
        }
        TacOperand idxOp = (bo.left() instanceof TacOperand.TacVar) ? bo.left() : null;
        TacOperand boundOp = bo.right();
        if (idxOp == null || !(boundOp instanceof TacOperand.TacConst
                || boundOp instanceof TacOperand.TacVar)) {
            // try swap
            idxOp = (bo.right() instanceof TacOperand.TacVar) ? bo.right() : null;
            boundOp = bo.left();
            if (idxOp == null || !(boundOp instanceof TacOperand.TacConst
                    || boundOp instanceof TacOperand.TacVar)) return null;
        }
        // S2.5: when the bound is a TacVar (e.g. function parameter `n`),
        // the guard is treated as "anything caller-bounded" — we accept
        // it for for-loop body suppression (S3) but only for const
        // bounds in the simple S2 case. This is the known R162
        // over-suppress risk; R166 per-CFG-block path tracking is
        // the principled fix.
        if (boundOp instanceof TacOperand.TacConst tc) {
            return new BoundsGuard((TacOperand.TacVar) idxOp, bo.op(), tc);
        }
        // boundOp is TacVar — record as a special "TacVar" guard (null
        // bound sentinel). S3 will use it; S2 will not.
        return new BoundsGuard((TacOperand.TacVar) idxOp, bo.op(), null);
    }

    private static TacBasicBlock findBlockByLabel(TacFunction fn, String label) {
        if (label == null) return null;
        for (TacBasicBlock b : fn.blocks()) {
            if (label.equals(b.label())) return b;
        }
        return null;
    }

    /** Find the single def of {@code v} across the function. Returns
     *  null if no unique def or the def is in a different block. */
    private static TacInstruction findSingleDef(
            TacFunction fn, TacOperand.TacVar v) {
        TacInstruction found = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign asg
                        && asg.target().equals(v)) {
                    if (found != null) return null;
                    found = asg;
                } else if (ins instanceof TacInstruction.Cast ca
                        && ca.target().equals(v)) {
                    if (found != null) return null;
                    found = ca;
                } else if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.target().equals(v)) {
                    if (found != null) return null;
                    found = bo;
                }
            }
        }
        return found;
    }

    /**
     * Returns true iff {@code idx} is a non-const {@code TacVar}
     * AND none of the four FP-suppression rules apply.
     *
     * @param blockGuards guards collected from predecessor
     *                    terminators that gate entry into {@code block}
     *                    (see {@link #collectGuardsByBlock}).
     */
    private boolean isOobRead(TacOperand idx, TacOperand base, TacBasicBlock block, TacFunction fn,
                              List<BoundsGuard> blockGuards) {
        if (!(idx instanceof TacOperand.TacVar idxVar)) {
            return false; // S0: not a TacVar, can't be attacker-controlled.
        }
        if (DEBUG) System.err.println("[R162-DEBUG]   isOobRead idx=" + idx
                + " block=" + block.label()
                + " blockGuards=" + blockGuards.size());
        // R210: S1.5 — constant-fold index AND we can read the
        // array's size from its Alloca. If 0 <= N < M, suppress
        // (in-bounds). If N >= M, fall through (let OOB fire —
        // this fixes the over-suppression in plain S1, which
        // currently misses true positives on
        // `local[100]`-against-`local[16]`). If the size is
        // unknown (function parameter, external array), fall
        // through to the original S1 behavior.
        //
        // The {@code s15Considered} flag prevents the plain S1
        // suppression from re-suppressing the case S1.5 just
        // decided to let through. Without the flag, the
        // plain S1 would re-apply and we'd over-suppress the
        // very OOB the S1.5 path was meant to expose.
        boolean s15Considered = false;
        TacOperand.TacConst s15Const = resolveConstSameBlock(idxVar, block, fn);
        if (s15Const != null) {
            Long s15Size = lookupAllocaArraySize(base, fn);
            if (s15Size != null) {
                long n = constAsLong(s15Const);
                if (n >= 0 && n < s15Size) {
                    if (DEBUG) System.err.println("[R210-DEBUG]   suppressed by S1.5 "
                            + "(in-bounds const N=" + n + " < size=" + s15Size + ")");
                    return false;
                }
                s15Considered = true;
                if (DEBUG) System.err.println("[R210-DEBUG]   not suppressed by S1.5 "
                        + "(const N=" + n + " >= size=" + s15Size + "), fall through");
            }
        }
        // S1: constant-fold index within the same block.
        // Skip when S1.5 already evaluated the const and decided
        // to let it through (N >= M case).
        if (s15Const != null && !s15Considered) {
            if (DEBUG) System.err.println("[R162-DEBUG]   suppressed by S1 (const fold)");
            return false;
        }
        // S2: predecessor-terminator bounds guard with a literal
        // const bound. The path condition was set on entry to this
        // block via a Branch on `idx < N` in a predecessor.
        for (BoundsGuard g : blockGuards) {
            if (g.bound != null
                    && operandsMatch(g.idx, idxVar)
                    && (g.op == BinaryOperator.LT || g.op == BinaryOperator.LE)) {
                if (DEBUG) System.err.println("[R162-DEBUG]   suppressed by S2 (predecessor guard " + g + ")");
                return false;
            }
        }
        // S2.5: accept TacVar bounds too (e.g. `if (i < n) arr[i]`
        // where `n` is a function parameter). This is the same
        // over-suppress trade-off as R164: the canonical C convention
        // is that the caller knows the array size, so `i < n` is a
        // trustworthy bound. The downside is a real OOB
        // `if (i < attacker_n) arr[i]` (where attacker controls n)
        // will be suppressed; this is rare and the user's R162 FP
        // reduction explicitly accepts the trade-off.
        for (BoundsGuard g : blockGuards) {
            if (g.bound == null
                    && operandsMatch(g.idx, idxVar)
                    && (g.op == BinaryOperator.LT || g.op == BinaryOperator.LE)) {
                if (DEBUG) System.err.println("[R162-DEBUG]   suppressed by S2.5 (TacVar bound, guard " + g + ")");
                return false;
            }
        }
        // S3: for-loop induction — `idx = idx + k` Assign in the
        // current block, AND a predecessor's Branch bounds `idx < N`
        // (with either const or param bound; the canonical
        // `for (i=0; i<n; i++) arr[i]` is overwhelmingly safe).
        // Also accept the case where the induction `i++` is in the
        // body's successor (step block, a common Fathom TAC lowering
        // for `for (i=0; i<n; i++)`), as long as the step block is
        // reachable from the body and has the `idx = idx + 1` form.
        if (isForLoopBodyInBlock(idxVar, block)
                || isForLoopBodyViaSuccessor(idxVar, block, fn)) {
            for (BoundsGuard g : blockGuards) {
                if (operandsMatch(g.idx, idxVar)
                        && (g.op == BinaryOperator.LT
                            || g.op == BinaryOperator.LE
                            || g.op == BinaryOperator.NE)) {
                    if (DEBUG) System.err.println("[R162-DEBUG]   suppressed by S3 (for-loop, guard " + g + ")");
                    return false;
                }
            }
        }
        if (DEBUG) System.err.println("[R162-DEBUG]   OOB FIRES (no suppression)");
        return true;
    }

    private boolean isForLoopBodyInBlock(
            TacOperand.TacVar idx, TacBasicBlock block) {
        if (DEBUG) System.err.println("[R162-DEBUG]   isForLoopBodyInBlock idx=" + idx
                + " block=" + block.label() + " insts=" + block.instructions().size());
        for (TacInstruction ins : block.instructions()) {
            if (DEBUG) System.err.println("[R162-DEBUG]     ins: " + ins);
            // `i = i + 1` lowers to:
            //   BinaryOp t_1 = i_0 + 1
            //   Assign     i_1 = t_1
            // where the Assign's target is the SSA-versioned idx
            // (i_1, NOT i_0) and the source is the BinaryOp result.
            if (ins instanceof TacInstruction.Assign asg
                    && asg.target() instanceof TacOperand.TacVar targetVar
                    && targetVar.name().equals(idx.name())) {
                TacOperand src = asg.source();
                if (src instanceof TacOperand.TacVar srcVar) {
                    TacInstruction def = findSingleDefInBlock(block, srcVar);
                    if (def instanceof TacInstruction.BinaryOp bo
                            && (bo.op() == BinaryOperator.PLUS
                                || bo.op() == BinaryOperator.MINUS)
                            && (operandsMatch(bo.left(), idx)
                                || operandsMatch(bo.right(), idx))) {
                        if (DEBUG) System.err.println("[R162-DEBUG]     for-body induction: "
                                + asg + " <- " + bo);
                        return true;
                    }
                }
            }
            // `i += 1` lowers to a BinaryOp PLUS_ASSIGN / MINUS_ASSIGN
            // directly (target == idx in the SSA sense).
            if (ins instanceof TacInstruction.BinaryOp bo
                    && (bo.op() == BinaryOperator.PLUS_ASSIGN
                        || bo.op() == BinaryOperator.MINUS_ASSIGN)
                    && bo.target() instanceof TacOperand.TacVar targetVar
                    && targetVar.name().equals(idx.name())) {
                if (DEBUG) System.err.println("[R162-DEBUG]     for-body += induction: " + bo);
                return true;
            }
        }
        if (DEBUG) System.err.println("[R162-DEBUG]     for-body NOT detected");
        return false;
    }

    /**
     * S3 alternate: the body block is a canonical for-loop body whose
     * {@code i++} induction is lowered into a separate step block
     * (the Fathom TAC common form for {@code for (i=0; i<n; i++)}).
     * We look at the body's successors for a step block that
     * re-assigns {@code idx} to itself + 1, and re-applies the
     * predecessor-Branch bound check.
     */
    private boolean isForLoopBodyViaSuccessor(
            TacOperand.TacVar idx, TacBasicBlock block, TacFunction fn) {
        for (String succLabel : block.successors()) {
            TacBasicBlock succ = findBlockByLabel(fn, succLabel);
            if (succ == null) continue;
            if (isForLoopBodyInBlock(idx, succ)) {
                if (DEBUG) System.err.println("[R162-DEBUG]   for-body via successor "
                        + succ.label());
                return true;
            }
        }
        return false;
    }

    /**
     * S1: walk the def chain for {@code v} within the same block and
     * try to fold to a literal constant. Returns the constant TacConst
     * if found, else null.
     */
    private TacOperand.TacConst resolveConstSameBlock(
            TacOperand.TacVar v, TacBasicBlock block, TacFunction fn) {
        int maxSteps = 8; // small bound; narrow-whitelist philosophy
        TacOperand.TacVar cur = v;
        for (int step = 0; step < maxSteps; step++) {
            TacInstruction def = findSingleDefInBlock(fn, block, cur);
            if (def == null) return null;
            if (def instanceof TacInstruction.Assign asg) {
                TacOperand src = asg.source();
                if (src instanceof TacOperand.TacConst tc) return tc;
                if (src instanceof TacOperand.TacVar srcV) {
                    cur = srcV;
                    continue;
                }
                return null;
            }
            if (def instanceof TacInstruction.Cast ca) {
                if (ca.source() instanceof TacOperand.TacVar srcV) {
                    cur = srcV;
                    continue;
                }
                return null;
            }
            if (def instanceof TacInstruction.BinaryOp bo
                    && (bo.op() == BinaryOperator.PLUS
                        || bo.op() == BinaryOperator.MINUS
                        || bo.op() == BinaryOperator.MULT)) {
                // Constant-fold simple `i + k` / `i - k` / `i * k` where
                // one operand is a TacConst. If we can fully fold, the
                // access is constant and safe.
                if (bo.left() instanceof TacOperand.TacConst) {
                    cur = (bo.right() instanceof TacOperand.TacVar rv) ? rv : null;
                    if (cur == null) return null;
                    continue;
                }
                if (bo.right() instanceof TacOperand.TacConst) {
                    cur = (bo.left() instanceof TacOperand.TacVar lv) ? lv : null;
                    if (cur == null) return null;
                    continue;
                }
            }
            return null;
        }
        return null;
    }

    /**
     * S2 + S3: does this block have a path condition that bounds
     * {@code idx} above by a literal?  Implemented as: the block's
     * terminator is a {@code Branch} on a {@code (idx LT/LE N)} or
     * {@code (idx EQ something)} comparison.  Also detect the
     * for-loop induction pattern: a {@code (idx = idx + 1)} Assign
     * in the block, plus a terminator Branch on {@code (idx LT N)}.
     *
     * @deprecated Use the predecessor-based {@link #collectGuardsByBlock}
     *             + {@link #isForLoopBodyInBlock} pipeline. This method
     *             was the v1 (same-block) approach; kept for reference
     *             and now unused.
     */
    @Deprecated
    private boolean hasSameBlockBoundsGuard(
            TacOperand.TacVar idx, TacBasicBlock block, TacFunction fn) {
        return false; // superseded by collectGuardsByBlock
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

    /** A bounds guard extracted from a predecessor Branch
     *  terminator: {@code (idx op bound)}. {@code bound} is null when
     *  the bound is a {@code TacVar} (function parameter); see
     *  {@link #boundsGuardFromBinaryOp} for the over-suppress risk
     *  this enables. */
    private record BoundsGuard(TacOperand.TacVar idx, BinaryOperator op,
                               TacOperand.TacConst bound) {}

    /** Find the single Assign/Cast/BinaryOp def of {@code v} within
     *  the given block. Returns null if no unique def, or the def is
     *  in a different block. */
    private static TacInstruction findSingleDefInBlock(
            TacFunction fn, TacBasicBlock block, TacOperand.TacVar v) {
        TacInstruction found = null;
        for (TacInstruction ins : block.instructions()) {
            if (ins instanceof TacInstruction.Assign asg
                    && asg.target().equals(v)) {
                if (found != null) return null; // multiple defs
                found = asg;
            } else if (ins instanceof TacInstruction.Cast ca
                    && ca.target().equals(v)) {
                if (found != null) return null;
                found = ca;
            } else if (ins instanceof TacInstruction.BinaryOp bo
                    && bo.target().equals(v)) {
                if (found != null) return null;
                found = bo;
            }
        }
        return found;
    }

    /** Overload: find the single def of {@code v} within the given
     *  block, ignoring {@code fn} (the block-scoped view used by
     *  induction detection). */
    private static TacInstruction findSingleDefInBlock(
            TacBasicBlock block, TacOperand.TacVar v) {
        TacInstruction found = null;
        for (TacInstruction ins : block.instructions()) {
            if (ins instanceof TacInstruction.Assign asg
                    && asg.target().equals(v)) {
                if (found != null) return null;
                found = asg;
            } else if (ins instanceof TacInstruction.Cast ca
                    && ca.target().equals(v)) {
                if (found != null) return null;
                found = ca;
            } else if (ins instanceof TacInstruction.BinaryOp bo
                    && bo.target().equals(v)) {
                if (found != null) return null;
                found = bo;
            }
        }
        return found;
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        Map<String, TacInstruction> map = firstByFunction.get(fn);
        if (map == null || map.isEmpty()) return;

        for (var entry : map.entrySet()) {
            String key = entry.getKey();
            TacInstruction ins = entry.getValue();
            String pattern = key.substring(0, 1);
            String cve;
            String describe;
            switch (pattern) {
                case "A":
                    cve = "CVE-2024-22004";
                    describe = "array read with attacker-controlled index";
                    break;
                case "B":
                    cve = "CVE-2025-38139";
                    describe = "array write with attacker-controlled index";
                    break;
                default:
                    cve = "";
                    describe = key;
            }
            String msg = String.format(
                    "Out-of-bounds %s (%s) [R162 narrow-whitelist, R160 catalog %s]",
                    pattern.equals("A") ? "read" : "write",
                    describe, cve);

            List<String> standards = new java.util.ArrayList<>();
            standards.add("cwe-125");
            if (!cve.isEmpty()) standards.add("r160-catalog:" + cve.toLowerCase());

            Finding f = new Finding(
                    Finding.Kind.BUFFER_OVERFLOW,
                    defaultSeverity(),
                    msg,
                    fn,
                    ins,
                    null,           // location derived from atInstruction
                    null,           // counterexample
                    "OutOfBoundsReadNarrow",   // ruleId
                    standards,
                    List.of()       // pathLocations
            );
            reporter.report(f);
        }
    }

    /**
     * R209: stub. Cwe125 findings don't carry a
     * {@code sourceName}, so the R188a post-pass never invokes
     * this method on us. The override is here for API parity
     * with {@link OutOfBoundsChecker} and to surface the
     * future-extension point. The method returns {@code true}
     * (keep) unconditionally today.
     */
    @Override
    public boolean reverseValidatePath(org.fathom.dfa.analyze.SuspiciousPath path,
                                       org.fathom.tac.ir.TacFunction function) {
        if (!"OutOfBoundsReadNarrow".equals(path.checker().id())) {
            return true;
        }
        // R210: wire sourceName into Cwe125 findings. When that
        // lands, this method will delegate to
        // OobReverseValidate.isProvablyInBounds(path.sourceName()).
        return !OobReverseValidate.isProvablyInBounds(path.sourceName());
    }

    /**
     * R210: look up the array length associated with {@code base}.
     * Walks the def chain (cross-block, bounded) to find an
     * {@link TacInstruction.Alloca} whose {@code target} equals
     * {@code base}, and reads {@code allocatedType} for an
     * {@link TacType.Array} length. Returns {@code null} when:
     * <ul>
     *   <li>{@code base} is a function parameter (no Alloca in scope);</li>
     *   <li>The Alloca's type isn't a fixed-length {@code Array}
     *       (e.g. {@code char *}, dynamic VLA, struct field);</li>
     *   <li>The def chain exceeds the 16-hop bound (defensive).</li>
     * </ul>
     *
     * <p>The 16-hop bound matches {@code resolveConstSameBlock}'s
     * narrow-whitelist philosophy: most real-world C code has 0-3
     * hops between an array use and its Alloca; chains longer
     * than that are almost always through struct fields or
     * pointer-to-pointer, which we want to bail out of (the
     * conservative direction is to keep the finding).</p>
     */
    static Long lookupAllocaArraySize(TacOperand base, TacFunction fn) {
        if (base == null || fn == null) return null;
        if (!(base instanceof TacOperand.TacVar bv)) return null;
        Set<String> seen = new HashSet<>();
        TacOperand.TacVar cur = bv;
        for (int hop = 0; hop < 16; hop++) {
            String key = cur.name() + "#" + cur.version();
            if (!seen.add(key)) return null;
            // R210: scan the function directly for an Alloca
            // defining {@code cur}. {@code findSingleDef} doesn't
            // include Alloca in its checked-instruction list
            // (it's an older helper that only follows Assign /
            // Cast / BinaryOp). Allocas are stack allocations
            // that produce a pointer target — the natural start
            // of the def chain for an array base.
            TacInstruction allocaDef = findAllocaDef(fn, cur);
            if (allocaDef instanceof TacInstruction.Alloca al) {
                TacType t = al.allocatedType();
                if (t instanceof TacType.Array arr && arr.length() > 0) {
                    return arr.length();
                }
                return null;
            }
            // Otherwise walk through Assign / Cast.
            TacInstruction def = findSingleDef(fn, cur);
            if (def == null) return null;
            if (def instanceof TacInstruction.Assign asg
                    && asg.source() instanceof TacOperand.TacVar src) {
                cur = src;
                continue;
            }
            if (def instanceof TacInstruction.Cast ca
                    && ca.source() instanceof TacOperand.TacVar src) {
                cur = src;
                continue;
            }
            return null;
        }
        return null;
    }

    /** R210: scan {@code fn} for the {@link TacInstruction.Alloca}
     * whose {@code target} matches {@code v}. Returns the
     * instruction, or {@code null} if no (or multiple) Alloca
     * defs are present. The "multiple" case is treated as
     * "ambiguous" and the helper returns null — we don't want
     * to commit to a single Alloca's size when two compete. */
    private static TacInstruction findAllocaDef(TacFunction fn, TacOperand.TacVar v) {
        TacInstruction found = null;
        for (TacBasicBlock b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Alloca) {
                    TacInstruction.Alloca al = (TacInstruction.Alloca) ins;
                    TacOperand.TacVar at = al.target();
                    if (at != null
                            && at.name().equals(v.name())
                            && at.version() == v.version()) {
                        if (found != null) return null;
                        found = ins;
                    }
                }
            }
        }
        return found;
    }

    /** R210: convert a {@link TacOperand.TacConst} to a long
     * for size comparison. Returns 0 for null / non-numeric
     * constants (callers should check the result against the
     * known size, not rely on 0 having a specific meaning). */
    private static long constAsLong(TacOperand.TacConst c) {
        if (c == null) return 0;
        Object v = c.value();
        if (v instanceof Long l) return l;
        if (v instanceof Integer i) return (long) i;
        if (v instanceof Short s) return (long) s;
        if (v instanceof Byte b) return (long) b;
        return 0;
    }
}
