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
package io.github.maijunsec.fathom.dfa.checkers.memory;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;

import io.github.maijunsec.fathom.dfa.analyze.Condition;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.IndexBounds;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R165: CWE-787 (Out-of-bounds write) narrow-whitelist checker.
 *
 * <p>Complements the existing {@link OutOfBoundsChecker} (R148g)
 * and the R161 / R162 narrow-whitelist family by detecting the
 * write-side pattern that NVD 2024-2025 CWE-787 CVEs repeatedly
 * show:</p>
 *
 * <ol>
 *   <li><b>Pattern A — write to array with attacker-controlled
 *       index</b>. {@link TacInstruction.ArrayStore} (and GEP+Store
 *       form) whose index operand is a {@code TacVar} that is not
 *       reducible to a constant in the same block and is not
 *       bounded by a path condition in the current block or any
 *       predecessor. CVE references: CVE-2024-42479 (llama.cpp heap
 *       OOB), CVE-2024-39791 (stack OOB), CVE-2023-45318 (git
 *       heap OOB), CVE-2024-23622 (stack OOB), CVE-2025-34468
 *       (libcoap heap OOB), CVE-2025-11542, CVE-2025-11541,
 *       CVE-2025-36937 (android AudioDecoder heap OOB).</li>
 * </ol>
 *
 * <h3>False-positive suppression (R165 hard requirement)</h3>
 *
 * <p>R165 applies the same 4-rule pipeline as R162 (CWE-125), since
 * the patterns are shape-equivalent: only the write/read direction
 * differs.</p>
 *
 * <ul>
 *   <li><b>S1 (constant-fold index)</b>: if the index's SSA def is
 *       a literal constant, suppress.</li>
 *   <li><b>S2 (predecessor-Branch bounds guard)</b>: if a
 *       predecessor's Branch on {@code (idx LT/LE N)} with literal
 *       bound establishes a safe path, suppress.</li>
 *   <li><b>S2.5 (TacVar bound)</b>: also accept TacVar bounds (same
 *       over-suppress trade-off as R162/R164; user explicitly
 *       accepts).</li>
 *   <li><b>S3 (for-loop induction + bounds guard)</b>: if the index
 *       is the canonical for-loop induction variable and a
 *       predecessor's Branch bounds it, suppress.</li>
 *   <li><b>S4 (cross-block = unknown)</b>: any guard in a different
 *       block is silently ignored.</li>
 * </ul>
 *
 * <h3>Why a new check (R165) and not just R162?</h3>
 *
 * <p>R165 shares the IR detection surface with R162 (ArrayStore,
 * ArrayLoad, GEP), but emits a different ruleId
 * ({@code "OutOfBoundsWriteNarrow"} vs.
 * {@code "OutOfBoundsReadNarrow"}). Users running a dedicated
 * CWE-787 dashboard can route by ruleId. R165 is the write-side
 * mirror of R162's read-side pattern; together they cover the
 * full CWE-119/125/787 family with narrow-whitelist discipline.</p>
 *
 * <h3>Side-table / IR impact</h3>
 *
 * <p>None. R165 only reads existing
 * {@code TacInstruction.ArrayStore} / {@code GetElementPtr} /
 * {@code Branch} / {@code BinaryOp} / {@code Assign} / {@code Cast}
 * fields.</p>
 */
public final class OutOfBoundsWriteNarrowChecker extends DfaChecker {

    /** Enable debug prints when -Dr165.debug=1. */
    private static final boolean DEBUG = "1".equals(
            System.getProperty("r165.debug"));

    /** R228: FactKind used as the SuspiciousPath sink type for
     *  Cwe787 array writes. The name is {@code "ArrayAccessWrite"}
     *  (vs. Cwe125's {@code "ArrayAccessRead"} and
     *  OutOfBoundsChecker's {@code "ArrayAccess"}) so the
     *  global FactKind registry doesn't dedup-fail. The shared
     *  {@link OobReverseValidate#OOB_CONST_BOUND_RE} regex
     *  only looks at the {@code sourceName} field, so the
     *  fact-kind name doesn't affect suppression behaviour. */
    private final FactKind arrayAccessKind =
            FactKind.builder("ArrayAccessWrite")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build();
    /** R228: source-side fact kind (the index). */
    private final FactKind indexKind =
            FactKind.builder("ArrayIndexWrite")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();

    /** Per function: pattern+base -> first offending instruction. */
    private final Map<TacFunction, Map<String, TacInstruction>> firstByFunction = new LinkedHashMap<>();

    public OutOfBoundsWriteNarrowChecker() {
        // R228: declare the fact kinds so the analysis engine
        // accepts the SuspiciousPath objects emitted below.
        declareKinds(arrayAccessKind, indexKind);
    }

    @Override public String id() { return "OutOfBoundsWriteNarrow"; }

    @Override public String description() {
        return "CWE-787: out-of-bounds write (R165 narrow-whitelist, R160 catalog)";
    }

    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.HIGH; }

    @Override public Set<io.github.maijunsec.fathom.dfa.analyze.FactKind> readKinds() {
        return Set.of();
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        Map<String, TacInstruction> map = new LinkedHashMap<>();
        firstByFunction.put(fn, map);
        // R338: the reader that answers "is this index inside the
        // array?" - the run's shared copy.
        IndexBounds indexBounds = fs.context().programTables().indexBounds(fn);

        // Pre-compute predecessor-Branch bounds guards (R162 pipeline).
        Map<TacBasicBlock, List<BoundsGuard>> guardsByBlock =
                collectGuardsByBlock(fn);

        for (TacBasicBlock block : fn.blocks()) {
            List<BoundsGuard> blockGuards =
                    guardsByBlock.getOrDefault(block, List.of());
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.ArrayStore as) {
                    if (isOobWrite(as.index(), as.base(), block, fn, blockGuards,
                            indexBounds)) {
                        map.putIfAbsent("A:arraystore:" + as.base(), as);
                        // R228: emit SuspiciousPath so the R188a
                        // post-pass can call reverseValidatePath
                        // and drop the finding when the access is
                        // provably in-bounds.
                        emitOobSuspiciousPath(fs, as.index(), as.base(), block, fn,
                                indexBounds);
                    }
                } else if (ins instanceof TacInstruction.GetElementPtr gep) {
                    // GEP+Store: a GEP whose result is then stored
                    // into. We approximate by checking the GEP's
                    // first index.
                    if (gep.indices() != null && !gep.indices().isEmpty()
                            && isOobWrite(gep.indices().get(0), gep.base(), block, fn,
                                blockGuards, indexBounds)) {
                        map.putIfAbsent("A:gep:" + gep.base(), gep);
                        // R228: same for GEP+Store.
                        emitOobSuspiciousPath(fs, gep.indices().get(0), gep.base(), block,
                                fn, indexBounds);
                    }
                }
            }
        }
    }

    /**
     * R228: register an OOB write {@link SuspiciousPath} on the
     * analysis engine. See {@code OutOfBoundsReadNarrowChecker
     * #emitOobSuspiciousPath} for the full design rationale;
     * Cwe787 mirrors the same sourceName format and reverse-
     * validate path.
     */
    private void emitOobSuspiciousPath(
            DfaFunctionState fs, TacOperand idx, TacOperand base,
            TacBasicBlock block, TacFunction fn, IndexBounds indexBounds) {
        String sourceName = buildOobSourceName(idx, base, block, fn, indexBounds);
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
     * R228: build the {@code sourceName} for an OOB write.
     * Tries the {@code constant-index=N base-size=M} shape
     * first (most suppressible by
     * {@code OobReverseValidate}); falls back to
     * {@code constant-index=N} and
     * {@code attacker-index base=unknown}.
     */
    private String buildOobSourceName(
            TacOperand idx, TacOperand base,
            TacBasicBlock block, TacFunction fn, IndexBounds indexBounds) {
        if (idx instanceof TacOperand.TacVar idxVar) {
            TacOperand.TacConst idxConst = resolveConstSameBlock(idxVar, block, fn);
            if (idxConst != null) {
                long n = constAsLong(idxConst);
                // R338: the shared reader knows the array's length.
                Long size = indexBounds.elementCount(base);
                if (size != null) {
                    return "constant-index=" + n + " base-size=" + size;
                }
                return "constant-index=" + n;
            }
        }
        return "attacker-index base=unknown";
    }

    /**
     * Returns true iff {@code idx} is a {@code TacVar} that may
     * exceed the array's bound (no same-block constant fold; no
     * same-block or predecessor bounds guard; no for-loop induction
     * pattern).
     */
    private boolean isOobWrite(TacOperand idx, TacOperand base, TacBasicBlock block,
                                TacFunction fn,
                                List<BoundsGuard> blockGuards, IndexBounds indexBounds) {
        if (!(idx instanceof TacOperand.TacVar idxVar)) {
            return false; // S0: not a TacVar, can't be attacker-controlled.
        }
        // R338: the index is provably inside the array - the path
        // condition bounds it, or its value is a constant that fits.
        if (indexBounds.provenInBounds(idx, base, block)) {
            return false;
        }
        // R210: S1.5 — see Cwe125 for full rationale. Tightens
        // S1 with Alloca size lookup: if 0 <= N < M, suppress
        // (in-bounds); if N >= M, fall through (let OOB fire —
        // fixes over-suppression in plain S1).
        // The {@code s15Considered} flag prevents the plain
        // S1 from re-suppressing what S1.5 just decided to
        // let through.
        boolean s15Considered = false;
        TacOperand.TacConst s15Const = resolveConstSameBlock(idxVar, block, fn);
        if (s15Const != null) {
            Long s15Size = indexBounds.elementCount(base);
            if (s15Size != null) {
                long n = constAsLong(s15Const);
                if (n >= 0 && n < s15Size) {
                    return false;
                }
                s15Considered = true;
            }
        }
        // S1: constant-fold index within the same block.
        // Skip when S1.5 already evaluated the const and decided
        // to let it through (N >= M case).
        if (s15Const != null && !s15Considered) {
            return false;
        }
        // S2: predecessor-Branch bounds guard with literal const bound.
        for (BoundsGuard g : blockGuards) {
            if (g.bound != null
                    && operandsMatch(g.idx, idxVar)
                    && (g.op == BinaryOperator.LT || g.op == BinaryOperator.LE)) {
                return false;
            }
        }
        // S2.5: same as S2 but accepts TacVar bound.
        for (BoundsGuard g : blockGuards) {
            if (g.bound == null
                    && operandsMatch(g.idx, idxVar)
                    && (g.op == BinaryOperator.LT || g.op == BinaryOperator.LE)) {
                return false;
            }
        }
        // S3: for-loop induction (in body OR via successor step block)
        // + predecessor Branch bound.
        if (isForLoopBodyInBlock(idxVar, block)
                || isForLoopBodyViaSuccessor(idxVar, block, fn)) {
            for (BoundsGuard g : blockGuards) {
                if (operandsMatch(g.idx, idxVar)
                        && (g.op == BinaryOperator.LT
                            || g.op == BinaryOperator.LE
                            || g.op == BinaryOperator.NE)) {
                    return false;
                }
            }
        }
        return true;
    }

    /**
     * Walk the def chain for {@code v} within {@code block} and
     * try to fold to a literal constant.
     */
    private TacOperand.TacConst resolveConstSameBlock(
            TacOperand.TacVar v, TacBasicBlock block, TacFunction fn) {
        int maxSteps = 8;
        TacOperand.TacVar cur = v;
        for (int step = 0; step < maxSteps; step++) {
            TacInstruction def = findSingleDefInBlock(block, cur);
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

    private boolean isForLoopBodyInBlock(
            TacOperand.TacVar idx, TacBasicBlock block) {
        for (TacInstruction ins : block.instructions()) {
            if (ins instanceof TacInstruction.Assign asg
                    && asg.target() instanceof TacOperand.TacVar targetVar
                    && targetVar.name().equals(idx.name())) {
                TacOperand src = asg.source();
                if (src instanceof TacOperand.TacVar srcV) {
                    TacInstruction def = findSingleDefInBlock(block, srcV);
                    if (def instanceof TacInstruction.BinaryOp bo
                            && (bo.op() == BinaryOperator.PLUS
                                || bo.op() == BinaryOperator.MINUS)
                            && (operandsMatch(bo.left(), idx)
                                || operandsMatch(bo.right(), idx))) {
                        return true;
                    }
                }
            }
            if (ins instanceof TacInstruction.BinaryOp bo
                    && (bo.op() == BinaryOperator.PLUS_ASSIGN
                        || bo.op() == BinaryOperator.MINUS_ASSIGN)
                    && bo.target() instanceof TacOperand.TacVar targetVar
                    && targetVar.name().equals(idx.name())) {
                return true;
            }
        }
        return false;
    }

    private boolean isForLoopBodyViaSuccessor(
            TacOperand.TacVar idx, TacBasicBlock block, TacFunction fn) {
        for (String succLabel : block.successors()) {
            TacBasicBlock succ = findBlockByLabel(fn, succLabel);
            if (succ == null) continue;
            if (isForLoopBodyInBlock(idx, succ)) {
                return true;
            }
        }
        return false;
    }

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
            if (!(br.condition() instanceof TacOperand.TacVar condVar)) continue;
            TacInstruction condDef = findSingleDef(fn, condVar);
            if (!(condDef instanceof TacInstruction.BinaryOp bo)) continue;
            BoundsGuard guard = boundsGuardFromBinaryOp(bo);
            if (guard == null) continue;
            TacBasicBlock trueTarget = findBlockByLabel(fn, br.trueLabel());
            TacBasicBlock falseTarget = findBlockByLabel(fn, br.falseLabel());
            if (trueTarget != null && trueTarget != block) {
                result.computeIfAbsent(trueTarget, k -> new java.util.ArrayList<>())
                        .add(guard);
            }
            if (falseTarget != null && falseTarget != block) {
                result.computeIfAbsent(falseTarget, k -> new java.util.ArrayList<>())
                        .add(guard);
            }
        }
        return result;
    }

    private BoundsGuard boundsGuardFromBinaryOp(TacInstruction.BinaryOp bo) {
        if (bo.op() != BinaryOperator.LT && bo.op() != BinaryOperator.LE
                && bo.op() != BinaryOperator.GT && bo.op() != BinaryOperator.GE) {
            return null;
        }
        TacOperand idxOp = (bo.left() instanceof TacOperand.TacVar) ? bo.left() : null;
        TacOperand boundOp = bo.right();
        if (idxOp == null || !(boundOp instanceof TacOperand.TacConst
                || boundOp instanceof TacOperand.TacVar)) {
            idxOp = (bo.right() instanceof TacOperand.TacVar) ? bo.right() : null;
            boundOp = bo.left();
            if (idxOp == null || !(boundOp instanceof TacOperand.TacConst
                    || boundOp instanceof TacOperand.TacVar)) return null;
        }
        if (boundOp instanceof TacOperand.TacConst tc) {
            return new BoundsGuard((TacOperand.TacVar) idxOp, bo.op(), tc);
        }
        return new BoundsGuard((TacOperand.TacVar) idxOp, bo.op(), null);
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

    /** A bounds guard extracted from a predecessor Branch
     *  terminator: {@code (idx op bound)}. {@code bound} is null
     *  when the bound is a {@code TacVar}; see
     *  {@link #boundsGuardFromBinaryOp} for the over-suppress risk
     *  this enables. */
    private record BoundsGuard(TacOperand.TacVar idx, BinaryOperator op,
                               TacOperand.TacConst bound) {}

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        Map<String, TacInstruction> map = firstByFunction.get(fn);
        if (map == null || map.isEmpty()) return;

        for (var entry : map.entrySet()) {
            String key = entry.getKey();
            TacInstruction ins = entry.getValue();
            String cve = "CVE-2024-42479";
            String describe = "out-of-bounds write at " + key;
            String msg = String.format(
                    "Out-of-bounds write (%s) [R165 narrow-whitelist, R160 catalog %s]",
                    describe, cve);

            List<String> standards = new java.util.ArrayList<>();
            standards.add("cwe-787");
            if (!cve.isEmpty()) standards.add("r160-catalog:" + cve.toLowerCase());

            Finding f = new Finding(
                    Finding.Kind.BUFFER_OVERFLOW,
                    defaultSeverity(),
                    msg,
                    fn,
                    ins,
                    null,
                    null,
                    "OutOfBoundsWriteNarrow",
                    standards,
                    List.of()
            );
            reporter.report(f);
        }
    }

    /**
     * R209: stub. Cwe787 findings don't carry a
     * {@code sourceName}, so the R188a post-pass never invokes
     * this method on us. The override is here for API parity
     * with {@link OutOfBoundsChecker} and to surface the
     * future-extension point. The method returns {@code true}
     * (keep) unconditionally today.
     */
    @Override
    public boolean reverseValidatePath(io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath path,
                                       io.github.maijunsec.fathom.tac.ir.TacFunction function) {
        if (!"OutOfBoundsWriteNarrow".equals(path.checker().id())) {
            return true;
        }
        // R210: wire sourceName into Cwe787 findings. When that
        // lands, this method will delegate to
        // OobReverseValidate.isProvablyInBounds(path.sourceName()).
        return !OobReverseValidate.isProvablyInBounds(path.sourceName());
    }

    /** R210: convert a {@link TacOperand.TacConst} to a long
     * for size comparison. Mirrors the helper in
     * {@link OutOfBoundsReadNarrowChecker} (kept private to
     * avoid cross-class coupling). Returns 0 for null /
     * non-numeric constants. */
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
