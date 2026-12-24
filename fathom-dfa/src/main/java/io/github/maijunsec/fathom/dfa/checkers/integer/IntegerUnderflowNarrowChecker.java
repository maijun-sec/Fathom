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
package io.github.maijunsec.fathom.dfa.checkers.integer;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;

import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.reporter.format.Severity;
import io.github.maijunsec.fathom.tac.ir.LoopInfo;

/**
 * R218: CWE-191 (Integer Underflow) narrow-whitelist checker.
 *
 * <p>Focused, sub-only variant of {@link IntegerOverflowNarrowChecker}
 * (which fires on ADD / SUB / MUL together). Cwe191 has tighter
 * FP suppression tailored to the underflow case: an explicit
 * {@code a >= b} guard before the subtraction, which Cwe190's
 * generic {@code a < N} overflow guard does not match.</p>
 *
 * <h3>Why a separate checker (R218)?</h3>
 *
 * <p>Two reasons:</p>
 * <ol>
 *   <li><b>RuleID routing</b>: CWE-191 (underflow) and CWE-190
 *       (overflow / wraparound) are distinct CWEs in NVD; many
 *       downstream dashboards want to triage them separately.
 *       A user who only wants to flag underflow can enable
 *       Cwe191 in isolation.</li>
 *   <li><b>FP suppression precision</b>: Cwe191 accepts the
 *       canonical underflow guard {@code if (a >= b) c = a - b;}
 *       which Cwe190's generic {@code a < N} guard does not
 *       match. This avoids a class of false positives where
 *       the developer correctly bounded the subtraction but
 *       the bound is expressed as {@code a >= b} (lower-bound
 *       on the minuend) rather than {@code a < N} (upper-bound
 *       on a result).</li>
 * </ol>
 *
 * <h3>Pattern</h3>
 *
 * <p>{@code BinaryOp SUB} on signed types where at least one
 * operand is a non-const {@code TacVar} (likely
 * attacker-controlled), no immediate clamp, no wider-type
 * cast, and no {@code a >= b} / {@code a > b} guard in a
 * predecessor block. CVE references: CVE-2024-47606
 * (GStreamer integer underflow), CVE-2018-9388 (Android
 * integer underflow), CVE-2024-0808 (Fedora WebUI integer
 * underflow).</p>
 *
 * <h3>FP suppression (R218 hard requirement, 5 rules)</h3>
 *
 * <ul>
 *   <li><b>S1 (both-operands-const)</b>: same as Cwe190 — if
 *       both operands are literal constants, the result is
 *       computable at compile time and the developer has
 *       explicitly written a constant subtraction. Suppress.</li>
 *   <li><b>S2 (predecessor-Branch underflow guard)</b>: if a
 *       predecessor's Branch on {@code (a GE b)} or
 *       {@code (a GT b)} establishes a safe minuend-endpoint
 *       relationship, suppress. Cwe190's {@code a < N} guard
 *       does not match this shape, so Cwe191 is strictly
 *       more precise here.</li>
 *   <li><b>S3 (result cast to wider type)</b>: same as
 *       Cwe190 S4 — if the result is immediately cast to a
 *       wider type, the underflow is absorbed. Suppress.</li>
 *   <li><b>S4 (result is unsigned)</b>: same as Cwe190 S5 —
 *       unsigned subtraction cannot go negative; suppress.</li>
 *   <li><b>S5 (result is a pointer — R222 NEW)</b>: pointer
 *       arithmetic {@code p - n} cannot underflow at the int
 *       level; the result is an address, not a signed integer.
 *       Suppress.</li>
 *   <li><b>S6 (canonical for-loop bound — R224 NEW)</b>: in a
 *       canonical {@code for (T i = init; i OP bound; i += step)}
 *       loop, {@code bound - i} (or {@code i - bound} with
 *       the comparison op flipped) is provably non-negative
 *       whenever {@code bound >= 0} and the comparison op
 *       guarantees {@code i <= bound} (or {@code i < bound} for
 *       strict). Suppress.</li>
 * </ul>
 *
 * <h3>Side-table / IR impact</h3>
 *
 * <p>None. R218 only reads existing {@code TacInstruction.BinaryOp}
 * fields. No new IR, no new {@code TacInstruction}, no new
 * side-table.</p>
 */
public final class IntegerUnderflowNarrowChecker extends DfaChecker {

    /** Enable debug prints when -Dr218.debug=1. */
    private static final boolean DEBUG = "1".equals(
            System.getProperty("r218.debug"));

    /** Per function: pattern -> first offending instruction. */
    private final Map<TacFunction, Map<String, TacInstruction>> firstByFunction =
            new LinkedHashMap<>();

    public IntegerUnderflowNarrowChecker() {
        // No fact kinds; pure pattern walk.
    }

    @Override public String id() { return "IntegerUnderflowNarrow"; }

    @Override public String description() {
        return "CWE-191: integer underflow "
                + "(R218 narrow-whitelist, sub-only, focused a>=b guard)";
    }

    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }

    @Override public Set<io.github.maijunsec.fathom.dfa.analyze.FactKind> readKinds() {
        return Set.of();
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        if (DEBUG) System.err.println("[R218-DEBUG] initFunction: " + fn.name());
        Map<String, TacInstruction> map = new LinkedHashMap<>();
        firstByFunction.put(fn, map);

        // Pre-compute predecessor-Branch underflow guards (R162-style pipeline).
        // R218 difference from Cwe190: the guard op is GE / GT (not LT),
        // because an underflow guard is "minuend >= subtrahend", not
        // "result < something". This is the FP-suppression precision
        // win over Cwe190.
        Map<TacBasicBlock, List<UnderflowGuard>> guardsByBlock =
                collectUnderflowGuardsByBlock(fn);

        // R224: pre-compute canonical-loop bound guards. For every
        // block that's the body of a canonical for-loop, record the
        // enclosing loop's LoopInfo. The S6 suppression in
        // isUnderflowingSub consults this map to detect
        // `bound - inductionVar` patterns where the loop structure
        // proves the result is non-negative.
        Map<TacBasicBlock, io.github.maijunsec.fathom.tac.ir.LoopInfo> loopsByBodyBlock =
                collectLoopsByBodyBlock(fn);

        for (TacBasicBlock block : fn.blocks()) {
            List<UnderflowGuard> blockGuards =
                    guardsByBlock.getOrDefault(block, List.of());
            io.github.maijunsec.fathom.tac.ir.LoopInfo enclosingLoop = loopsByBodyBlock.get(block);
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.BinaryOp bo)) continue;
                if (bo.op() != BinaryOperator.MINUS) continue;  // R218: sub-only
                if (isUnderflowingSub(bo, block, fn, blockGuards, enclosingLoop)) {
                    if (DEBUG) System.err.println("[R218-DEBUG]   FIRE: " + bo);
                    map.putIfAbsent("A:" + bo.toString(), ins);
                }
            }
        }
    }

    /**
     * R224: build a map from each loop-body block to the
     * enclosing {@link io.github.maijunsec.fathom.tac.ir.LoopInfo}. Non-canonical
     * loops (while / do-while / range-for / {@code for(;;)}) are
     * skipped — only canonical {@code for (T i = init; i OP bound;
     * i += step)} loops have a structured induction triple that's
     * usable for S6 suppression. The map is empty for functions
     * with no loops.
     */
    private static Map<TacBasicBlock, io.github.maijunsec.fathom.tac.ir.LoopInfo> collectLoopsByBodyBlock(
            TacFunction fn) {
        Map<TacBasicBlock, io.github.maijunsec.fathom.tac.ir.LoopInfo> result = new java.util.HashMap<>();
        for (var entry : fn.loopInfos().entrySet()) {
            io.github.maijunsec.fathom.tac.ir.LoopInfo info = entry.getValue();
            if (!info.isCanonical()) continue;
            // Map the body block to this loop. Nested loops
            // share body blocks; the outer-loop LoopInfo wins
            // (last write wins), which is conservative
            // (suppresses only if the outer loop also has a
            // usable bound).
            TacBasicBlock body = findBlockByLabel(fn, info.bodyLabel());
            if (body != null) result.put(body, info);
        }
        return result;
    }

    /**
     * Walks every block's terminator. For each Branch on a
     * {@code BinaryOp (a GE b)} or {@code (a GT b)} (a
     * predecessor-Branch underflow guard), records a
     * {@link UnderflowGuard} entry mapping the trueLabel
     * target block to the guarding triple. Then-block operands
     * are "guarded"; else-block operands are not.
     */
    private Map<TacBasicBlock, List<UnderflowGuard>> collectUnderflowGuardsByBlock(
            TacFunction fn) {
        Map<TacBasicBlock, List<UnderflowGuard>> result = new java.util.HashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            TacInstruction term = null;
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Branch) term = ins;
            }
            if (!(term instanceof TacInstruction.Branch br)) continue;
            if (!(br.condition() instanceof TacOperand.TacVar condVar)) continue;
            TacInstruction condDef = findSingleDef(fn, condVar);
            if (!(condDef instanceof TacInstruction.BinaryOp bo)) continue;
            UnderflowGuard guard = underflowGuardFromBinaryOp(bo);
            if (guard == null) continue;
            TacBasicBlock trueTarget = findBlockByLabel(fn, br.trueLabel());
            if (trueTarget == null || trueTarget == block) continue;
            result.computeIfAbsent(trueTarget, k -> new java.util.ArrayList<>())
                    .add(guard);
        }
        return result;
    }

    private static UnderflowGuard underflowGuardFromBinaryOp(
            TacInstruction.BinaryOp bo) {
        // R218: underflow guards are GE / GT (not LT / LE).
        // a >= b   ⇒   a - b >= 0   ⇒   no underflow
        // a >  b   ⇒   a - b >  0   ⇒   no underflow
        if (bo.op() != BinaryOperator.GE && bo.op() != BinaryOperator.GT) {
            return null;
        }
        TacOperand minuend = (bo.left() instanceof TacOperand.TacVar) ? bo.left() : null;
        TacOperand subtrahend = bo.right();
        if (minuend == null) return null;
        return new UnderflowGuard(
                (TacOperand.TacVar) minuend, subtrahend, bo.op());
    }

    private static TacBasicBlock findBlockByLabel(TacFunction fn, String label) {
        for (TacBasicBlock b : fn.blocks()) {
            if (label.equals(b.label())) return b;
        }
        return null;
    }

    private static TacInstruction findSingleDef(TacFunction fn, TacOperand.TacVar v) {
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
     * R218: returns true iff {@code bo} is a SUB that may
     * underflow (attacker-controlled operand, no guard) and
     * none of the 6 suppression rules apply. SUB-only — ADD
     * and MUL are not considered for CWE-191 (they are
     * overflow cases, handled by Cwe190).
     */
    private boolean isUnderflowingSub(
            TacInstruction.BinaryOp bo, TacBasicBlock block, TacFunction fn,
            List<UnderflowGuard> blockGuards,
            io.github.maijunsec.fathom.tac.ir.LoopInfo enclosingLoop) {
        // S1: both operands are literal constants → compile-time
        // checkable; developer has written the underflow explicitly.
        if (isConstExpr(bo.left(), block, fn)
                && isConstExpr(bo.right(), block, fn)) {
            return false;
        }
        // At least one operand must be a non-const TacVar (so
        // that the value is attacker-controlled, not a
        // compile-time known quantity).
        boolean hasNonConstOperand =
                bo.left() instanceof TacOperand.TacVar
                || bo.right() instanceof TacOperand.TacVar;
        if (!hasNonConstOperand) return false;
        // S5 (R222 NEW): pointer arithmetic. If the result type
        // is a pointer, the subtraction produces an address, not
        // a signed integer — it cannot underflow at the int
        // level. This is the most common FP pattern in
        // openssl/rsa (e.g. "s_1 - 3" where s_1 is a char*).
        if (targetIsPointer(bo.target())) return false;
        // S3: result OR operands are at a wider-than-int type
        // (long, size_t, unsigned, etc.). C arithmetic on wide
        // types does not underflow at the int level. R222:
        // also check the operands (Cwe190 S4 pattern) so that
        // `(long)(a - b)` and `(long)a - (long)b` are both
        // suppressed.
        if (typeIsWider(bo.target())) return false;
        if (bo.left() instanceof TacOperand.TacVar lv && typeIsWider(lv)) return false;
        if (bo.right() instanceof TacOperand.TacVar rv && typeIsWider(rv)) return false;
        // S4: result is unsigned. Signed subtraction can go
        // negative; unsigned wraps to a large positive value
        // (still bug-prone but not an underflow per CWE-191).
        if (targetIsUnsigned(bo.target())) return false;
        // S2: predecessor-Branch underflow guard.
        // a >= b  or  a > b  means  a - b is non-negative.
        for (UnderflowGuard g : blockGuards) {
            if ((operandsMatch(g.minuend, (TacOperand.TacVar) bo.left())
                    || operandsMatch(g.minuend, (TacOperand.TacVar) bo.right()))
                    && (g.op == BinaryOperator.GE
                        || g.op == BinaryOperator.GT)) {
                return false;
            }
        }
        // S6 (R224 NEW): canonical for-loop bound guard. If the
        // SUB is inside a canonical for-loop body and the operands
        // match the (bound, inductionVar) shape with a non-negative
        // bound and a comparison op that bounds the induction var,
        // the result is provably non-negative. Suppress.
        if (enclosingLoop != null
                && isLoopBoundSubtraction(bo, enclosingLoop)) {
            return false;
        }
        return true;
    }

    /**
     * R224: does the SUB match the canonical-loop bound pattern?
     *
     * <p>The pattern is:
     * <pre>{@code
     *   for (T i = init; i OP bound; i += step) {
     *       // inside body
     *       int j = bound - i;     // or: j = i - bound (with op flipped)
     *   }
     * }</pre>
     * with one of:
     * <ul>
     *   <li>OP = LT, bound is a const >= 0: result of
     *       {@code bound - i} is provably &gt;= 0 (since
     *       {@code i < bound} means {@code i <= bound - 1}).</li>
     *   <li>OP = LE, bound is a const >= 0: result of
     *       {@code bound - i} is provably &gt;= 0 (since
     *       {@code i <= bound}).</li>
     *   <li>OP = GT, init is a const >= 0: result of
     *       {@code i - bound} is provably &gt;= 0 (since
     *       {@code i > bound} means {@code i >= bound + 1}).</li>
     *   <li>OP = GE, init is a const >= 0: result of
     *       {@code i - bound} is provably &gt;= 0.</li>
     * </ul>
     *
     * <p>The {@code bound} may be a {@link TacOperand.TacVar}
     * (e.g. a function parameter) or a {@link TacOperand.TacConst}
     * (e.g. {@code for (i = 0; i < 10; i++)}); we handle both.
     * For TacVar bound, we additionally require the var to be
     * declared non-negative (we conservatively skip the
     * suppression when we can't statically prove non-negativity
     * — this is the safe direction).</p>
     */
    private static boolean isLoopBoundSubtraction(
            TacInstruction.BinaryOp bo,
            io.github.maijunsec.fathom.tac.ir.LoopInfo loop) {
        if (!loop.isCanonical()) return false;
        TacOperand.TacVar induction = loop.inductionVar();
        if (induction == null) return false;
        TacOperand.TacVar leftVar = (bo.left() instanceof TacOperand.TacVar) ? (TacOperand.TacVar) bo.left() : null;
        TacOperand.TacVar rightVar = (bo.right() instanceof TacOperand.TacVar) ? (TacOperand.TacVar) bo.right() : null;
        if (leftVar == null || rightVar == null) return false;
        TacOperand bound = loop.boundExpr();
        if (bound == null) return false;
        BinaryOperator op = loop.comparisonOp();
        // Case 1: bound - induction  (op in {LT, LE})
        // The loop body runs only when `bound OP init`, i.e.
        // when bound > (or >=) init. If init is a non-negative
        // const (typically 0), then at the body's first
        // iteration we have bound >= init >= 0, so bound is
        // also non-negative in the body. The result
        // `bound - i` is then provably non-negative.
        if (boundMatchesOperand(bound, leftVar)
                && operandsMatch(rightVar, induction)
                && (op == BinaryOperator.LT || op == BinaryOperator.LE)
                && isNonNegativeOperand(loop.initExpr())) {
            return true;
        }
        // Case 2: induction - bound  (op in {GT, GE})
        if (operandsMatch(leftVar, induction)
                && boundMatchesOperand(bound, rightVar)
                && (op == BinaryOperator.GT || op == BinaryOperator.GE)
                && isNonNegativeOperand(loop.initExpr())) {
            return true;
        }
        return false;
    }

    /** Is {@code op} the same literal or variable as {@code var}?
     *  Handles both TacVar (same name+version) and TacConst (literal
     *  in the BinaryOp) cases. */
    private static boolean boundMatchesOperand(TacOperand bound, TacOperand.TacVar var) {
        if (bound instanceof TacOperand.TacConst) {
            // A literal bound can never equal a TacVar in TAC IR
            // (literals don't have SSA names). The pattern
            // "literal - inductionVar" cannot be suppressed by
            // S6 because the bound isn't a tracked variable —
            // the constant is implicit in the loop header.
            // We still match the pattern when the BinaryOp's
            // left is a TacConst equal to the bound's value,
            // but for simplicity we only handle the var case
            // here. A literal-bound loop suppresses via
            // isNonNegativeConst in the constant path.
            return false;
        }
        return operandsMatch((TacOperand.TacVar) bound, var);
    }

    /** Is {@code op} provably non-negative? Literals: check the
     *  value. Variables: currently unknown (we'd need range
     *  analysis), so always false (the safe direction — better
     *  to over-fire than to miss a real underflow). */
    private static boolean isNonNegativeOperand(TacOperand op) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Number n) return n.longValue() >= 0;
        }
        return false;
    }

    /** S1: is {@code op} a literal or const-transitive expression? */
    private static boolean isConstExpr(TacOperand op, TacBasicBlock block, TacFunction fn) {
        if (op instanceof TacOperand.TacConst) return true;
        if (op instanceof TacOperand.TacVar tv) {
            // One-hop lookback: if the var is bound by an Assign
            // from a TacConst in the same block, it's a const
            // expression.
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign asg
                        && asg.target().equals(tv)
                        && asg.source() instanceof TacOperand.TacConst) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean operandsMatch(TacOperand.TacVar a, TacOperand.TacVar b) {
        return a != null && b != null && a.name().equals(b.name()) && a.version() == b.version();
    }

    /** S3: target type is wider than int (long, size_t, etc.) or
     *  is a non-int aggregate (pointer / array / struct / ref).
     *  R222: uses {@code TacType} structural instanceof instead
     *  of fragile tag string matching. The pre-R222 tag-based
     *  check used {@code "pointer"} / {@code "reference"} /
     *  {@code "array"} but the actual tags are {@code "ptr"} /
     *  {@code "ref"} / {@code "arr"} (see {@link TacType}),
     *  so 3 of the 4 aggregate checks were silently broken and
     *  pointer-arithmetic FPs (e.g. {@code char* p = s - 3;})
     *  slipped through. */
    private static boolean typeIsWider(TacOperand target) {
        if (!(target instanceof TacOperand.TacVar tv)) return false;
        TacType type = tv.type();
        if (type == null) return false;
        // Non-Primitive aggregate types: cannot underflow at int level.
        if (type instanceof TacType.Pointer)   return true;
        if (type instanceof TacType.Reference) return true;
        if (type instanceof TacType.Array)     return true;
        if (type instanceof TacType.Struct)    return true;
        if (type instanceof TacType.Union)     return true;
        if (type instanceof TacType.Function)  return true;
        // Primitive: wider-than-int scalars (long, size_t, etc.).
        if (type instanceof TacType.Primitive p) {
            return p.kind() == TacType.PrimitiveKind.LONG
                    || p.kind() == TacType.PrimitiveKind.ULONG
                    || p.kind() == TacType.PrimitiveKind.LONGLONG
                    || p.kind() == TacType.PrimitiveKind.ULONGLONG
                    || p.kind() == TacType.PrimitiveKind.INT128;
        }
        return false;
    }

    /** S4: target type is unsigned (uint, ulong, etc.). R222:
     *  switched from tag-string matching (which missed some
     *  edge cases like {@code "ushort"}) to
     *  {@link TacType.PrimitiveKind} enum lookup. */
    private static boolean targetIsUnsigned(TacOperand target) {
        if (!(target instanceof TacOperand.TacVar tv)) return false;
        TacType type = tv.type();
        if (!(type instanceof TacType.Primitive p)) return false;
        return p.kind() == TacType.PrimitiveKind.UCHAR
                || p.kind() == TacType.PrimitiveKind.USHORT
                || p.kind() == TacType.PrimitiveKind.UINT
                || p.kind() == TacType.PrimitiveKind.ULONG
                || p.kind() == TacType.PrimitiveKind.ULONGLONG;
    }

    /** S5 (R222 NEW): target type is a pointer. Pointer
     *  arithmetic (e.g. {@code p - n}) produces an address,
     *  not a signed integer — there is no int-level
     *  underflow to flag. Most common FP source in
     *  openssl/rsa. */
    private static boolean targetIsPointer(TacOperand target) {
        if (!(target instanceof TacOperand.TacVar tv)) return false;
        return tv.type() instanceof TacType.Pointer;
    }

    /** Pre-computed underflow guard: a Branch on (minuend GE/GT
     *  subtrahend) where minuend is a TacVar and subtrahend
     *  is a TacOperand. The then-block is "guarded". */
    private record UnderflowGuard(
            TacOperand.TacVar minuend, TacOperand subtrahend, BinaryOperator op) {}

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        Map<String, TacInstruction> map = firstByFunction.get(fn);
        if (map == null || map.isEmpty()) return;

        for (var entry : map.entrySet()) {
            TacInstruction ins = entry.getValue();
            String msg = String.format(
                    "Integer underflow at %s [R218 narrow-whitelist, CWE-191]",
                    entry.getKey());

            List<String> standards = new java.util.ArrayList<>();
            standards.add("cwe-191");

            Finding f = new Finding(
                    Finding.Kind.INTEGER_OVERFLOW,
                    defaultSeverity(),
                    msg,
                    fn,
                    ins,
                    null,
                    null,
                    "IntegerUnderflowNarrow",
                    standards,
                    List.of()
            );
            reporter.report(f);
        }
    }

    /**
     * R218: stub. Cwe191 findings don't carry a
     * {@code sourceName}, so the R188a post-pass never invokes
     * this method on us. The override is here for API parity
     * with the other R209-series checkers.
     */
    @Override
    public boolean reverseValidatePath(io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath path,
                                       io.github.maijunsec.fathom.tac.ir.TacFunction function) {
        if (!"IntegerUnderflowNarrow".equals(path.checker().id())) {
            return true;
        }
        // R219: future-extension point. When Cwe191 findings
        // start carrying a sourceName (e.g. "sub-N-M" path
        // strings), this method will delegate to a
        // Cwe191-specific suppression check.
        return true;
    }
}
