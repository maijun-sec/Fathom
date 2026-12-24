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
package io.github.maijunsec.fathom.dfa.checkers.quality;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.cg.CallSite;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R156: CWE-674 Uncontrolled Recursion. Detects self-recursive
 * functions that have no recognisable base case.
 *
 * <h3>Strategy (narrow whitelist)</h3>
 *
 * <p>For each function, walk the instruction stream and look
 * for a {@link TacInstruction.Call} whose {@code calleeName}
 * matches the enclosing function's name — that is a self
 * recursive call. When a self-recursive call is found, check
 * the function for a "base case" pattern: a
 * {@link TacInstruction.Branch} whose condition is a comparison
 * between a function parameter and a constant (the canonical
 * {@code if (level == 0) return;} idiom) where the branch's
 * "true" successor contains a {@link TacInstruction.Return}.
 * Functions that have a base case are considered bounded and
 * the finding is suppressed. Functions without a base case are
 * flagged as CWE-674.</p>
 *
 * <h3>Scope (deliberately narrow)</h3>
 *
 * <p>This detector covers the canonical Juliet
 * {@code CWE674_Uncontrolled_Recursion__infinite_recursive_call_01.c}
 * pattern (function calls itself with no parameter and no base
 * case). It does <em>not</em> cover the "unbounded" variant
 * {@code CWE674_Uncontrolled_Recursion__unbounded_recursive_call_01.c}
 * where the function has a base case but the entry call passes
 * a very large value (e.g. {@code UINT_MAX}); that case would
 * require analysing the entry call's actual argument and the
 * recursion-depth arithmetic, which is a larger Z3-backed
 * change. R156+ would extend the detector with a Z3 depth
 * bound check analogous to
 * {@link InfiniteLoopChecker#isZ3ProvenBounded}.</p>
 *
 * <p>The detector is pattern-based, not Z3-backed, and runs in
 * O(N) per function. False positives are possible for legitimate
 * mutually-recursive patterns (e.g. {@code a() { b(); } b() { a(); }})
 * — the detector only fires on direct self-recursion.</p>
 */
public final class UnboundedRecursionChecker extends DfaChecker {

    private final FactKind unboundedKind =
            FactKind.builder("UnboundedRecursion")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();

    private final Map<TacFunction, java.util.List<TacInstruction>> unboundedByFunction = new LinkedHashMap<>();

    public UnboundedRecursionChecker() {
        declareKinds(unboundedKind);
    }

    @Override public String id() { return "UnboundedRecursion"; }
    @Override public String description() {
        return "CWE-674: function calls itself without a recognisable base case";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }

    @Override public java.util.Set<FactKind> readKinds() { return java.util.Set.of(unboundedKind); }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        java.util.List<TacInstruction> items = unboundedByFunction.get(fs.function());
        if (items == null || items.isEmpty()) return;
        for (TacInstruction ins : items) {
            reporter.report(new Finding(
                    Finding.Kind.UNCHECKED_MALLOC,  // borrowed kind; rules layer re-tags
                    Finding.Severity.MEDIUM,
                    "Uncontrolled recursion: function calls itself without a recognisable base case",
                    fs.function(), ins, null, null,
                    // R259: same "fathom:" prefix requirement as the
                    // other checkers — without it the report layer
                    // cannot extract the CWE token and the finding
                    // is never attributed to a registered rule.
                    "fathom:CWE-674"));
        }
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        java.util.List<TacInstruction> items = new java.util.ArrayList<>();
        String fnName = fn.name();
        if (fnName == null || fnName.isEmpty()) {
            unboundedByFunction.put(fn, items);
            return;
        }
        // 1. Walk every instruction; look for direct self-recursive
        //    calls. A direct self-recursive call is a Call whose
        //    function operand carries the enclosing function's name.
        boolean hasSelfRecursiveCall = false;
        TacInstruction selfCall = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call call) {
                    String callee = operandName(call.function());
                    if (callee != null && callee.equals(fnName)) {
                        hasSelfRecursiveCall = true;
                        selfCall = ins;
                        break;
                    }
                }
            }
            if (hasSelfRecursiveCall) break;
        }
        if (!hasSelfRecursiveCall) {
            unboundedByFunction.put(fn, items);
            return;
        }
        // 2. Check for a base case. A base case is a Branch whose
        //    condition is a comparison between one of the function's
        //    parameters and a constant, where the branch's "true"
        //    successor (or "false" successor, depending on the
        //    polarity) contains a Return instruction.
        if (!hasBaseCase(fn)) {
            // R156: no base case at all -> infinite recursion.
            items.add(selfCall);
        } else if (!hasHardCap(fn) && isUnboundedEntryCall(fs, fn, selfCall)) {
            // R156+: has a base case, but the entry call passes
            // a "very large" constant. The recursion is bounded
            // by the entry value, so a "very large" entry value
            // means the recursion is effectively unbounded.
            // E.g. Juliet CWE-674 unbounded_recursive_call:
            //   helperBad(UINT_MAX)  with `if (level == 0) return;`
            // The recursion count is UINT_MAX, which is
            // effectively unbounded.
            //
            // R156++: but if the function ALSO has a "hard cap"
            // (e.g. `if (level > MAX_RECURSION) return;` with
            // sane K), the cap kicks in immediately for any
            // large arg, so the function is effectively bounded.
            // E.g. Juliet CWE-674 helperGood(UINT_MAX) with
            //   if (level > MAX_RECURSION) return;  // MAX_RECURSION=10
            //   if (level == 0) return;
            // The cap returns at the first call (UINT_MAX > 10),
            // so the function is safe. Without R156++ the
            // R156+ heuristic would over-fire on helperGood.
            items.add(selfCall);
        }
        unboundedByFunction.put(fn, items);
    }

    /**
     * R156+: returns true when the function has a base case
     * (so the recursion is bounded) BUT one of its call
     * sites passes a "very large" constant. The threshold
     * is {@link #UNBOUNDED_ARG_THRESHOLD}: any constant arg
     * above that is treated as effectively unbounded.
     *
     * <p>The heuristic is intentionally simple — it does not
     * try to bound the actual recursion count, only to flag
     * "obviously large" entry values such as {@code UINT_MAX}
     * or {@code INT_MAX}. Functions called with small
     * constants (e.g. {@code helperGood(5)}) are not flagged.</p>
     */
    private static boolean isUnboundedEntryCall(DfaFunctionState fs,
                                                TacFunction fn,
                                                TacInstruction selfCall) {
        // Threshold: any arg > 1024 is treated as "very large".
        // UINT_MAX = 4_294_967_295 (way above), INT_MAX = 2_147_483_647
        // (way above), a sane recursion depth like 5 or 100
        // is way below.
        final long UNBOUNDED_ARG_THRESHOLD = 1024L;
        GlobalCallGraph cg = fs.callGraph();
        if (cg == null) return false;
        GlobalFunctionId selfId = fs.functionId();
        if (selfId == null) return false;
        List<CallSite> callSites = cg.callSitesTo(selfId);
        if (callSites == null) return false;
        GlobalTACStore store = fs.store();
        for (CallSite cs : callSites) {
            TacInstruction ins = cs.callInstruction();
            if (!(ins instanceof TacInstruction.Call call)) continue;
            // Only consider calls with at least one argument
            // (the recursive function takes a parameter).
            List<TacOperand> args = call.arguments();
            if (args.isEmpty()) continue;
            // The first arg is the recursion-depth parameter
            // for the canonical `helper(level - 1)` pattern.
            TacOperand firstArg = args.get(0);
            if (!(firstArg instanceof TacOperand.TacConst c)) continue;
            if (!(c.value() instanceof Number n)) continue;
            long v = n.longValue();
            if (v > UNBOUNDED_ARG_THRESHOLD) {
                return true;
            }
        }
        return false;
    }

    /**
     * Returns true when the function has at least one Branch
     * instruction whose condition compares a formal parameter
     * to a constant, and one of the branch's successors contains
     * a Return. This is the canonical "if (level == 0) return;"
     * base-case pattern.
     */
    private static boolean hasBaseCase(TacFunction fn) {
        Set<String> paramNames = paramNames(fn);
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Branch br)) continue;
                // br.condition() is a TacOperand. Resolve to a
                // BinaryOp if possible.
                TacOperand cond = br.condition();
                if (!isParamVsConstCompare(cond, paramNames, fn)) continue;
                // The branch's "true" target should contain a
                // Return. The Branch instruction carries the
                // target labels; we look them up.
                for (String targetLabel : branchTargetLabels(br)) {
                    TacBasicBlock target = blockByLabel(fn, targetLabel);
                    if (target == null) continue;
                    if (blockContainsReturn(target)) return true;
                }
            }
        }
        return false;
    }

    /**
     * R156++: returns true when the function has a "hard cap"
     * pattern, namely a {@code if (param > K) return;} (or
     * {@code if (K < param) return;}) check where K is a
     * small "sane" recursion limit. When such a cap is
     * present, the function is effectively bounded even if
     * called with a very large constant: the cap kicks in
     * on the first call and the function returns.
     *
     * <p>Mirrors Juliet CWE-674
     * {@code __unbounded_recursive_call_01.c} {@code helperGood}
     * which has
     * <pre>{@code
     *   if (level > MAX_RECURSION) {   // MAX_RECURSION = 10
     *       return;
     *   }
     *   if (level == 0) {
     *       return;
     *   }
     *   helperGood(level - 1);
     * }</pre>
     * Called with {@code helperGood(UINT_MAX)}: the cap kicks
     * in on the first call (UINT_MAX > 10 is true), the
     * function returns, no recursion happens. R156+ alone
     * would over-fire on this function because the entry
     * value is "huge"; R156++ suppresses the over-fire.</p>
     *
     * <p>Scope: only patterns of the form
     * {@code param > K} (or {@code K < param}) are
     * recognised as hard caps. Patterns of the form
     * {@code param == K} or {@code param < K} are still
     * treated as base cases (R156 path) and may produce
     * over-fires for huge entry values. The hard cap must
     * also be "sane" — K &le; {@link #SANE_CAP_THRESHOLD}.</p>
     */
    private static boolean hasHardCap(TacFunction fn) {
        Set<String> paramNames = paramNames(fn);
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Branch br)) continue;
                if (!isHardCapCompare(br.condition(), paramNames, fn)) continue;
                // The branch's TRUE target should contain a Return
                // (i.e. `if (level > K) { return; }` — the cap arm
                // is the true side). We only check the true label
                // because the cap pattern is polarity-specific:
                // `if (level > K) return;` puts the return on
                // the true side. R156/R156+ use either side via
                // branchTargetLabels(br) because base-case
                // patterns can have return on either side
                // depending on the operator polarity.
                String trueLabel = br.trueLabel();
                if (trueLabel == null) continue;
                TacBasicBlock target = blockByLabel(fn, trueLabel);
                if (target == null) continue;
                if (blockContainsReturn(target)) return true;
            }
        }
        return false;
    }

    /**
     * The maximum recursion depth treated as a "sane" hard
     * cap. Hard caps with K &le; this threshold are
     * recognised by {@link #hasHardCap}; higher K values are
     * treated as not-a-real-cap and R156+ may still fire.
     * The threshold is intentionally the same as
     * {@link #UNBOUNDED_ARG_THRESHOLD}: a sane recursion
     * limit (10, 100, 1000) is well below 1024, and any K
     * above 1024 is suspicious.
     */
    private static final long SANE_CAP_THRESHOLD = 1024L;

    /**
     * Walks the def-use chain for {@code op} and returns
     * true if the underlying BinaryOp is a "hard cap"
     * comparison: a parameter compared with {@code >} (or
     * {@code >=}) against a small constant &le;
     * {@link #SANE_CAP_THRESHOLD}.
     */
    private static boolean isHardCapCompare(TacOperand op,
                                            Set<String> paramNames,
                                            TacFunction fn) {
        if (op == null) return false;
        TacOperand cursor = op;
        int guard = 0;
        while (cursor instanceof TacOperand.TacVar v && guard++ < 8) {
            TacInstruction def = findDefOf(v, fn);
            if (def == null) return false;
            if (def instanceof TacInstruction.BinaryOp bo) {
                return isHardCapBinaryOp(bo, paramNames);
            }
            return false;
        }
        return false;
    }

    private static boolean isHardCapBinaryOp(TacInstruction.BinaryOp bo,
                                             Set<String> paramNames) {
        BinaryOperator op = bo.op();
        // Hard cap is `param > K` (or `>=`). The polarity
        // matters: `if (level > K) return;` puts the
        // return on the TRUE arm. `if (K < level) return;`
        // is also fine, but is the same comparison in
        // different operand order. The branch's trueLabel
        // is the cap arm, so the condition's "true outcome"
        // must be "param exceeds K".
        if (op != BinaryOperator.GT && op != BinaryOperator.GE) return false;
        TacOperand lhs = bo.left();
        TacOperand rhs = bo.right();
        boolean leftIsParam = isParamName(lhs, paramNames);
        boolean rightIsParam = isParamName(rhs, paramNames);
        // `param > K` or `param >= K` (K is small).
        if (leftIsParam) {
            Long k = constLongValue(rhs);
            if (k != null) return k >= 0 && k <= SANE_CAP_THRESHOLD;
        }
        // `K < param` or `K <= param`.
        if (rightIsParam) {
            Long k = constLongValue(lhs);
            if (k != null) return k >= 0 && k <= SANE_CAP_THRESHOLD;
        }
        return false;
    }

    /**
     * Returns the long value of a {@link TacOperand.TacConst}
     * whose {@code value()} is a {@link Number}, or
     * {@code null} otherwise. The threshold check
     * {@link #SANE_CAP_THRESHOLD} is the only call site
     * (a non-numeric const is not a recursion limit).
     */
    private static Long constLongValue(TacOperand op) {
        if (op instanceof TacOperand.TacConst c
                && c.value() instanceof Number n) {
            return n.longValue();
        }
        return null;
    }

    /**
     * The base names of the function's parameters.
     *
     * <p>R270: the names are stored WITHOUT the SSA version suffix.
     * {@link #isParamName} strips the suffix off the use site before
     * it looks the name up, so a parameter stored with its suffix
     * ("level_0") was never found ("level" was looked up) and every
     * parameter comparison failed - which in turn made
     * {@link #hasBaseCase} and {@link #hasHardCap} answer "no" for a
     * function that has both.</p>
     */
    private static Set<String> paramNames(TacFunction fn) {
        Set<String> out = new java.util.HashSet<>();
        for (TacOperand.TacVar p : fn.parameters()) {
            out.add(baseName(p.name()));
        }
        return out;
    }

    /**
     * The name without its SSA version suffix.
     */
    private static String baseName(String name) {
        int idx = name.lastIndexOf('_');
        if (idx <= 0) return name;
        String tail = name.substring(idx + 1);
        if (tail.isEmpty()) return name;
        for (int i = 0; i < tail.length(); i++) {
            if (!Character.isDigit(tail.charAt(i))) return name;
        }
        return name.substring(0, idx);
    }

    /**
     * Returns true when {@code op} is a BinaryOp comparing a
     * function parameter to a constant, and the result is used
     * as the branch condition. The check walks the def-use chain
     * once to find the BinaryOp definition.
     */
    private static boolean isParamVsConstCompare(TacOperand op,
                                                  Set<String> paramNames,
                                                  TacFunction fn) {
        if (op == null) return false;
        // If op is a TacVar, walk the def chain to find the
        // BinaryOp that produced it.
        TacOperand cursor = op;
        int guard = 0;
        while (cursor instanceof TacOperand.TacVar v && guard++ < 8) {
            TacInstruction def = findDefOf(v, fn);
            if (def == null) return false;
            if (def instanceof TacInstruction.BinaryOp bo) {
                return isParamVsConstBinaryOp(bo, paramNames);
            }
            // The def is something else (e.g. a function call
            // return). Conservative: not a base case.
            return false;
        }
        return false;
    }

    private static boolean isParamVsConstBinaryOp(TacInstruction.BinaryOp bo,
                                                  Set<String> paramNames) {
        BinaryOperator op = bo.op();
        if (op != BinaryOperator.EQ && op != BinaryOperator.NE
                && op != BinaryOperator.LT && op != BinaryOperator.LE
                && op != BinaryOperator.GT && op != BinaryOperator.GE) {
            return false;
        }
        boolean leftIsParam = isParamName(bo.left(), paramNames);
        boolean rightIsParam = isParamName(bo.right(), paramNames);
        boolean leftIsConst = isIntConst(bo.left());
        boolean rightIsConst = isIntConst(bo.right());
        return (leftIsParam && rightIsConst) || (rightIsParam && leftIsConst);
    }

    private static boolean isParamName(TacOperand op, Set<String> paramNames) {
        if (op instanceof TacOperand.TacVar v) {
            // Compare base names: the use site carries the SSA version
            // suffix ("level_0"), the parameter table does not.
            return paramNames.contains(baseName(v.name()));
        }
        return false;
    }

    private static boolean isIntConst(TacOperand op) {
        return op instanceof TacOperand.TacConst c
                && c.value() instanceof Number;
    }

    private static TacInstruction findDefOf(TacOperand.TacVar v, TacFunction fn) {
        for (TacBasicBlock b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar t
                        && t.name().equals(v.name())) {
                    return ins;
                }
                if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.target() instanceof TacOperand.TacVar t
                        && t.name().equals(v.name())) {
                    return ins;
                }
                if (ins instanceof TacInstruction.Call c
                        && c.target() instanceof TacOperand.TacVar t
                        && t.name().equals(v.name())) {
                    return ins;
                }
            }
        }
        return null;
    }

    private static boolean blockContainsReturn(TacBasicBlock block) {
        for (TacInstruction ins : block.instructions()) {
            if (ins instanceof TacInstruction.Return) return true;
        }
        return false;
    }

    private static TacBasicBlock blockByLabel(TacFunction fn, String label) {
        for (TacBasicBlock b : fn.blocks()) {
            if (b.label().equals(label)) return b;
        }
        return null;
    }

    /**
     * Returns the target labels of a Branch. The Branch
     * instruction exposes a true-label and a false-label. We
     * return both — either side could be the "true" arm of an
     * if-statement (the polarity is encoded in the BinaryOp
     * that produced the condition, not the Branch itself).
     */
    private static java.util.List<String> branchTargetLabels(TacInstruction.Branch br) {
        java.util.List<String> out = new java.util.ArrayList<>(2);
        if (br.trueLabel() != null) out.add(br.trueLabel());
        if (br.falseLabel() != null) out.add(br.falseLabel());
        return out;
    }

    /**
     * Extracts the name of a Call's function operand. The
     * {@link TacOperand.TacVar} carries the bare name (e.g.
     * {@code "helperBad"}); a {@link TacOperand.TacConst} would
     * not be a real function reference, so we return null.
     */
    private static String operandName(TacOperand op) {
        if (op instanceof TacOperand.TacVar v) {
            String baseName = v.name();
            int us = baseName.indexOf('_');
            if (us > 0) baseName = baseName.substring(0, us);
            return baseName;
        }
        return null;
    }
}
