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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R157: CWE-481 Assigning Instead of Comparing. Detects
 * {@code if (x = y)} patterns where the C source uses a
 * single {@code =} (assignment) in the condition instead of
 * {@code ==} (comparison).
 *
 * <h3>Strategy (narrow whitelist)</h3>
 *
 * <p>For each {@link TacInstruction.Branch}, the condition is
 * a {@link TacOperand}. If the condition is a
 * {@link TacOperand.TacVar}, walk the def-use chain to find
 * the defining instruction. When the defining instruction is
 * an {@link TacInstruction.Assign} (and not a comparison
 * {@link TacInstruction.BinaryOp}), the Branch condition is
 * an assignment and the finding is emitted with
 * {@code ruleId = "CWE-481"}.</p>
 *
 * <p>This is a narrow-whitelist pattern detection. It does not
 * attempt to detect:
 *
 * <ul>
 *   <li>Assignment wrapped in extra casts (e.g. the C
 *       {@code if ((x = 5))} form with explicit parens is
 *       already covered because the TAC builder lowers
 *       parens to the same Assign instruction; the Juliet
 *       corpus uses both forms).</li>
 *   <li>Side-effecting expressions like
 *       {@code if (f() = 5)} where the LHS is not a
 *       simple variable — the Juliet corpus never uses
 *       this form.</li>
 *   <li>Macros that expand to either assignment or
 *       comparison — the Juliet corpus never uses
 *       conditional macros.</li>
 * </ul>
 *
 * <p>Like the other R-round checkers this is O(N) per
 * function and has no Z3 dependency. False positives are
 * possible for legitimate {@code if (x = y)} patterns (rare
 * in practice, but possible) — the Juliet corpus always uses
 * the form for the vulnerability pattern.</p>
 */
public final class AssigningInsteadOfComparingChecker extends DfaChecker {

    private final FactKind assignInCondKind =
            FactKind.builder("AssignInCondition")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();

    private final Map<TacFunction, List<TacInstruction>> assignInCondByFunction = new LinkedHashMap<>();

    public AssigningInsteadOfComparingChecker() {
        declareKinds(assignInCondKind);
    }

    @Override public String id() { return "AssigningInsteadOfComparing"; }
    @Override public String description() {
        return "CWE-481: assignment used as if-condition (= instead of ==)";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }

    @Override public java.util.Set<FactKind> readKinds() { return java.util.Set.of(assignInCondKind); }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        List<TacInstruction> items = new ArrayList<>();
        // 1. Walk every Branch. If the condition's defining
        //    instruction is an Assign (not a comparison
        //    BinaryOp), record the Branch.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Branch br)) continue;
                if (isAssignmentInCondition(br.condition(), fn)) {
                    items.add(ins);
                }
            }
        }
        assignInCondByFunction.put(fn, items);
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        List<TacInstruction> items = assignInCondByFunction.get(fs.function());
        if (items == null || items.isEmpty()) return;
        for (TacInstruction ins : items) {
            reporter.report(new Finding(
                    Finding.Kind.UNCHECKED_MALLOC,  // borrowed kind
                    Finding.Severity.MEDIUM,
                    "Assignment used as if-condition: probably meant == comparison",
                    fs.function(), ins, null, null,
                    // R259: the rule id must carry the "fathom:" engine
                    // prefix. The report layer extracts the CWE token
                    // from a "fathom:CWE-NNN" rule id and matches it
                    // against the rule registry; a bare "CWE-481"
                    // yields no token, so the finding would never be
                    // attributed to a registered rule.
                    "fathom:CWE-481"));
        }
    }

    /**
     * Returns true when {@code op} (a Branch condition) is
     * the result of a single-target Assign rather than a
     * comparison. Walks the def-use chain once (bounded to
     * 8 hops to defend against cyclic SSA chains).
     */
    private static boolean isAssignmentInCondition(TacOperand op, TacFunction fn) {
        if (op == null) return false;
        // Direct Assign target: e.g. `if (x = 5)` lowers to
        // `Branch: if x goto ...` where the def of x is an
        // Assign. The TacVar carries the assigned-to name.
        TacOperand cursor = op;
        int guard = 0;
        while (cursor instanceof TacOperand.TacVar v && guard++ < 8) {
            TacInstruction def = findDefOf(v, fn);
            if (def == null) return false;
            if (def instanceof TacInstruction.Assign) {
                return true;
            }
            if (def instanceof TacInstruction.BinaryOp) {
                // BinaryOp is a comparison or arithmetic. If
                // it's a comparison, this is a proper
                // `if (x == y)` style — not a finding. If it's
                // arithmetic, the Branch condition is the
                // result of a computation, not a single
                // assignment — also not a finding.
                return false;
            }
            if (def instanceof TacInstruction.Call) {
                // Function-call result used as condition.
                // Not a CWE-481 pattern.
                return false;
            }
            if (def instanceof TacInstruction.Cast) {
                // Walk through the cast.
                cursor = ((TacInstruction.Cast) def).source();
                continue;
            }
            // Some other defining instruction (Load, etc.).
            return false;
        }
        return false;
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
                    return bo;
                }
                if (ins instanceof TacInstruction.Call c
                        && c.target() instanceof TacOperand.TacVar t
                        && t.name().equals(v.name())) {
                    return c;
                }
                if (ins instanceof TacInstruction.Cast ca
                        && ca.target() instanceof TacOperand.TacVar t
                        && t.name().equals(v.name())) {
                    return ca;
                }
            }
        }
        return null;
    }
}
