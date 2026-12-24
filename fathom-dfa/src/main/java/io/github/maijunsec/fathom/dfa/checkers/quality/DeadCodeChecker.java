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

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R117-1: DEADCODE — basic blocks / instructions that
 * are unreachable from the function's entry block.
 *
 * <p>Strategy:</p>
 * <ol>
 *   <li>Compute reachable block labels via iterative BFS from
 *       the function entry.</li>
 *   <li>For each unreachable block, emit a single DEADCODE
 *       finding pointing at the first instruction in the
 *       block (or the block label itself if the block is
 *       empty).</li>
 *   <li>For each reachable block, find the first
 *       terminator (Branch / Goto / Return / Switch). Any
 *       instruction after the terminator is unreachable
 *       ("dead code after return") — emit a separate
 *       DEADCODE finding per dead instruction.</li>
 * </ol>
 *
 * <p>This is a coarse reachability check: it does not try to
 * prove that a Branch is always taken, only that the block
 * is reachable in principle. The reference DEADCODE check does
 * path-sensitive analysis (e.g. recognising a Branch
 * with a constant condition is always taken); we leave
 * that to the {@link UnreachableChecker} which is a
 * strictly more precise subset.</p>
 */
public final class DeadCodeChecker extends DfaChecker {

    private final FactKind deadCodeKind =
            FactKind.builder("DeadCode")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();

    /** Per-function: dead block label → first dead instruction (or null). */
    private final Map<TacFunction, java.util.List<DeadItem>> deadByFunction = new LinkedHashMap<>();

    public DeadCodeChecker() {
        declareKinds(deadCodeKind);
    }

    @Override public String id() { return "DeadCode"; }
    @Override public String description() {
        return "CWE-561: dead code (unreachable block or instruction)";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.LOW; }

    @Override public java.util.Set<FactKind> readKinds() { return java.util.Set.of(deadCodeKind); }

    /** A single dead code finding. */
    private record DeadItem(TacBasicBlock block, TacInstruction ins) {}

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        java.util.List<DeadItem> items = new java.util.ArrayList<>();

        // 1. Compute reachable block labels via BFS.
        //    TAC-builder glue blocks (after_return_N,
        //    after_if_N, ...) are treated as transparent
        //    forwarders: when we step into one, we keep
        //    walking from its Goto target. A non-glue
        //    block is reachable iff BFS actually visits
        //    it. This correctly captures the user-level
        //    reachability semantics:
        //      - `if (x>0) return; return 0;` — the
        //        `return 0` block (label `if_merge_N`)
        //        is reached because entry's else-branch
        //        Gotos it directly. NO dead code.
        //      - `if (x>0) return; else return; x;` —
        //        the `x` block is reached only via
        //        after_return_N glue, which is
        //        transparent. BFS visits it via the
        //        Goto target. But its pred is glue, so
        //        transitive reachability through glue
        //        still counts — the C-level structure
        //        is `if (true) { return; } else { return; }
        //        x;` and `x` IS reachable. (For now we
        //        accept the conservative behavior.)
        Set<String> reachable = new HashSet<>();
        if (!fn.blocks().isEmpty()) {
            Deque<String> work = new ArrayDeque<>();
            String entryLabel = fn.blocks().get(0).label();
            reachable.add(entryLabel);
            work.push(entryLabel);
            // R118-7: seed the BFS work list with every
            // LOOP glue block (for/while/do). The TAC
            // builder omits many predecessor edges
            // (e.g. the entry of a do-while function has
            // no successor to do_body_1), so without this
            // seeding the BFS only visits the entry and
            // the override below adds the glue blocks to
            // `reachable` but never processes their
            // successors. The if-merge block (`if_merge_N`)
            // which follows after_break_N is then
            // incorrectly flagged as DEADCODE. By pushing
            // every loop-glue block onto the work list,
            // the BFS processes them and follows their
            // Goto targets (e.g. after_break_6 → if_merge_5
            // → do_test_2 → do_body_1). We do NOT seed
            // if-related glue blocks (if_then, if_else,
            // after_return, after_if, after_branch,
            // if_merge) because their Goto targets are
            // structural builder artefacts, not real
            // control flow — seeding them would mark
            // user-code as reachable and break the
            // canonical `if/else return; return 99;` case
            // (the R117-1 baseline). See {@link #isLoopGlue}.
            for (TacBasicBlock b : fn.blocks()) {
                if (isLoopGlue(b.label())
                        && !reachable.contains(b.label())) {
                    reachable.add(b.label());
                    work.push(b.label());
                }
            }
            while (!work.isEmpty()) {
                String label = work.pop();
                TacBasicBlock block = blockByLabel(fn, label);
                if (block == null) continue;
                for (String s : block.successors()) {
                    if (reachable.add(s)) work.push(s);
                }
                // Loop-glue transparency: forward through
                // the block's Goto target so the merged
                // successor can still be reached. We only
                // do this for loop-related glue blocks
                // (for/while/do) — for if-related glue
                // blocks (if_then, after_return, ...), the
                // Goto target is a structural builder
                // artefact, not real control flow.
                if (isLoopGlue(label)) {
                    for (TacInstruction ins : block.instructions()) {
                        if (ins instanceof TacInstruction.Goto g) {
                            if (reachable.add(g.target())) work.push(g.target());
                        }
                    }
                }
            }
        }
        // After BFS, every TAC-builder glue block is
        // declared reachable regardless of whether the
        // BFS reached it. The builder often omits
        // predecessor edges for these blocks; without
        // this override the simple `return z;` case
        // would report an unreachable after_return_1
        // block. R118-7: this also covers if-related
        // glue (after_return, if_then, etc.) which the
        // BFS seeding does NOT include (their Goto
        // targets are structural builder artefacts,
        // not real control flow).
        for (TacBasicBlock b : fn.blocks()) {
            if (isTACBuilderGlue(b.label())) {
                reachable.add(b.label());
            }
        }

        // 2. Emit a finding for each unreachable block.
        for (TacBasicBlock block : fn.blocks()) {
            if (reachable.contains(block.label())) continue;
            // Skip the synthetic "exit" block (a common
            // TAC-builder artefact): it has no real source
            // and reporting it as dead code is noise.
            if (block.label().equals("exit")) continue;
            // Tag the item as an unreachable-block report
            // (not an "after terminator" report) by
            // setting the instruction to null.
            items.add(new DeadItem(block, null));
        }

        // 3. Within each reachable block, find instructions
        //    after the first terminator.
        for (TacBasicBlock block : fn.blocks()) {
            if (!reachable.contains(block.label())) continue;
            int termIdx = -1;
            for (int i = 0; i < block.instructions().size(); i++) {
                TacInstruction ins = block.instructions().get(i);
                if (isTerminator(ins)) { termIdx = i; break; }
            }
            if (termIdx < 0) continue;
            for (int i = termIdx + 1; i < block.instructions().size(); i++) {
                TacInstruction dead = block.instructions().get(i);
                // Skip control-flow glue (Label / Goto / Nop).
                // A `return X; goto exit;` pair is the canonical
                // TAC-builder pattern: the goto is structural, not
                // dead code. Only flag real data-flow instructions
                // (Assign / UnaryOp / BinaryOp / Cast / Call /
                // Load / Store / GEP) that follow a terminator.
                if (dead instanceof TacInstruction.Label
                        || dead instanceof TacInstruction.Goto
                        || dead instanceof TacInstruction.Nop) continue;
                items.add(new DeadItem(block, dead));
            }
        }

        deadByFunction.put(fn, items);
    }

    private static boolean isTerminator(TacInstruction ins) {
        return ins instanceof TacInstruction.Return
                || ins instanceof TacInstruction.Branch
                || ins instanceof TacInstruction.Goto
                || ins instanceof TacInstruction.Switch;
    }

    /**
     * True iff {@code label} matches the TAC-builder
     * convention for a glue block (fall-through target
     * after a terminator, with no real source code).
     * These blocks are always treated as reachable so
     * the dead-block check stays focused on user-level
     * reachability mistakes.
     */
    private static boolean isTACBuilderGlue(String label) {
        // Names the builder synthesizes to represent
        // implicit fall-through targets or control-flow
        // glue — they carry no source code of their own
        // and should not be reported as user-level dead
        // code.
        //
        // `if_merge_N` is NOT in the glue list: an
        // if-merge block may carry real user code (e.g.
        // `if (x>0) return; else return; x = 5;` lowers
        // the `x = 5;` into an `if_merge_3` block) and
        // we want to flag it as unreachable if its
        // predecessors are all unreachable.
        //
        // R117-1 FP fix: `after_break_N` and
        // `after_continue_N` are the fall-through targets
        // the builder emits for `if (...) { break; }` /
        // `if (...) { continue; }` patterns. The branch
        // target jumps directly to the loop exit / step,
        // so the fall-through has no predecessor edge.
        // It's pure builder glue and should not fire as
        // DEADCODE. CWE-835 good functions (which use
        // `if (i==10) break;`) hit this pattern.
        //
        // R118-7 FP fix: `do_test_` / `do_body_` / `do_exit_`
        // are the TAC-builder glue labels for do-while
        // loops. The entry block of a function that starts
        // with a do-while has no successor edge to do_body
        // (the entry's only effect is the variable init,
        // which falls through to the do-while start without
        // an explicit Goto). Without treating these as glue,
        // the BFS only visits the entry and flags the
        // entire do-while (do_body + if-merge + do_test +
        // do_exit) as DEADCODE — which the Juliet CWE-835
        // good variants all hit. The for/while labels
        // already have this treatment; do-while was
        // overlooked in the original R117 implementation.
        return label.startsWith("after_return")
                || label.startsWith("after_if")
                || label.startsWith("after_branch")
                || label.startsWith("after_break")
                || label.startsWith("after_continue")
                || label.startsWith("if_then_")
                || label.startsWith("if_else_")
                || label.startsWith("while_test_")
                || label.startsWith("while_body_")
                || label.startsWith("while_exit_")
                || label.startsWith("for_test_")
                || label.startsWith("for_body_")
                || label.startsWith("for_step_")
                || label.startsWith("for_exit_")
                || label.startsWith("do_test_")
                || label.startsWith("do_body_")
                || label.startsWith("do_exit_");
    }

    /**
     * R118-7 helper: is {@code label} a loop-construction
     * glue block? Loop glue blocks (for_* / while_* / do_*)
     * are part of the loop CFG and their successor Goto
     * targets represent real control flow that should be
     * followed during BFS reachability. The if/after_return
     * glue blocks, by contrast, are structural builder
     * artefacts whose Goto targets are NOT real flow (e.g.
     * an {@code after_return_N} Goto to {@code if_merge_M}
     * does NOT mean {@code if_merge_M} is reachable — it
     * is a builder-level placeholder for "the next block
     * after a return", and {@code if_merge_M} may carry
     * real C code that is in fact unreachable from entry).
     *
     * <p>The distinction matters because the R118-7 BFS
     * seeds the work list with glue blocks so the do-while
     * case (whose entry has no successor to do_body) is
     * correctly explored. If we seeded ALL glue blocks,
     * the after_return_N → if_merge_M path would
     * incorrectly mark user-code as reachable, breaking
     * the canonical R117-1
     * {@code if/else return; return 99;} case where
     * {@code return 99} (in if_merge) is supposed to be
     * dead code.</p>
     */
    private static boolean isLoopGlue(String label) {
        return label.startsWith("while_test_")
                || label.startsWith("while_body_")
                || label.startsWith("while_exit_")
                || label.startsWith("for_test_")
                || label.startsWith("for_body_")
                || label.startsWith("for_step_")
                || label.startsWith("for_exit_")
                || label.startsWith("do_test_")
                || label.startsWith("do_body_")
                || label.startsWith("do_exit_");
    }

    /** True iff the last non-Nop instruction in {@code block}
     *  is a control-flow terminator. Used to decide whether
     *  a synthetic fall-through edge to {@code N+1} should
     *  be added during BFS. */
    private static boolean blockEndsInTerminator(TacBasicBlock block) {
        for (int i = block.instructions().size() - 1; i >= 0; i--) {
            TacInstruction ins = block.instructions().get(i);
            if (ins instanceof TacInstruction.Nop
                    || ins instanceof TacInstruction.Comment
                    || ins instanceof TacInstruction.Label) continue;
            return isTerminator(ins);
        }
        return false;
    }

    private static TacBasicBlock blockByLabel(TacFunction fn, String label) {
        for (TacBasicBlock b : fn.blocks()) {
            if (b.label().equals(label)) return b;
        }
        return null;
    }

    /** Index of a block by label, or -1 if not found. */
    private static int indexOf(TacFunction fn, String label) {
        for (int i = 0; i < fn.blocks().size(); i++) {
            if (fn.blocks().get(i).label().equals(label)) return i;
        }
        return -1;
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        java.util.List<DeadItem> items = deadByFunction.get(fs.function());
        if (items == null || items.isEmpty()) return;
        for (DeadItem item : items) {
            TacInstruction ins = item.ins();
            String what = ins == null
                    ? "Dead code: unreachable block '" + item.block().label() + "'"
                    : "Dead code after terminator";
            // When the item has no associated instruction
            // (unreachable block) and the block has no
            // instructions at all, skip — there's nothing
            // to point at.
            if (ins == null && item.block().instructions().isEmpty()) continue;
            reporter.report(new Finding(
                    Finding.Kind.DEADCODE,
                    Finding.Severity.LOW,
                    what,
                    fs.function(),
                    ins,
                    null, null,
                    // R259: this checker used to emit a null rule id.
                    // The engine's rule-id backstop has no mapping for
                    // DEADCODE, so the finding stayed unattributed and
                    // never reached a registered rule. Set it here.
                    "fathom:CWE-561"));
        }
    }

    /** Reset for test isolation. */
    static void resetStaticState() {
        // No static state; method provided for symmetry with other checkers.
    }
}
