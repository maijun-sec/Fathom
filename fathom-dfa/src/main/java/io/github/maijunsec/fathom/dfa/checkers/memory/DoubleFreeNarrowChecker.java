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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R167b: CWE-415 (Double Free) narrow-whitelist checker.
 *
 * <p>Complements the existing {@link UseAfterFreeChecker} (R83,
 * CWE-416 use-after-free) and {@link UseAfterFreeNarrowChecker}
 * (R163, return-after-free) by detecting the narrow pattern that
 * NVD 2024-2025 CWE-415 CVEs repeatedly show:
 *
 * <ol>
 *   <li><b>Pattern A — same pointer freed twice (intra-function,
 *       no realloc in between)</b>. A {@code Call free_0(p)}
 *       where {@code p} is a {@code TacVar} (or SSA version) that
 *       was already freed earlier in the same function, and the
 *       pointer was NOT re-assigned or re-allocated in between.
 *       CVE references: CVE-2021-3178 (Lua), CVE-2021-29647
 *       (Linux kernel), CVE-2021-3348 (Linux kernel nfs).</li>
 * </ol>
 *
 * <h3>False-positive suppression (R167 hard requirement, 2 rules)</h3>
 *
 * <ul>
 *   <li><b>S1 (re-allocation)</b>: if the freed pointer is
 *       re-assigned (Assign) or re-allocated (Call malloc/calloc/
 *       realloc) between the two frees, suppress. Canonical
 *       {@code free(p); p = malloc(n); free(p);} is safe.</li>
 *   <li><b>S2 (cross-block = unknown)</b>: any guard in a
 *       different block is silently ignored (R166 candidate).</li>
 * </ul>
 *
 * <h3>Why a new check (R167b) and not a refinement of R83/R163?</h3>
 *
 * <p>R83 and R163 are CWE-416 (use-after-free) — they detect
 * <em>uses</em> of freed memory. R167b is CWE-415 (double free)
 * — it detects <em>releases</em> of already-freed memory. R83
 * has limited cross-block tracking; R167b's narrow-whitelist
 * tracks freed state per SSA version across the whole function
 * (intra-function only).</p>
 */
public final class DoubleFreeNarrowChecker extends DfaChecker {

    /** Enable debug prints when -Dr167.debug=1. */
    private static final boolean DEBUG = "1".equals(
            System.getProperty("r167.debug"));

    /** Free-call family — matches R83 / R163's `freeCall` set so
     *  R167b agrees with R83 / R163 on what counts as a free.
     *  Accepts both raw "free" and SSA-suffixed "free_0" forms
     *  (Fathom TAC sometimes emits the latter). */
    private static final Set<String> FREE_CALL_FAMILY = Set.of(
            "free", "free_0", "_free",
            "delete", "operator delete", "operator delete[]"
    );

    /** Allocator family — used by S1 (re-allocation suppression). */
    private static final Set<String> MALLOC_FAMILY = Set.of(
            "malloc", "calloc", "realloc", "kmalloc", "kzalloc",
            "kcalloc", "xmalloc", "xcalloc", "Malloc", "Allocate"
    );

    /** Per function: pointer key (TacVar SSA form) -> the
     *  *second* free instruction that double-freed it. We
     *  emit the finding at this location (the violation site).
     *  The first free is the canonical "first free" location
     *  stored in {@code firstFreeByFunction} for diagnostic
     *  cross-reference. */
    private final Map<TacFunction, Map<TacOperand.TacVar, TacInstruction>>
            doubleFreeByFunction = new LinkedHashMap<>();

    /**
     * R230: FactKind used as the SuspiciousPath sink type for
     * Cwe415 double-free findings. The name
     * {@code "DoubleFreeSink"} is namespaced to avoid collision
     * with CommonKinds' {@code "FreeSink"} / {@code "Freed"}.
     * The sourceName is diagnostic-only; suppression is
     * handled by {@link #reverseValidatePath}.
     */
    private final FactKind doubleFreeSinkKind =
            FactKind.builder("DoubleFreeSink")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build();
    /** R230: source-side fact kind (the freed pointer). */
    private final FactKind doubleFreeSourceKind =
            FactKind.builder("DoubleFreeSource")
                    .with(FactKind.Trait.UNTRUSTED_SOURCE)
                    .build();

    public DoubleFreeNarrowChecker() {
        // R230: declare the fact kinds so the analysis engine
        // accepts the SuspiciousPath objects emitted below.
        declareKinds(doubleFreeSinkKind, doubleFreeSourceKind);
    }

    @Override public String id() { return "DoubleFreeNarrow"; }

    @Override public String description() {
        return "CWE-415: double free (R167b narrow-whitelist, "
                + "R160 catalog)";
    }

    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.HIGH; }

    @Override public Set<io.github.maijunsec.fathom.dfa.analyze.FactKind> readKinds() {
        return Set.of();
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        if (DEBUG) System.err.println("[R167-DEBUG] initFunction: " + fn.name());
        Map<TacOperand.TacVar, TacInstruction> doubleFrees = new LinkedHashMap<>();
        doubleFreeByFunction.put(fn, doubleFrees);

        // Walk every instruction in linear order (intra-function),
        // tracking freed pointers. A free on a pointer already in
        // the freed set (without an intervening realloc / re-assign)
        // is a CWE-415 double free; we record the second free's
        // instruction as the violation site.
        Set<TacOperand.TacVar> freed = new LinkedHashSet<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call call) {
                    if (!isFreeCall(call)) continue;
                    if (call.arguments().isEmpty()) continue;
                    TacOperand arg = call.arguments().get(0);
                    if (!(arg instanceof TacOperand.TacVar v)) continue;
                    if (DEBUG) System.err.println("[R167-DEBUG]   free: " + call);

                    if (freed.contains(v)) {
                        if (DEBUG) System.err.println("[R167-DEBUG]     "
                                + "DOUBLE FREE: " + v);
                        doubleFrees.putIfAbsent(v, ins);
                        // Do NOT add v to freed a second time;
                        // leave the freed state for any further
                        // triples (which would also be double
                        // frees at the same location).
                    } else {
                        freed.add(v);
                    }
                    continue;
                }
                // S1 (re-allocation / re-assignment): if a pointer
                // is re-assigned or re-allocated, clear its freed
                // flag. The canonical safe pattern is
                //   free(p); p = malloc(n);
                // where the second free is OK because p is a
                // fresh allocation.
                if (ins instanceof TacInstruction.Assign asg) {
                    if (asg.target() instanceof TacOperand.TacVar tv) {
                        freed.remove(tv);
                    }
                    continue;
                }
                if (ins instanceof TacInstruction.Call call
                        && isMallocCall(call)) {
                    if (call.target() instanceof TacOperand.TacVar tv) {
                        freed.remove(tv);
                    }
                }
            }
        }
    }

    private boolean isFreeCall(TacInstruction.Call c) {
        String name = calleeLeafName(c);
        return name != null && FREE_CALL_FAMILY.contains(name);
    }

    private boolean isMallocCall(TacInstruction.Call c) {
        String name = calleeLeafName(c);
        return name != null && MALLOC_FAMILY.contains(name);
    }

    /** Mirrors R161 / R163 callee-name extraction. */
    private String calleeLeafName(TacInstruction.Call c) {
        TacOperand callee = c.function();
        if (callee instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) {
            int colonColon = s.lastIndexOf("::");
            if (colonColon >= 0) s = s.substring(colonColon + 2);
            int at = s.indexOf('@');
            if (at >= 0) s = s.substring(0, at);
            int dot = s.lastIndexOf('.');
            if (dot >= 0) s = s.substring(dot + 1);
            return s;
        }
        if (callee instanceof TacOperand.TacVar tv) {
            String n = tv.name();
            int idx = n.lastIndexOf('_');
            if (idx > 0) {
                String tail = n.substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    return n.substring(0, idx);
                }
            }
            return n;
        }
        return null;
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        Map<TacOperand.TacVar, TacInstruction> doubleFrees =
                doubleFreeByFunction.get(fn);
        if (doubleFrees == null || doubleFrees.isEmpty()) return;

        for (var entry : doubleFrees.entrySet()) {
            TacOperand.TacVar v = entry.getKey();
            TacInstruction ins = entry.getValue();
            String cve = "CWE-415 (R160 catalog)";
            String msg = String.format(
                    "Double free of %s [R167b narrow-whitelist, %s]",
                    v.name(), cve);

            List<String> standards = new java.util.ArrayList<>();
            standards.add("cwe-415");
            standards.add("r160-catalog:cwe-415");

            Finding f = new Finding(
                    Finding.Kind.DOUBLE_FREE,
                    defaultSeverity(),
                    msg,
                    fn,
                    ins,
                    null,
                    null,
                    "DoubleFreeNarrow",
                    standards,
                    List.of()
            );
            reporter.report(f);
        }
    }
}
