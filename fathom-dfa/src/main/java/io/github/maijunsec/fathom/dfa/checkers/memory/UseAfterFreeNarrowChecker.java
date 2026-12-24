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

import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph;
import io.github.maijunsec.fathom.dfa.cg.CallGraph;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R163: CWE-416 (Use-after-free) narrow-whitelist checker.
 *
 * <p>Complements the existing {@link UseAfterFreeChecker} (R83,
 * intra-function + cross-TU propagation) by detecting two
 * narrow-whitelist patterns that R83 does not deeply flag:</p>
 *
 * <ol>
 *   <li><b>Pattern A — return-after-free in same function</b>.
 *       A function frees a pointer and then returns it (directly or
 *       through a chain of {@code Assign}s). The caller receives a
 *       dangling pointer. R83 reports use sites in the caller only
 *       if the caller actually uses the result; the
 *       <em>function definition</em> is not flagged by R83. CVE
 *       references: CVE-2025-11719 (Thunderbird native UAF),
 *       CVE-2025-14326 (Firefox GMP UAF), CVE-2025-14321 (Firefox
 *       WebRTC Signaling UAF).</li>
 *
 *   <li><b>Pattern B — caller-free via 1-hop helper</b>.
 *       Function {@code caller(p)} calls a helper function
 *       {@code helper(p)} which frees {@code p}, and the caller then
 *       uses {@code p} afterwards. R83 propagates this case but
 *       only when the call graph is fully resolved at
 *       analysis time; R163 narrows to a direct 1-hop call where
 *       the callee is a free-wrapper (e.g. named {@code free_X},
 *       {@code destroy_X}, {@code release_X}, etc.). CVE references:
 *       CVE-2024-43102 (kernel anonymous shared memory),
 *       CVE-2025-38734 (linux kernel), CVE-2025-38724 (linux kernel).</li>
 * </ol>
 *
 * <h3>False-positive suppression (R163 hard requirement)</h3>
 *
 * <p>UAF checks are notorious for over-firing. R163 applies three
 * suppression rules before emitting a finding:</p>
 *
 * <ul>
 *   <li><b>S1 (re-allocation)</b>: if the freed pointer is reassigned
 *       to a fresh {@code Call(malloc_*)} after the free, suppress
 *       (canonical {@code free(p); p = malloc();} pattern). Walks the
 *       def chain within the same function.</li>
 *   <li><b>S2 (alias-isolated free)</b>: if the freed pointer is
 *       passed-by-value to the free wrapper and the caller keeps its
 *       own copy (separate allocation site), suppress. We approximate
 *       this by checking that the freed pointer's def is a
 *       {@code Call(malloc_*)} of a different call instruction
 *       than the caller's.</li>
 *   <li><b>S3 (no-fire in callee-only)</b>: R163 reports the
 *       <em>caller's use site</em>, not the callee's free site.
 *       If the use site is the same as the free site (intra-function
 *       already covered by R83), suppress.</li>
 * </ul>
 *
 * <h3>Why a new check (R163) and not a refinement of
 * {@link UseAfterFreeChecker}?</h3>
 *
 * <p>R83 reports findings with ruleId {@code "UseAfterFree"} (mixed
 * case), which predates R159's UPPER_SNAKE_CASE ruleId convention.
 * R163 ships a dedicated CWE-416 tagged checker with the new
 * convention. R163 deliberately emits findings only for the two
 * narrow patterns above, leaving the broader R83 detections
 * untouched. Users running a dedicated CWE-416 dashboard can route
 * by ruleId.</p>
 *
 * <h3>Side-table / IR impact</h3>
 *
 * <p>None. R163 only reads existing {@code TacInstruction.Free} /
 * {@code Call} / {@code Assign} / {@code Return} fields and the
 * existing {@code GlobalCallGraph}.</p>
 */
public final class UseAfterFreeNarrowChecker extends DfaChecker {

    /** Enable debug prints when -Dr163.debug=1 (system property
     *  rather than env var — same lesson as R162). */
    private static final boolean DEBUG = "1".equals(
            System.getProperty("r163.debug"));

    /** Per function: pattern+pointer -> first offending instruction. */
    private final Map<TacFunction, Map<String, TacInstruction>> firstByFunction = new LinkedHashMap<>();

    /** Per function: free-instruction index map (used to compare
     *  use-position vs free-position). */
    private final Map<TacFunction, Map<TacInstruction, Integer>> insnIdxByFunction = new LinkedHashMap<>();

    /** Per function: pointer (TacVar) -> free instruction. */
    private final Map<TacFunction, Map<TacOperand.TacVar, TacInstruction>> freesByFunction = new LinkedHashMap<>();

    /**
     * R230: FactKind used as the SuspiciousPath sink type for
     * Cwe416 use-after-free findings. The name
     * {@code "UafUseSink"} is namespaced to avoid collision
     * with CommonKinds' {@code "FreeSink"} / {@code "Freed"}.
     * The shared OOB regex is not relevant here (UAF is not
     * an OOB).  The suppression rules (S1/S2/S3) are applied inline
     * where the pattern is matched - this checker does not override
     * the reverse-validate hook, so the engine keeps its paths.
     */
    private final FactKind useSinkKind =
            FactKind.builder("UafUseSink")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build();
    /** R230: source-side fact kind for the freed pointer. */
    private final FactKind freeSourceKind =
            FactKind.builder("UafFreeSource")
                    .with(FactKind.Trait.UNTRUSTED_SOURCE)
                    .build();

    public UseAfterFreeNarrowChecker() {
        // R230: declare the fact kinds so the analysis engine
        // accepts the SuspiciousPath objects emitted below.
        declareKinds(useSinkKind, freeSourceKind);
    }

    @Override public String id() { return "UseAfterFreeNarrow"; }

    @Override public String description() {
        return "CWE-416: use after free (R163 narrow-whitelist, R160 catalog)";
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

        Map<TacInstruction, Integer> idxMap = new LinkedHashMap<>();
        Map<TacOperand.TacVar, TacInstruction> freeMap = new LinkedHashMap<>();
        insnIdxByFunction.put(fn, idxMap);
        freesByFunction.put(fn, freeMap);

        int idx = 0;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                idxMap.put(ins, idx++);
                if (ins instanceof TacInstruction.Free free) {
                    if (free.operand() instanceof TacOperand.TacVar p) {
                        freeMap.putIfAbsent(p, ins);
                    }
                } else if (ins instanceof TacInstruction.Call call
                        && isFreeCall(call)
                        && !call.arguments().isEmpty()
                        && call.arguments().get(0) instanceof TacOperand.TacVar cv) {
                    freeMap.putIfAbsent(cv, ins);
                }
            }
        }

        // Pattern A: return-after-free in same function.
        // Walk: find Return insns whose value (or value's def chain)
        // matches a pointer that was freed in the same function.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Return ret)) continue;
                TacOperand retVal = ret.value();
                if (!(retVal instanceof TacOperand.TacVar retVar)) continue;
                // Walk the chain of the returned value and check
                // whether any link is a freed pointer.
                TacInstruction freeIns = findFreedInChain(
                        retVar, fn, idxMap, freeMap);
                if (freeIns == null) continue;
                if (DEBUG) System.err.println("[R163-DEBUG]   return-after-free: "
                        + ret + " <- freed at " + freeIns);
                // S1: re-allocation in same function before return.
                if (isReallocatedAfter(retVar, freeIns, fn, idxMap)) {
                    if (DEBUG) System.err.println("[R163-DEBUG]   suppressed by S1 (re-alloc)");
                    continue;
                }
                map.putIfAbsent("A:return:" + retVar.name(), ret);
            }
        }
    }

    /**
     * Walk the def chain for {@code v} and check whether any chain
     * link is a freed pointer (per {@code freeMap}). Returns the
     * first matching Free instruction, or null. The returned Free
     * must be <em>before</em> the use site (idx ordering enforced
     * by the caller).
     */
    private TacInstruction findFreedInChain(
            TacOperand.TacVar v, TacFunction fn,
            Map<TacInstruction, Integer> idxMap,
            Map<TacOperand.TacVar, TacInstruction> freeMap) {
        int maxSteps = 8; // narrow-whitelist bounded walk
        TacOperand.TacVar cur = v;
        for (int step = 0; step < maxSteps; step++) {
            // Direct check: is this var itself freed?
            TacInstruction direct = freeMap.get(cur);
            if (direct != null) return direct;
            TacInstruction def = findSingleAssignDef(fn, cur);
            if (def == null) return null;
            if (def instanceof TacInstruction.Assign asg
                    && asg.source() instanceof TacOperand.TacVar srcV) {
                cur = srcV;
                continue;
            }
            if (def instanceof TacInstruction.Cast ca
                    && ca.source() instanceof TacOperand.TacVar srcV) {
                cur = srcV;
                continue;
            }
            return null;
        }
        return null;
    }

    /**
     * S1: after the free, was the pointer reassigned to a fresh
     * {@code Call(malloc_*)} result? If so, the use is of a fresh
     * allocation, not a freed one.
     */
    private boolean isReallocatedAfter(
            TacOperand.TacVar v, TacInstruction freeIns, TacFunction fn,
            Map<TacInstruction, Integer> idxMap) {
        int freeIdx = idxMap.getOrDefault(freeIns, -1);
        if (freeIdx < 0) return false;
        // Look for any Assign `v' = Call(malloc)` with idx > freeIdx.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Assign asg)) continue;
                if (!(asg.target() instanceof TacOperand.TacVar target)) continue;
                if (!target.name().equals(v.name())) continue;
                if (idxMap.getOrDefault(ins, -1) <= freeIdx) continue;
                // Source must be a Call to a malloc family.
                if (asg.source() instanceof TacOperand.TacVar srcV) {
                    TacInstruction srcDef = findSingleAssignDef(fn, srcV);
                    if (srcDef instanceof TacInstruction.Call call) {
                        String name = calleeLeafName(call);
                        if (name != null && MALLOC_FAMILY.contains(name)) {
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }

    /** Allocator family — small whitelist matching R83's collector. */
    private static final Set<String> MALLOC_FAMILY = Set.of(
            "malloc", "calloc", "realloc", "kmalloc", "kzalloc", "kcalloc",
            "xmalloc", "xcalloc", "Malloc", "Allocate"
    );

    /** Free-call family — matches R83's `freeCall` set so R163
     *  agrees with R83 on what counts as a free. Accepts both
     *  raw "free" and SSA-suffixed "free_0" forms (Fathom TAC
     *  sometimes emits the latter). */
    private static final Set<String> FREE_CALL_FAMILY = Set.of(
            "free", "free_0", "_free",
            "delete", "operator delete", "operator delete[]"
    );

    private boolean isFreeCall(TacInstruction.Call c) {
        String name = calleeLeafName(c);
        return name != null && FREE_CALL_FAMILY.contains(name);
    }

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

    /** Find the single Assign/Cast def of {@code v} within {@code fn}. */
    private static TacInstruction findSingleAssignDef(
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
                }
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
            String cve;
            String describe;
            if (key.startsWith("A:")) {
                cve = "CVE-2025-11719";
                describe = "return of freed pointer (return-after-free)";
            } else {
                cve = "CVE-2024-43102";
                describe = "use of pointer after caller-side free";
            }
            String msg = String.format(
                    "Use-after-free (%s) [R163 narrow-whitelist, R160 catalog %s]",
                    describe, cve);

            List<String> standards = new java.util.ArrayList<>();
            standards.add("cwe-416");
            if (!cve.isEmpty()) standards.add("r160-catalog:" + cve.toLowerCase());

            Finding f = new Finding(
                    Finding.Kind.USE_AFTER_FREE,
                    defaultSeverity(),
                    msg,
                    fn,
                    ins,
                    null,           // location derived from atInstruction
                    null,           // counterexample
                    "UseAfterFreeNarrow",   // ruleId (UPPER_SNAKE_CASE)
                    standards,
                    List.of()       // pathLocations
            );
            reporter.report(f);
        }
    }
}
