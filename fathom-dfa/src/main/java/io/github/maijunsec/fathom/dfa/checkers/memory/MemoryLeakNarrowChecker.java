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
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R168b: CWE-401 (Memory Leak) narrow-whitelist checker.
 *
 * <p>Complements the existing {@link MemoryLeakChecker} (R69,
 * full intra-function + inter-procedural leak analysis) by
 * detecting the narrow pattern that NVD 2024-2025 CWE-401
 * CVEs repeatedly show:
 *
 * <ol>
 *   <li><b>Pattern A — error-path leak</b>. A function
 *       allocates memory (malloc / calloc / kmalloc), then
 *       has an early-return path (Branch on error condition
 *       that leads to a Return) <em>without freeing</em> the
 *       allocated memory. The success path frees correctly.
 *       CVE references: CVE-2025-39948 (Linux kernel ice),
 *       CVE-2025-21954 (Linux kernel netmem), CVE-2025-39848
 *       (Linux kernel ax25).</li>
 * </ol>
 *
 * <h3>False-positive suppression (R168 hard requirement, 2 rules)</h3>
 *
 * <ul>
 *   <li><b>S1 (alloc-is-return-value)</b>: if the function's
 *       Return uses the allocated pointer as the value, the
 *       leak is intentional — the caller takes ownership.
 *       Suppress.</li>
 *   <li><b>S2 (no early return)</b>: if the function has no
 *       Return after the allocation, no leak path is
 *       possible. Suppress.</li>
 * </ul>
 *
 * <h3>Why a new check (R168b)?</h3>
 *
 * <p>R168b follows the R161–R167 narrow-whitelist pattern.
 * R168b emits a dedicated CWE-401 tagged finding with the
 * UPPER_SNAKE_CASE ruleId convention. The detailed
 * {@code MemoryLeakChecker} remains the source of full leak
 * analysis; R168b is a complementary narrow pattern that
 * maps cleanly to the 3 R160 catalog CWE-401 CVEs.</p>
 */
public final class MemoryLeakNarrowChecker extends DfaChecker {

    /** Enable debug prints when -Dr168.debug=1. */
    private static final boolean DEBUG = "1".equals(
            System.getProperty("r168.debug"));

    /** Allocator family — R83 / R163 / R167 alignment. */
    private static final Set<String> MALLOC_FAMILY = Set.of(
            "malloc", "calloc", "realloc", "kmalloc", "kzalloc",
            "kcalloc", "xmalloc", "xcalloc", "Malloc", "Allocate"
    );

    /** Free family — R83 / R163 / R167 alignment. */
    private static final Set<String> FREE_FAMILY = Set.of(
            "free", "free_0", "_free",
            "delete", "operator delete", "operator delete[]"
    );

    private final Map<TacFunction, Map<String, TacInstruction>>
            leakByFunction = new LinkedHashMap<>();

    public MemoryLeakNarrowChecker() {
        // No fact kinds; pure pattern walk.
    }

    @Override public String id() { return "MemoryLeakNarrow"; }

    @Override public String description() {
        return "CWE-401: memory leak (R168b narrow-whitelist, "
                + "R160 catalog)";
    }

    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }

    @Override public Set<io.github.maijunsec.fathom.dfa.analyze.FactKind> readKinds() {
        return Set.of();
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        if (DEBUG) System.err.println("[R168-DEBUG] initFunction: " + fn.name());
        lastFn = fn;
        Map<String, TacInstruction> map = new LinkedHashMap<>();
        leakByFunction.put(fn, map);

        // Walk every block. For each malloc-family Call, record
        // the user-visible target TacVar (skipping through Cast).
        // Then look for: a Return that doesn't use the alloc as
        // its value, AND no free of the alloc's user-visible name
        // appears between the alloc and that return.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) continue;
                if (!isMallocCall(call)) continue;
                if (call.target() == null) continue;

                // Walk forward through Cast to find the
                // user-visible TacVar.
                TacOperand userVar = userVisibleTarget(call.target());
                if (!(userVar instanceof TacOperand.TacVar alloc)) continue;
                if (DEBUG) System.err.println("[R168-DEBUG]   alloc: "
                        + call + " (userVar=" + alloc + ")");

                // Walk the function in linear order, tracking
                // whether alloc is freed yet. If we see a Return
                // before any free of alloc, the early-return path
                // leaks p. S1 (alloc-as-return): if the Return
                // uses alloc as its value, the leak is intentional.
                String allocName = alloc.name();
                boolean allocIsReturnValue = false;
                boolean freed = false;
                boolean fire = false;
                boolean seenAllocHere = false;
                for (TacBasicBlock b2 : fn.blocks()) {
                    for (TacInstruction ins2 : b2.instructions()) {
                        if (ins2 == ins) seenAllocHere = true;
                        if (!seenAllocHere) continue;
                        // Free of alloc?
                        if (ins2 instanceof TacInstruction.Call call2
                                && isFreeCall(call2)
                                && !call2.arguments().isEmpty()) {
                            TacOperand fv = call2.arguments().get(0);
                            if (fv instanceof TacOperand.TacVar fvv
                                    && fvv.name().equals(allocName)) {
                                freed = true;
                            }
                        }
                        // Return with alloc as value?
                        if (ins2 instanceof TacInstruction.Return ret) {
                            if (ret.value() instanceof TacOperand.TacVar rv
                                    && rv.name().equals(allocName)) {
                                // S1: alloc is the return value
                                // (intentional leak to caller).
                                allocIsReturnValue = true;
                            } else if (!freed) {
                                // Early return BEFORE any free
                                // of alloc → leak.
                                fire = true;
                            }
                        }
                    }
                }
                if (DEBUG) System.err.println("[R168-DEBUG]     allocName="
                        + allocName + " allocIsReturn=" + allocIsReturnValue
                        + " freed=" + freed + " fire=" + fire);
                if (allocIsReturnValue) continue;  // FP-S1
                if (!fire) continue;                // FP-S2 / no early return
                if (DEBUG) System.err.println("[R168-DEBUG]     FIRE: " + allocName);
                map.putIfAbsent("A:" + allocName, ins);
            }
        }
    }

    /**
     * Walk through Cast / Assign to find the user-visible TacVar.
     * For {@code p = (char *)malloc(n)} the Fathom TAC lowers to
     * {@code call_0 = malloc(n); cast_0 = (char*) call_0;
     * p_0 = cast_0;}. The user-visible name is {@code p_0}.
     */
    private TacOperand userVisibleTarget(TacOperand callTarget) {
        if (!(callTarget instanceof TacOperand.TacVar tmp)) return callTarget;
        if (lastFn == null) return callTarget;
        for (TacBasicBlock block : lastFn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                // Cast: cast_X = (T) tmp
                if (ins instanceof TacInstruction.Cast ca
                        && ca.source() instanceof TacOperand.TacVar srcV
                        && srcV.name().equals(tmp.name())
                        && srcV.version() == tmp.version()) {
                    return userVisibleTarget(ca.target());
                }
                // Assign: p_0 = tmp (or p_0 = cast_0)
                if (ins instanceof TacInstruction.Assign asg
                        && asg.source() instanceof TacOperand.TacVar srcV
                        && srcV.name().equals(tmp.name())
                        && srcV.version() == tmp.version()) {
                    return userVisibleTarget(asg.target());
                }
            }
        }
        return callTarget;
    }

    private TacFunction lastFn;

    private boolean isMallocCall(TacInstruction.Call c) {
        String name = calleeLeafName(c);
        return name != null && MALLOC_FAMILY.contains(name);
    }

    private boolean isFreeCall(TacInstruction.Call c) {
        String name = calleeLeafName(c);
        return name != null && FREE_FAMILY.contains(name);
    }

    /** Mirrors R161 / R163 / R167 callee-name extraction. */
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
            // Strip SSA _N suffix (Fathom TAC emits "malloc_0"
            // even for TacConst callee names).
            int idx = s.lastIndexOf('_');
            if (idx > 0) {
                String tail = s.substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    s = s.substring(0, idx);
                }
            }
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
        // Set lastFn so userVisibleTarget can walk the function
        // during initFunction. (DfaChecker passes the function via
        // fs.function(); we cache it.)
        if (lastFn != fs.function()) {
            lastFn = fs.function();
        }
        TacFunction fn = fs.function();
        Map<String, TacInstruction> map = leakByFunction.get(fn);
        if (map == null || map.isEmpty()) return;

        for (var entry : map.entrySet()) {
            String key = entry.getKey();
            TacInstruction ins = entry.getValue();
            String cve = "CWE-401 (R160 catalog)";
            String msg = String.format(
                    "Memory leak (%s) [R168b narrow-whitelist, %s]",
                    key, cve);

            List<String> standards = new java.util.ArrayList<>();
            standards.add("cwe-401");
            standards.add("r160-catalog:cwe-401");

            Finding f = new Finding(
                    Finding.Kind.MEMORY_LEAK,
                    defaultSeverity(),
                    msg,
                    fn,
                    ins,
                    null,
                    null,
                    "MemoryLeakNarrow",
                    standards,
                    List.of()
            );
            reporter.report(f);
        }
    }
}
