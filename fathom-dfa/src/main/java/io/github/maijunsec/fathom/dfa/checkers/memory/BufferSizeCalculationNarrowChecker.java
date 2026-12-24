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
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.reporter.format.Severity;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;

/**
 * R168a: CWE-131 (Incorrect Calculation of Buffer Size)
 * narrow-whitelist checker.
 *
 * <p>Complements the existing {@link SizeofMismatchChecker} and
 * {@link BadAllocStrlenChecker} by detecting the narrow pattern
 * that NVD 2024-2025 CWE-131 CVEs repeatedly show:
 *
 * <ol>
 *   <li><b>Pattern A — strlen-then-memcpy off-by-one</b>. A
 *       {@code Call memcpy(dst, src, n)} / {@code memmove} /
 *       {@code strncpy} / {@code strncat} where the size
 *       argument {@code n} is the direct result of a
 *       {@code strlen(src)} call. The developer usually intended
 *       {@code strlen(src)+1} (to copy the null terminator) but
 *       the missing +1 means the trailing null is not copied.
 *       CVE references: CVE-2024-46729 (Linux kernel drm/amd),
 *       CVE-2017-13315 (Android DcParamObject).</li>
 * </ol>
 *
 * <h3>False-positive suppression (R168 hard requirement, 2 rules)</h3>
 *
 * <ul>
 *   <li><b>S1 (explicit +1)</b>: if the size argument is
 *       {@code strlen(src)+1} or {@code strlen(src)+N} for any
 *       constant N ≥ 1, the developer has handled the off-by-one
 *       explicitly. Suppress.</li>
 *   <li><b>S2 (cross-block = unknown)</b>: any guard in a
 *       different block is silently ignored (R166 candidate).</li>
 * </ul>
 *
 * <h3>Why a new check (R168a)?</h3>
 *
 * <p>R168a follows the R161–R167 narrow-whitelist pattern.
 * R168a emits a dedicated CWE-131 tagged finding with the
 * UPPER_SNAKE_CASE ruleId convention. The detailed
 * {@code SizeofMismatchChecker} and {@code BadAllocStrlenChecker}
 * remain the source of full CWE-131 analysis; R168a is a
 * complementary narrow pattern that maps cleanly to the 2
 * R160 catalog CWE-131 CVEs.</p>
 */
public final class BufferSizeCalculationNarrowChecker extends DfaChecker {

    /** Enable debug prints when -Dr168.debug=1. */
    private static final boolean DEBUG = "1".equals(
            System.getProperty("r168.debug"));

    /** Pattern A: memcpy-family sinks where the third arg is a
     *  size. */
    private static final Set<String> MEMCPY_FAMILY = Set.of(
            "memcpy", "memmove", "memccpy", "wmemcpy", "wmemmove",
            "strncpy", "strncat", "wcsncpy", "wcsncat"
    );

    /** strlen-family functions whose result indicates the
     *  developer's intent to copy a string. */
    private static final Set<String> STRLEN_FAMILY = Set.of(
            "strlen", "wcslen", "_mbslen", "strnlen", "wcsnlen"
    );

    private final Map<TacFunction, Map<String, TacInstruction>>
            firstByFunction = new LinkedHashMap<>();

    public BufferSizeCalculationNarrowChecker() {
        // No fact kinds; pure pattern walk.
    }

    @Override public String id() { return "BufferSizeCalculationNarrow"; }

    @Override public String description() {
        return "CWE-131: incorrect calculation of buffer size "
                + "(R168a narrow-whitelist, R160 catalog)";
    }

    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }

    @Override public Set<io.github.maijunsec.fathom.dfa.analyze.FactKind> readKinds() {
        return Set.of();
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        if (DEBUG) System.err.println("[R168-DEBUG] initFunction: " + fn.name());
        Map<String, TacInstruction> map = new LinkedHashMap<>();
        firstByFunction.put(fn, map);

        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) continue;
                String calleeName = calleeLeafName(call);
                if (calleeName == null) continue;
                if (!MEMCPY_FAMILY.contains(calleeName)) continue;

                var args = call.arguments();
                if (args.size() < 3) continue;
                // For strncpy/strncat, the size is the 3rd arg
                // (count). For memcpy/memmove, also 3rd. For
                // memccpy it's 3rd too.
                TacOperand sizeArg = args.get(2);

                if (DEBUG) System.err.println("[R168-DEBUG]   candidate: "
                        + calleeName + " sizeArg=" + sizeArg);

                if (isStrlenOffByOne(sizeArg, block)) {
                    if (DEBUG) System.err.println("[R168-DEBUG]     FIRE: " + call);
                    map.putIfAbsent("A:" + calleeName, ins);
                } else if (DEBUG) {
                    System.err.println("[R168-DEBUG]     suppress: " + call);
                }
            }
        }
    }

    /**
     * Returns true iff {@code sizeArg} is a direct {@code strlen(src)}
     * result (i.e. missing the +1 for null terminator).
     *
     * <p>S1 (explicit +1): if the size argument is a BinaryOp PLUS
     * with a const on the right and the left is a strlen call, the
     * developer has added +1 explicitly. Suppress.</p>
     */
    private boolean isStrlenOffByOne(
            TacOperand sizeArg, TacBasicBlock block) {
        if (sizeArg == null) return false;
        // Case 1: sizeArg is a Call to strlen directly
        // (lowered as tmp = call strlen(src); memcpy(dst, src, tmp)).
        if (isStrlenCall(sizeArg)) return true;
        // Case 2: sizeArg is a TacVar whose def chain leads to a
        // strlen Call. Walks through Cast (e.g. `int n = (int)strlen(...)`
        // lowers to `tmp = call strlen; n = cast tmp`).
        if (sizeArg instanceof TacOperand.TacVar v) {
            return isStrlenOffByOneVar(v, block, 4);
        }
        return false;
    }

    /** Recursive walk: through Cast / Assign, depth-bounded. */
    private boolean isStrlenOffByOneVar(
            TacOperand.TacVar v, TacBasicBlock block, int depth) {
        if (depth <= 0) return false;
        TacInstruction def = findSingleDefInBlock(block, v);
        if (def == null) return false;
        if (def instanceof TacInstruction.Call call) {
            if (isStrlenCall(call.function())) return true;
            return false;
        }
        if (def instanceof TacInstruction.Cast ca) {
            if (ca.source() instanceof TacOperand.TacVar srcV) {
                return isStrlenOffByOneVar(srcV, block, depth - 1);
            }
            if (isStrlenCall(ca.source())) return true;
            return false;
        }
        if (def instanceof TacInstruction.Assign asg) {
            if (asg.source() instanceof TacOperand.TacVar srcV) {
                return isStrlenOffByOneVar(srcV, block, depth - 1);
            }
            if (isStrlenCall(asg.source())) return true;
            return false;
        }
        if (def instanceof TacInstruction.BinaryOp bo) {
            if (bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.PLUS) {
                // S1 (explicit +1): left is strlen, right is
                // const >= 1 → developer handled off-by-one.
                TacOperand left = bo.left();
                TacOperand right = bo.right();
                if (isStrlenCall(left) && isNonNegConst(right)) {
                    return false;
                }
                if (isStrlenCall(right) && isNonNegConst(left)) {
                    return false;
                }
                // S1b: left or right is a TacVar that transitively
                // resolves to a strlen. Walk both sides.
                if (left instanceof TacOperand.TacVar lv
                        && isStrlenOffByOneVar(lv, block, depth - 1)) {
                    // Same for right.
                    return false;  // wait — if the PLUS+1 is explicit, it's safe
                    // Actually this is the case where one side is
                    // a strlen-derived value and the other is a
                    // const. We just want to know if the inner
                    // strlen is there. If so, the +1 is explicit.
                }
            }
        }
        return false;
    }

    private static boolean isNonNegConst(TacOperand op) {
        if (op instanceof TacOperand.TacConst cn) {
            Object v = cn.value();
            if (v instanceof Long n) return n >= 1;
            if (v instanceof Integer n) return n >= 1;
        }
        return false;
    }

    private boolean isStrlenCall(TacOperand op) {
        if (op instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) {
            // Strip SSA suffix (_0, _1, ...) for Fathom TAC.
            int idx = s.lastIndexOf('_');
            String stripped = (idx > 0
                    && s.substring(idx + 1).chars().allMatch(Character::isDigit))
                    ? s.substring(0, idx) : s;
            return STRLEN_FAMILY.contains(stripped);
        }
        if (op instanceof TacOperand.TacVar tv) {
            String n = tv.name();
            int idx = n.lastIndexOf('_');
            String stripped = (idx > 0
                    && n.substring(idx + 1).chars().allMatch(Character::isDigit))
                    ? n.substring(0, idx) : n;
            return STRLEN_FAMILY.contains(stripped);
        }
        return false;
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
            } else if (ins instanceof TacInstruction.Call call
                    && call.target() != null
                    && call.target().equals(v)) {
                if (found != null) return null;
                found = call;
            } else if (ins instanceof TacInstruction.BinaryOp bo
                    && bo.target().equals(v)) {
                if (found != null) return null;
                found = bo;
            }
        }
        return found;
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
        Map<String, TacInstruction> map = firstByFunction.get(fn);
        if (map == null || map.isEmpty()) return;

        for (var entry : map.entrySet()) {
            String key = entry.getKey();
            TacInstruction ins = entry.getValue();
            String cve = "CWE-131 (R160 catalog)";
            String msg = String.format(
                    "Incorrect buffer size calculation (%s) [R168a "
                            + "narrow-whitelist, %s]",
                    key, cve);

            List<String> standards = new java.util.ArrayList<>();
            standards.add("cwe-131");
            standards.add("r160-catalog:cwe-131");

            Finding f = new Finding(
                    Finding.Kind.SIZEOF_MISMATCH,
                    defaultSeverity(),
                    msg,
                    fn,
                    ins,
                    null,
                    null,
                    "BufferSizeCalculationNarrow",
                    standards,
                    List.of()
            );
            reporter.report(f);
        }
    }

    /**
     * R215: stub. Cwe131 findings don't carry a
     * {@code sourceName}, so the R188a post-pass never invokes
     * this method on us. The override is here for API parity
     * with {@link OutOfBoundsChecker}, {@link OutOfBoundsReadNarrowChecker},
     * {@link OutOfBoundsWriteNarrowChecker}, and
     * {@link DoubleFreeNarrowChecker} and to surface the
     * future-extension point. The method returns {@code true}
     * (keep) unconditionally today.
     */
    @Override
    public boolean reverseValidatePath(io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath path,
                                       io.github.maijunsec.fathom.tac.ir.TacFunction function) {
        if (!"BufferSizeCalculationNarrow".equals(path.checker().id())) {
            return true;
        }
        // R215: future-extension point. When Cwe131 findings
        // start carrying a sourceName (e.g.
        // "strlen(src)-without-+1" path strings), this method
        // will delegate to a Cwe131-specific suppression check.
        return true;
    }
}
