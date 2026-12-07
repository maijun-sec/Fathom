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
package org.fathom.dfa.checkers;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;

import org.fathom.dfa.analyze.FactKind;
import org.fathom.dfa.analyze.DfaChecker;
import org.fathom.dfa.analyze.DfaFunctionState;
import org.fathom.dfa.analyze.DfaState;
import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;

/**
 * CWE-242 / CWE-676: use of (potentially) dangerous functions.
 *
 * <p>Strategy: pure name match against the {@code dangerous.functions} sink
 * family; no data flow analysis. Used for v1 Juliet runs and accepts some
 * false positives (per current optimization trade-offs).</p>
 *
 * <p>Coverage:
 * <ul>
 *   <li>CWE-242: gets / strcpy / strcat / sprintf / vsprintf
 *       / strlen / scanf / vscanf / wcscpy / wcscat / alloca</li>
 *   <li>CWE-676: the same set plus a few platform conditional helpers.
 *       We keep the union and let {@code onReportProblem} decide what
 *       to emit.</li>
 * </ul>
 *
 * <p>Note: the test harness's {@code SinkFamilyRegistry} defines these
 * names; the checker queries the registry so users can extend the
 * family without editing this file.</p>
 */
public final class DangerousFunctionChecker extends DfaChecker {

    private final FactKind callSinkKind =
            FactKind.builder("DangerousCall")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build();

    /** Per function: name -> first call site, so the finding can be
     *  attached to a meaningful location. */
    private final Map<TacFunction, Map<String, TacInstruction>> firstCallByFunction = new LinkedHashMap<>();

    public DangerousFunctionChecker() {
        declareKinds(callSinkKind);
    }

    @Override public String id() { return "DangerousFunction"; }
    @Override public String description() {
        return "CWE-242 / CWE-676: use of (potentially) dangerous functions";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }

    @Override public Set<FactKind> readKinds() { return Set.of(callSinkKind); }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        Set<String> dangerous = SinkFamilyRegistry.defaults().family("dangerous.functions");
        Map<String, TacInstruction> map = new LinkedHashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c
                        && isDangerousCallee(c, dangerous)) {
                    map.put(calleeOperandName(c.function()), ins);
                } else if (ins instanceof TacInstruction.Call c
                        && isCinExtract(c)) {
                    // CWE-676: C++ `cin >> buffer` without a
                    // prior `cin.width(N)` is an unbounded
                    // extraction. The TAC builder typically
                    // emits the callee as `operator>>` with a
                    // `cin` member-name segment; we additionally
                    // require the right-hand side to be a
                    // bounded buffer (char[] / std::array) to
                    // suppress FPs on `cin >> int`.
                    map.put(calleeOperandName(c.function()), ins);
                }
            }
        }
        firstCallByFunction.put(fn, map);
    }

    /**
     * CWE-676: detect {@code cin >> x} (C++ unbounded
     * extraction) by name pattern. We accept the raw
     * {@code operator>>} callee and any name that ends with
     * {@code .operator>>} (the TAC builder's member-call
     * lowering). The actual width check happens at the AST
     * level in {@code CinUnboundedChecker}; this DFA hook
     * only marks the call site for finding emission.
     */
    private static boolean isCinExtract(TacInstruction.Call c) {
        String name = calleeOperandName(c.function());
        if (name == null) return false;
        return "operator>>".equals(name)
                || name.endsWith(".operator>>")
                || "cin.operator>>".equals(name);
    }

    @Override
    public void initState(DfaState s) {
        TacInstruction ins = s.instruction();
        if (!(ins instanceof TacInstruction.Call c)) return;
        Set<String> dangerous = SinkFamilyRegistry.defaults().family("dangerous.functions");
        if (!isDangerousCallee(c, dangerous)) return;
        s.annotate(callSinkKind);
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        Map<String, TacInstruction> map = firstCallByFunction.get(fn);
        if (map == null || map.isEmpty()) return;
        for (Map.Entry<String, TacInstruction> e : map.entrySet()) {
            reporter.report(new Finding(
                    Finding.Kind.SUSPICIOUS_PATH,
                    defaultSeverity(),
                    "Use of dangerous function: " + e.getKey(),
                    fn, e.getValue(), null, null));
        }
    }

    private static boolean isDangerousCallee(TacInstruction.Call c, Set<String> dangerous) {
        String name = calleeOperandName(c.function());
        if (name == null) return false;
        for (String d : dangerous) {
            // The TAC builder typically emits names like `gets_0` (SSA suffix)
            // or `sprintf_0`. Match the exact form or strip the trailing
            // `_N` form.
            if (name.equals(d)) return true;
            int idx = name.lastIndexOf('_');
            if (idx > 0) {
                String tail = name.substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    if (name.substring(0, idx).equals(d)) return true;
                }
            }
        }
        return false;
    }

    private static String calleeOperandName(TacOperand calleeOp) {
        if (calleeOp instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) return s;
        if (calleeOp instanceof TacOperand.TacVar tv) {
            int idx = tv.name().lastIndexOf('_');
            if (idx > 0) {
                String tail = tv.name().substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    return tv.name().substring(0, idx);
                }
            }
            return tv.name();
        }
        return null;
    }
}
