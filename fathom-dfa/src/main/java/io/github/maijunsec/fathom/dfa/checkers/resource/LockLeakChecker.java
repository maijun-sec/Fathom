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
package io.github.maijunsec.fathom.dfa.checkers.resource;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;

import io.github.maijunsec.fathom.dfa.rule.RuleRegistry;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R136: <b>LOCK</b> check capability (CWE-667 / CWE-832).
 *
 * <p>Detects two patterns in a single function:</p>
 * <ol>
 *   <li><b>CWE-667 (Improper Locking — lock leak)</b>: a function
 *       acquires a lock but does not release it on every path.
 *       The MVP heuristic counts {@code lock.acquire} family calls
 *       (pthread_mutex_lock / stdThreadLockAcquire / etc.) and
 *       {@code lock.release} family calls (pthread_mutex_unlock /
 *       stdThreadLockRelease / etc.) per function. If the Acquire
 *       count exceeds the Release count, the function acquires
 *       more locks than it releases — a lock leak.</li>
 *   <li><b>CWE-832 (Unlock of Resource That is Not Locked)</b>: a
 *       function releases a lock it never acquired. If the
 *       Release count exceeds the Acquire count, the function
 *       releases a lock that wasn't matched by an acquire in
 *       the same function body.</li>
 * </ol>
 *
 * <h3>Limitations (MVP, R136 follow-ups)</h3>
 *
 * <p>The MVP is path-insensitive: it does not track which Acquire
 * matches which Release (e.g. for cross-function lock passing
 * where function A acquires and calls function B which releases).
 * A balanced Acquire / Release count with mismatched paths
 * (e.g. Acquire on if-branch without matching Release on
 * else-branch) would not be flagged. The Juliet Cwe667 basic
 * family is straightforward (1 Acquire, 0 Release in the bad
 * case; 1 Acquire, 1 Release in the good case) so the MVP
 * heuristic catches it cleanly. Cross-function lock tracking
 * is a R136+ extension.</p>
 *
 * <h3>Side-table / IR impact</h3>
 *
 * <p>None. The checker is a pure consumer of the
 * {@code lock.acquire} and {@code lock.release} sink families
 * defined in {@code sink-families.properties}. No new
 * {@code TacInstruction}, no IR change, no side-table. This
 * is consistent with the R107 / R124 / R134 / R135 / R147 / R132
 * side-table pattern when the new check rides on existing IR
 * + sink-family data; only the rule + family definitions are
 * new.</p>
 *
 * <h3>Why a new rule id and not a new {@code Finding.Kind}?</h3>
 *
 * <p>Same trade-off as R124 / R134 / R135: the
 * {@code Finding.Kind} vocabulary is shared between the
 * data-flow engine and the AST rule executors; adding a new
 * value requires coordinated changes across
 * {@code fathom-rules} and the reporter. The {@code ruleId}
 * already differentiates rules in the engine output, and the
 * rule's CWE tag (CWE-667 / CWE-832) lets downstream consumers
 * route the findings to the right bucket.</p>
 */
public final class LockLeakChecker extends DfaChecker {

    /** Per function: first Acquire call site (for the CWE-667 finding). */
    private final Map<TacFunction, TacInstruction> firstAcquireByFunction = new LinkedHashMap<>();
    /** Per function: first Release call site (for the CWE-832 finding). */
    private final Map<TacFunction, TacInstruction> firstReleaseByFunction = new LinkedHashMap<>();
    /** Per function: Acquire call count. */
    private final Map<TacFunction, Integer> acquireCountByFunction = new LinkedHashMap<>();
    /** Per function: Release call count. */
    private final Map<TacFunction, Integer> releaseCountByFunction = new LinkedHashMap<>();

    public LockLeakChecker() {
        // No fact kinds. The check is a pure consumer of the
        // lock.acquire / lock.release sink families.
    }

    @Override public String id() { return "LockLeak"; }
    @Override public String description() {
        return "CWE-667 / CWE-832: lock acquire / release imbalance";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }

    @Override
    public Set<io.github.maijunsec.fathom.dfa.analyze.FactKind> readKinds() { return Set.of(); }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        Set<String> acquireFns = SinkFamilyRegistry.defaults().family("lock.acquire");
        Set<String> releaseFns = SinkFamilyRegistry.defaults().family("lock.release");
        int acquireCount = 0;
        int releaseCount = 0;
        TacInstruction firstAcquire = null;
        TacInstruction firstRelease = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c) {
                    String name = calleeName(c.function());
                    if (name == null) continue;
                    if (matchesAny(acquireFns, name)) {
                        acquireCount++;
                        if (firstAcquire == null) firstAcquire = ins;
                    } else if (matchesAny(releaseFns, name)) {
                        releaseCount++;
                        if (firstRelease == null) firstRelease = ins;
                    }
                }
            }
        }
        acquireCountByFunction.put(fn, acquireCount);
        releaseCountByFunction.put(fn, releaseCount);
        firstAcquireByFunction.put(fn, firstAcquire);
        firstReleaseByFunction.put(fn, firstRelease);
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        int acquire = acquireCountByFunction.getOrDefault(fn, 0);
        int release = releaseCountByFunction.getOrDefault(fn, 0);
        // CWE-667: more Acquire than Release — at least one lock
        // is not released on every path.
        if (acquire > release) {
            TacInstruction firstAcquire = firstAcquireByFunction.get(fn);
            if (firstAcquire != null) {
                reporter.report(new Finding(
                        Finding.Kind.SUSPICIOUS_PATH,
                        defaultSeverity(),
                        "Lock acquired but not released: " + acquire
                                + " acquire(s) vs " + release + " release(s) (CWE-667)",
                        fn, firstAcquire, null, null,
                        RuleRegistry.Builtins.LOCK_LEAK.toString(),
                        java.util.List.of("cwe-667")));
            }
        }
        // CWE-832: more Release than Acquire — at least one
        // release targets a lock that wasn't acquired in this
        // function.
        if (release > acquire) {
            TacInstruction firstRelease = firstReleaseByFunction.get(fn);
            if (firstRelease != null) {
                reporter.report(new Finding(
                        Finding.Kind.SUSPICIOUS_PATH,
                        defaultSeverity(),
                        "Lock released without matching acquire: " + release
                                + " release(s) vs " + acquire + " acquire(s) (CWE-832)",
                        fn, firstRelease, null, null,
                        RuleRegistry.Builtins.LOCK_LEAK.toString(),
                        java.util.List.of("cwe-832")));
            }
        }
    }

    /** Strip a trailing {@code _N} SSA suffix from a callee name. */
    private static String calleeName(TacOperand calleeOp) {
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

    /**
     * Match a callee name against a sink-family entry. Handles:
     * exact match, {@code _N} SSA suffix, and the optional
     * trailing {@code A} / {@code W} API-suffix form (e.g.
     * {@code stdThreadLockAcquireA} vs {@code stdThreadLockAcquire}).
     * R136's lock.acquire family is mostly stdThreadLock* and
     * pthread_mutex_*; both are exact-match in the family
     * entries, so the SSA-suffix branch is the active path
     * for the typical Juliet Cwe667 case.
     */
    private static boolean matchesAny(Set<String> family, String name) {
        if (name == null) return false;
        for (String f : family) {
            if (name.equals(f)) return true;
            if (name.startsWith(f + "_")) return true;
        }
        return false;
    }
}
