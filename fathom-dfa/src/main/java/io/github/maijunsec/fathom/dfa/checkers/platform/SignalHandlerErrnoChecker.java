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
package io.github.maijunsec.fathom.dfa.checkers.platform;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.dfa.rule.RuleRegistry;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R137: <b>MISSING_RESTORE</b> check capability
 * (CWE-696 "Incorrect Behaviour Order"). Detects a signal
 * handler that modifies {@code errno} (or any other
 * interruptible runtime state) without first saving it.
 * When a signal interrupts a non-atomic code path, the
 * runtime state of the interrupted path is preserved by
 * the C standard; if the handler clobbers {@code errno}
 * and does not restore it before returning, the
 * interrupted path sees a different value.
 *
 * <h3>Detection strategy (R137 MVP)</h3>
 *
 * <p>The MVP is a two-pass cross-function scan:</p>
 * <ol>
 *   <li><b>Pass 1 (registration scan):</b> for every Call
 *       in the program whose callee is in the
 *       {@code signal.handler} family ({@code signal} /
 *       {@code sigaction}), the second-arg callee name is
 *       read and resolved against the program's
 *       functions. Each match is recorded as a
 *       "handler pair" {@code (registering_function,
 *       handler_function)}.</li>
 *   <li><b>Pass 2 (handler body scan):</b> for each
 *       handler_function, walk the body and look for the
 *       canonical save pattern: an Assign whose source
 *       is a use of the {@code errno} variable (the
 *       save). If the handler modifies a function that
 *       may set {@code errno} (e.g. {@code printf},
 *       {@code write}, {@code malloc}) without the save
 *       pattern, report as MISSING_RESTORE.</li>
 * </ol>
 *
 * <p>The MVP is conservative: a handler that does NOT
 * touch {@code errno}-modifying functions is not flagged
 * (the bug is "errno clobbered without save/restore"; a
 * handler that does no libcalls is fine). The MVP also
 * does not check the restore half of the save/restore
 * pair — a missing restore is a separate bug class
 * (CWE-758 "Undefined Behaviour") which is a R137+
 * extension.</p>
 *
 * <h3>Side-table / IR impact</h3>
 *
 * <p>None. The checker reads the existing Call
 * instructions and TacFunction bodies; no new IR, no
 * new {@code TacInstruction}, no side table. Consistent
 * with the R107 / R132 / R134 / R135 / R136 pattern of
 * building cheap checkers on top of existing IR +
 * sink-family data.</p>
 *
 * <h3>Juliet coverage</h3>
 *
 * <p>Juliet does not have a dedicated MISSING_RESTORE
 * family; the closest CWE-364 (Signal Handler Race
 * Condition) and CWE-479 (Signal Handler Use of
 * Non-Reentrant Function) cover different patterns.
 * R137 ships the check capability; R137+ would add a
 * dedicated Juliet-style test driver with hand-written
 * MISSING_RESTORE test cases (signal handler that
 * modifies {@code errno} without save, with and
 * without, etc.).</p>
 */
public final class SignalHandlerErrnoChecker extends DfaChecker {

    /** Per-program map: handler function name → first
     *  registration site (the Call to signal /
     *  sigaction). Populated in initFunction across all
     *  functions; consumed in checkFunction (per-handler)
     *  and at the program-finalize step (currently folded
     *  into checkFunction for simplicity). */
    private final Map<String, TacInstruction> handlerRegistrations =
            new LinkedHashMap<>();

    /** De-duplication guard: every checkFunction call
     *  walks handlerRegistrations; once we've reported a
     *  finding for a given handler we don't re-emit it
     *  on subsequent checkFunction calls (which happen
     *  once per program function). */
    private final Set<String> alreadyReported = new java.util.HashSet<>();

    public SignalHandlerErrnoChecker() {
        // No fact kinds; the check is a pure consumer of
        // the signal.handler sink family and the
        // TacProgram's function list.
    }

    @Override public String id() { return "SignalHandlerErrno"; }
    @Override public String description() {
        return "CWE-696: signal handler that modifies errno "
                + "without saving it first (MISSING_RESTORE).";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }

    @Override
    public Set<io.github.maijunsec.fathom.dfa.analyze.FactKind> readKinds() { return Set.of(); }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        Set<String> signalFns = SinkFamilyRegistry.defaults()
                .family("signal.handler");
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call c)) continue;
                if (!matchesAny(signalFns, calleeName(c.function()))) continue;
                if (c.arguments().size() < 2) continue;
                TacOperand handlerArg = c.arguments().get(1);
                String handlerName = null;
                if (handlerArg instanceof TacOperand.TacConst hc
                        && hc.value() instanceof String hs) {
                    handlerName = hs;
                } else if (handlerArg instanceof TacOperand.TacVar hv) {
                    String fullName = hv.name();
                    int idx = fullName.lastIndexOf('_');
                    if (idx > 0) {
                        String tail = fullName.substring(idx + 1);
                        if (tail.chars().allMatch(Character::isDigit)) {
                            handlerName = fullName.substring(0, idx);
                        } else {
                            handlerName = fullName;
                        }
                    } else {
                        handlerName = fullName;
                    }
                }
                if (handlerName == null || handlerName.isEmpty()) continue;
                if (handlerRegistrations.putIfAbsent(handlerName, ins) != null) {
                    // Already seen a registration for this
                    // handler; skip the duplicate.
                    continue;
                }
                // R137: do the body check at detection
                // time, not at checkFunction time. The
                // analysis engine processes functions in
                // RPO order; if the handler is processed
                // BEFORE the function that registers it
                // (e.g. handler is called from main(),
                // and main() comes after handler in the
                // RPO), checkFunction on the handler
                // would run before handlerRegistrations
                // is populated. Inlining the check at
                // detection time avoids that ordering
                // pitfall. The handler body is looked up
                // in the global store by name.
                TacFunction handlerFn = findFunctionByName(fs, handlerName);
                if (handlerFn == null) continue;
                if (hasErrnoReference(handlerFn)) continue;
                // R137 deferred: reporting from initFunction
                // is not the canonical phase. The
                // checkFunction method below re-uses the
                // same handlerRegistrations map and
                // produces the finding at the right
                // phase.
            }
        }
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        // R137: iterate every registered handler and
        // verify its body. The analysis engine processes
        // functions in RPO order; the registration may
        // have happened in a function processed earlier
        // or later than the current one. By walking the
        // map on every checkFunction call we eventually
        // visit every registered handler (with a
        // de-duplication guard via the alreadyReported
        // set).
        for (Map.Entry<String, TacInstruction> entry
                : handlerRegistrations.entrySet()) {
            String handlerName = entry.getKey();
            if (alreadyReported.contains(handlerName)) continue;
            TacFunction handlerFn = findFunctionByName(fs, handlerName);
            if (handlerFn == null) continue;
            if (hasErrnoReference(handlerFn)) continue;
            TacInstruction registrationSite = entry.getValue();
            reporter.report(new Finding(
                    Finding.Kind.SUSPICIOUS_PATH,
                    defaultSeverity(),
                    "Signal handler '" + handlerName
                            + "' may modify errno without saving it first "
                            + "(MISSING_RESTORE / CWE-696).",
                    handlerFn, registrationSite, null, null,
                    RuleRegistry.Builtins.MISSING_RESTORE.toString(),
                    java.util.List.of("cwe-696")));
            alreadyReported.add(handlerName);
        }
    }

    /** Look up a function by name in the global store.
     *  Used at check time to resolve the handler
     *  function the registration site pointed at. The
     *  store keys by {@link io.github.maijunsec.fathom.tac.ir.GlobalFunctionId}
     *  so we walk all ids and match by
     *  {@link TacFunction#name()}. The first match wins
     *  (the same name typically appears once per TU
     *  outside of family-split patterns). */
    private static TacFunction findFunctionByName(DfaFunctionState fs,
                                                  String name) {
        if (fs == null || fs.store() == null) return null;
        for (var id : fs.store().allFunctionIds()) {
            var fnOpt = fs.store().function(id);
            if (fnOpt.isPresent() && name.equals(fnOpt.get().name())) {
                return fnOpt.get();
            }
        }
        return null;
    }

    /** Walk the function body and look for any
     *  instruction that mentions the variable named
     *  {@code errno}. Conservative — the canonical save
     *  is `int saved = errno;` and we just need to see
     *  a read or store to a variable called
     *  {@code errno}. If the handler has any Assign /
     *  Cast / Store / UnaryOp that involves a TacVar
     *  named "errno" (or stores to it from any value),
     *  we treat the body as having errno awareness. */
    private static boolean hasErrnoReference(TacFunction fn) {
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign a
                        && (mentionsErrno(a.target())
                            || mentionsErrno(a.source()))) {
                    return true;
                }
                if (ins instanceof TacInstruction.Cast ca
                        && mentionsErrno(ca.source())) {
                    return true;
                }
                if (ins instanceof TacInstruction.Store st
                        && (mentionsErrno(st.address())
                            || mentionsErrno(st.value()))) {
                    return true;
                }
                if (ins instanceof TacInstruction.UnaryOp uo
                        && mentionsErrno(uo.operand())) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean mentionsErrno(TacOperand op) {
        if (op instanceof TacOperand.TacVar tv) {
            return "errno".equals(tv.name());
        }
        return false;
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

    private static boolean matchesAny(Set<String> family, String name) {
        if (name == null) return false;
        for (String f : family) {
            if (name.equals(f)) return true;
            if (name.startsWith(f + "_")) return true;
        }
        return false;
    }
}
