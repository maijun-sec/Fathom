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
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.reporter.format.Severity;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;

/**
 * CWE-252 / CWE-253: unchecked / incorrectly checked return value.
 *
 * <h3>Strategy (R57)</h3>
 *
 * <p>The R1 strategy was too simple: as long as the surrounding
 * IR contained any {@code Branch} whose condition was any variable
 * sharing a name with the target, the target was removed from the
 * "unchecked" set. But the common Juliet check shape is
 *
 * <pre>
 *   call_0 = fgets(...)
 *   binop_0 = call_0 == NULL
 *   if binop_0 goto if_then else if_else
 * </pre>
 *
 * The Branch's condition is {@code binop_0}, not {@code call_0}.
 * The old code never saw the check and produced a false positive
 * for every Juliet good() variant. R57 walks the def chain of
 * {@code binop_0} back to {@code call_0} and recognises the
 * comparison as a check.</p>
 *
 * <p>R57 also distinguishes CWE-252 (no check) from CWE-253
 * (wrong check). For pointer-returning calls such as
 * {@code fgets}, the correct check is {@code == NULL} (or
 * {@code != NULL}). The wrong-check shape for a value treated
 * as a signed int is {@code < 0}, {@code <= 0}, {@code > 0} or
 * {@code >= 0}. R57 reports CWE-253 when a wrong operator is
 * used on the result of a pointer-returning call.</p>
 */
public final class UncheckedReturnChecker extends DfaChecker {

    private final FactKind errRetKind =
            FactKind.builder("ErrorReturn")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();

    /** Per-function: target var name → call instruction. */
    private final Map<TacFunction, Map<String, TacInstruction>> uncheckedByFunction = new LinkedHashMap<>();

    /** Per-function: call target var name → "wrong check" call site. */
    private final Map<TacFunction, Map<String, TacInstruction>> wrongCheckedByFunction = new LinkedHashMap<>();

    public UncheckedReturnChecker() {
        declareKinds(errRetKind);
    }

    @Override public String id() { return "UncheckedReturn"; }
    @Override public String description() {
        return "CWE-252 / CWE-253: unchecked return value";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }

    @Override public Set<FactKind> readKinds() { return Set.of(errRetKind); }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        Set<String> errorReturnFns = SinkFamilyRegistry.defaults()
                .family("error-return.functions");
        Map<String, TacInstruction> unchecked = new LinkedHashMap<>();
        Map<String, TacInstruction> wrongChecked = new LinkedHashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c
                        && c.target() instanceof TacOperand.TacVar dst
                        && matchesAny(errorReturnFns, calleeName(c.function()))) {
                    String name = dst.name() + "_" + dst.version();
                    CheckStatus status = classifyCall(fn, dst);
                    switch (status) {
                        case CORRECTLY_CHECKED:
                            // do not report
                            break;
                        case WRONGLY_CHECKED:
                            wrongChecked.put(name, ins);
                            break;
                        case UNCHECKED:
                            unchecked.put(name, ins);
                            break;
                    }
                }
            }
        }
        uncheckedByFunction.put(fn, unchecked);
        wrongCheckedByFunction.put(fn, wrongChecked);
    }

    /** Status of a call's return-value check. */
    private enum CheckStatus {
        /** No reference to the call's result anywhere in the function. */
        UNCHECKED,
        /** Referenced, but the check is wrong (e.g. `< 0` on a pointer-returning call). */
        WRONGLY_CHECKED,
        /** Referenced, and the check is correct. */
        CORRECTLY_CHECKED
    }

    /**
     * Walk the function looking for a Branch whose condition
     * references {@code callResult} (directly or through a
     * chain of BinaryOps / UnaryOps / Casts). If a check is
     * found, decide whether it's correct based on the
     * comparison operator and the callee name.
     */
    private CheckStatus classifyCall(TacFunction fn, TacOperand.TacVar callResult) {
        // R57: walk all Branches in the function. If a
        // Branch's condition references callResult (through
        // any chain of binary/unary/cast), it's a check.
        // The check is "correct" when the comparison operator
        // is EQ or NE (treating the result as a NULL/0
        // pointer) for pointer-returning callees, or any
        // comparison for non-pointer callees.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Branch br) {
                    CheckResult res = checkBranchForResult(fn, br, callResult);
                    if (res != CheckResult.NOT_REFERENCED) {
                        return res == CheckResult.CORRECT
                                ? CheckStatus.CORRECTLY_CHECKED
                                : CheckStatus.WRONGLY_CHECKED;
                    }
                }
            }
        }
        return CheckStatus.UNCHECKED;
    }

    private enum CheckResult { NOT_REFERENCED, CORRECT, INCORRECT }

    /**
     * If the Branch's condition references {@code target}
     * (directly or through a chain), return whether the
     * comparison is correct (CORRECT) or wrong (INCORRECT).
     * If the condition does not reference {@code target},
     * return NOT_REFERENCED.
     */
    private CheckResult checkBranchForResult(TacFunction fn, TacInstruction.Branch br,
                                            TacOperand.TacVar target) {
        if (!referencesVarDeep(br.condition(), target, fn, new java.util.HashSet<>())) {
            return CheckResult.NOT_REFERENCED;
        }
        // We have a check. Decide whether the comparison
        // operator is correct.
        return checkCorrectness(fn, br.condition(), target);
    }

    /**
     * Recursively check whether {@code op} (possibly a
     * chain of {@code BinaryOp}/{@code UnaryOp}/{@code Cast})
     * references {@code target}. The {@code visited} set
     * prevents infinite loops on pathological SSA cycles.
     */
    private static boolean referencesVarDeep(TacOperand op,
                                              TacOperand.TacVar target,
                                              TacFunction fn,
                                              java.util.Set<String> visited) {
        if (op == null) return false;
        if (op instanceof TacOperand.TacVar tv) {
            String key = tv.name() + "_" + tv.version();
            if (key.equals(target.name() + "_" + target.version())) {
                return true;
            }
            if (!visited.add(key)) return false;
            TacInstruction def = findSingleDef(fn, tv);
            if (def == null) {
                // R94: findSingleDef deliberately skips
                // Call (R70). For the CWE-253 fgetws < 0
                // pattern (`binop_0 = fgetws(...) < 0;
                // if binop_0 ...`) the chain is
                // binop_0 → BinaryOp → call_1, where
                // BinaryOp's left is call_1 (a Call
                // result). The BinaryOp's def is
                // found, but its left's def is null
                // (findSingleDef returns null for
                // Call). Use findCallAsDef to recognise
                // the Call as the producer of call_1.
                TacInstruction.Call callDef =
                        findCallAsDef(fn, tv);
                if (callDef == null) return false;
                // Match the target against the
                // Call's destination only. The
                // referencesVarDeep call does
                // NOT recurse into the Call's
                // argument list (the R70
                // w32CreateNamedPipe concern).
                return callDef.target() instanceof TacOperand.TacVar ct
                        && ct.name().equals(target.name())
                        && ct.version() == target.version();
            }
            if (def instanceof TacInstruction.BinaryOp bo) {
                return referencesVarDeep(bo.left(), target, fn, visited)
                        || referencesVarDeep(bo.right(), target, fn, visited);
            }
            if (def instanceof TacInstruction.UnaryOp uo) {
                return referencesVarDeep(uo.operand(), target, fn, visited);
            }
            if (def instanceof TacInstruction.Cast ca) {
                return referencesVarDeep(ca.source(), target, fn, visited);
            }
            if (def instanceof TacInstruction.Assign asg) {
                return referencesVarDeep(asg.source(), target, fn, visited);
            }
            // R60: Call as a leaf. The good-G2B shape
            //   `if (!ImpersonateSelf(...))` compiles to
            //     call_0 = ImpersonateSelf(...)
            //     unop_0 = !call_0
            //     Branch(unop_0, ...)
            // Walking the def chain: unop_0 → UnaryOp → call_0
            // (Call). Without the Call case here the checker
            // returns NOT_REFERENCED, misses the check, and
            // every Cwe252 good() variant with `!Win32(...)`
            // or `!ImpersonateSelf(...)` flips from TN to FP.
            // We also need to handle the (rare) case where
            // the Call's arguments themselves reference the
            // target — that can happen with macro-expanded
            // helpers or inlined patterns. Walking the
            // argument list keeps the analysis sound.
            if (def instanceof TacInstruction.Call call) {
                if (call.target() instanceof TacOperand.TacVar ct
                        && ct.name().equals(target.name())
                        && ct.version() == target.version()) {
                    return true;
                }
                for (TacOperand arg : call.arguments()) {
                    if (referencesVarDeep(arg, target, fn, visited)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * Decide whether the comparison at the end of the
     * def-chain starting at {@code op} is a correct check
     * for the callee that produced {@code target}. Correct
     * means EQ/NE for pointer-returning callees (we don't
     * know all the callee signatures, so we apply the
     * "any sign-comparison is wrong for pointer" rule as
     * a conservative default).
     */
    private static CheckResult checkCorrectness(TacFunction fn, TacOperand op,
                                                TacOperand.TacVar target) {
        // Walk to the comparison.
        while (op instanceof TacOperand.TacVar tv) {
            TacInstruction def = findSingleDef(fn, tv);
            if (!(def instanceof TacInstruction.BinaryOp bo)) {
                return CheckResult.CORRECT; // not a comparison; treat as correct
            }
            io.github.maijunsec.fathom.tac.ir.BinaryOperator opKind = bo.op();
            // Logical/short-circuit operators: recurse to find the
            // inner comparison. If the inner is wrong, this is wrong.
            if (opKind == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LOGICAL_AND
                    || opKind == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LOGICAL_OR) {
                CheckResult left = checkCorrectness(fn, bo.left(), target);
                if (left == CheckResult.INCORRECT) return CheckResult.INCORRECT;
                op = bo.right();
                continue;
            }
            // Real comparison: EQ / NE / LT / LE / GT / GE
            switch (opKind) {
                case EQ:
                case NE: {
                    // R60: Only flag the Cwe253 HANDLE /
                    // pointer case when the comparison uses
                    // a non-zero, non-NULL constant and the
                    // callee is a known HANDLE-returning
                    // family (Create*, Alloc*, Get*Handle,
                    // Open*, etc.). The fread / fwrite /
                    // scanf families use EQ/NE with the
                    // expected count (e.g.
                    // `fread() != 100-1`) and those are
                    // perfectly valid checks, so we keep
                    // EQ/NE-with-non-zero as CORRECT unless
                    // the callee name pins the HANDLE
                    // semantic.
                    if (isHandleLikeTarget(target, fn)) {
                        TacInstruction.Call call = findCallInChain(target, fn,
                                new java.util.HashSet<>());
                        if (call != null) {
                            String callee = calleeName(call.function());
                            HandleReturnKind kind = handleReturnKind(callee);
                            if (kind == HandleReturnKind.NULL) {
                                // NULL-returning HANDLE
                                // (CreateMutex / CreateEvent /
                                // CreateSemaphore / RegOpenKey /
                                // LoadLibrary / GetProcessHeap /
                                // OpenSCManager / HeapCreate).
                                // The only correct check is
                                // `== NULL` (rhs == 0). Any
                                // other constant (e.g. -1
                                // for INVALID_HANDLE_VALUE)
                                // is the wrong check.
                                long rhs = extractRhsConstant(fn, bo, target);
                                if (rhs != 0L && rhs != Long.MIN_VALUE) {
                                    return CheckResult.INCORRECT;
                                }
                            } else if (kind == HandleReturnKind.INVALID_HANDLE_VALUE) {
                                // INVALID_HANDLE_VALUE-returning
                                // HANDLE (CreateFile /
                                // CreateNamedPipe /
                                // CreateFileMapping /
                                // MapViewOfFile / CreatePipe /
                                // BeginPaint / FindFirstFile /
                                // HeapCreate). The only correct
                                // check is `== INVALID_HANDLE_VALUE`
                                // (rhs == -1). Any other constant
                                // is the wrong check.
                                long rhs = extractRhsConstant(fn, bo, target);
                                if (rhs != -1L && rhs != Long.MIN_VALUE) {
                                    return CheckResult.INCORRECT;
                                }
                            } else if (kind == HandleReturnKind.RETURNS_ZERO_ON_SUCCESS) {
                                // R71: RpcImpersonateClient /
                                // HRESULT / Win32 BOOL returns 0
                                // on success and non-zero on
                                // failure. The only correct
                                // check is `!= 0` (or
                                // `!= RPC_S_OK`). The bad
                                // pattern `== 0` (or
                                // `== RPC_S_OK`) is INCORRECT.
                                // R71: restrict to EQ — the
                                // `!=` (NE) check is the
                                // correct failure-check, not
                                // a wrong pattern. The v1 R60
                                // generic "any non-zero" rule
                                // would have flagged both EQ
                                // and NE; for the
                                // RETURNS_ZERO_ON_SUCCESS
                                // family only the EQ form is
                                // wrong.
                                if (opKind == io.github.maijunsec.fathom.tac.ir.BinaryOperator.EQ) {
                                    long rhs = extractRhsConstant(fn, bo, target);
                                    if (rhs == 0L) {
                                        return CheckResult.INCORRECT;
                                    }
                                }
                            } else if (kind == HandleReturnKind.STATUS_RETURNING) {
                                // R72: status-returning callees
                                // (fprintf / sprintf / etc.)
                                // return a non-negative count
                                // or 0 on success and
                                // negative on failure. The
                                // correct failure-check is
                                // `< 0` (handled in the
                                // LT/LE/GT/GE branch above —
                                // the v1 R60 INCORRECT is
                                // suppressed for
                                // STATUS_RETURNING). The bad
                                // pattern `== 0` (or `!= 0`,
                                // checking for success / not-
                                // success) is INCORRECT.
                                if (opKind == io.github.maijunsec.fathom.tac.ir.BinaryOperator.EQ) {
                                    long rhs = extractRhsConstant(fn, bo, target);
                                    if (rhs == 0L) {
                                        return CheckResult.INCORRECT;
                                    }
                                }
                            } else if (kind == HandleReturnKind.INT_FAILS_NEGATIVE) {
                                // R72: int callees that fail
                                // with -1 (EOF). The correct
                                // failure-check is `== EOF`
                                // (= -1) or `< 0`. The bad
                                // pattern `== 0` is INCORRECT.
                                if (opKind == io.github.maijunsec.fathom.tac.ir.BinaryOperator.EQ) {
                                    long rhs = extractRhsConstant(fn, bo, target);
                                    if (rhs == 0L) {
                                        return CheckResult.INCORRECT;
                                    }
                                }
                            } else if (kind == HandleReturnKind.RETURNS_SIZE) {
                                // R131: size_t callees
                                // (fread / fwrite / read /
                                // write / recv* / send* /
                                // writev). `== 0` is INCORRECT
                                // because a short transfer
                                // (5 out of 10 items) returns
                                // 5, not 0, and `== 0` would
                                // miss the partial-failure
                                // case. The Cwe253 char_fread
                                // bad() pattern
                                // `if (fread(...) == 0)` is
                                // the canonical example.
                                // (R72's STATUS_RETURNING
                                // already had this rule, but
                                // fread was in that bucket
                                // before the R131 split. The
                                // rule needs to follow the
                                // callee to its new bucket.)
                                if (opKind == io.github.maijunsec.fathom.tac.ir.BinaryOperator.EQ) {
                                    long rhs = extractRhsConstant(fn, bo, target);
                                    if (rhs == 0L) {
                                        return CheckResult.INCORRECT;
                                    }
                                }
                            }
                            // BOOL-returning (Impersonate*,
                            // LogonUser) and unknown: skip.
                        }
                    }
                    return CheckResult.CORRECT;
                }
                case LT:
                case LE:
                case GT:
                case GE:
                    // R72: for status-returning callees
                    // (fprintf / sprintf / etc.), `< 0`
                    // is the CORRECT failure-check
                    // (negative return = error). The
                    // v1 R60 rule "any sign-comparison
                    // is wrong" was overly aggressive
                    // and produced 198 false-positives
                    // on Cwe253 char_/wchar_t_ GOOD
                    // cases. Skip the sign-comparison
                    // INCORRECT for STATUS_RETURNING.
                    if (isHandleLikeTarget(target, fn)) {
                        TacInstruction.Call call = findCallInChain(target, fn,
                                new java.util.HashSet<>());
                        if (call != null) {
                            String callee = calleeName(call.function());
                            if (handleReturnKind(callee)
                                    == HandleReturnKind.STATUS_RETURNING) {
                                return CheckResult.CORRECT;
                            }
                            // R131: size_t callees (fread /
                            // fwrite / read / write / recv*
                            // / send* / writev) — `< 0` is
                            // a tautology because size_t is
                            // unsigned. Same for `<= 0`,
                            // `> 0`, `>= 0`. The Cwe253
                            // char_fwrite bad() pattern
                            // `if (fwrite(...) < 0)` is the
                            // canonical example. Without
                            // this guard the v1 R60 "any
                            // sign-comparison is wrong"
                            // rule would catch it, but
                            // R72's STATUS_RETURNING
                            // exception accidentally
                            // re-suppressed it for the
                            // size_t subset. R131's
                            // RETURNS_SIZE bucket restores
                            // the INCORRECT verdict.
                            if (handleReturnKind(callee)
                                    == HandleReturnKind.RETURNS_SIZE) {
                                return CheckResult.INCORRECT;
                            }
                        }
                    }
                    return CheckResult.INCORRECT;
                default:
                    return CheckResult.CORRECT;
            }
        }
        return CheckResult.CORRECT;
    }

    /**
     * R60: detect calls whose return type is a Windows
     * HANDLE — for these, the only correct check is
     * {@code == NULL} (or {@code != NULL}). The Cwe253
     * w32CreateMutex / w32CreateNamedPipe / w32CreateFile
     * BAD patterns use {@code == INVALID_HANDLE_VALUE}
     * (= {@code -1}) which is wrong.
     *
     * <p>The decision is by callee name: the family of
     * {@code Create*}, {@code Open*}, {@code Heap*},
     * {@code Get*Handle*}, {@code Find*}, and
     * {@code *Begin*Paint*} etc. all return HANDLE-like
     * values. We resolve {@code target} back to its
     * defining Call and look at the callee name.</p>
     */
    private static boolean isHandleLikeTarget(TacOperand.TacVar target,
                                              TacFunction fn) {
        // R60: walk the def chain to find the Call. The
        // Cwe253 w32CreateMutex BAD pattern is
        //   hMutex = CreateMutexA(...)
        //   if (hMutex == INVALID_HANDLE_VALUE)
        // which compiles to
        //   call_0 = CreateMutexA(...)
        //   hMutex_0 = call_0
        //   binop_0 = hMutex_0 == -1
        // `target` here is `binop_0` (the Branch's
        // condition), whose def is a BinaryOp, not a Call.
        // We must walk past the BinaryOp / Assign / Cast /
        // UnaryOp into the operands until we reach a Call
        // (or run out).
        java.util.Set<String> visited = new java.util.HashSet<>();
        return findCallInChain(target, fn, visited) != null;
    }

    private static TacInstruction.Call findCallInChain(
            TacOperand.TacVar start, TacFunction fn,
            java.util.Set<String> visited) {
        // R70: if `start` is itself a Call's destination
        // (e.g. `call_0 = CreateMutexA(...)` and we're
        // called with `start = call_0`), return that Call
        // directly. The v1 logic relied on
        // `findSingleDef` returning the Call, but the
        // R70 refactor of `findSingleDef` deliberately
        // stopped matching Calls (to keep
        // `referencesVarDeep` and `checkCorrectness` from
        // following the Call's def into its arguments —
        // a behaviour change that broke the Cwe252
        // `w32CreateNamedPipe` BAD). This direct scan
        // restores the v1 behaviour for
        // `isHandleLikeTarget` (which is the only caller
        // that passes a Call's result as `start`).
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c
                        && c.target() instanceof TacOperand.TacVar ct
                        && ct.name().equals(start.name())
                        && ct.version() == start.version()) {
                    return c;
                }
            }
        }
        TacInstruction def = findSingleDef(fn, start);
        if (def == null) return null;
        if (def instanceof TacInstruction.Call c) return c;
        // Recurse into operands.
        if (def instanceof TacInstruction.BinaryOp bo) {
            if (bo.left() instanceof TacOperand.TacVar lv
                    && visited.add(lv.name() + "_" + lv.version())) {
                TacInstruction.Call cl = findCallInChain(lv, fn, visited);
                if (cl != null) return cl;
            }
            if (bo.right() instanceof TacOperand.TacVar rv
                    && visited.add(rv.name() + "_" + rv.version())) {
                TacInstruction.Call cl = findCallInChain(rv, fn, visited);
                if (cl != null) return cl;
            }
        } else if (def instanceof TacInstruction.UnaryOp uo) {
            if (uo.operand() instanceof TacOperand.TacVar uv
                    && visited.add(uv.name() + "_" + uv.version())) {
                TacInstruction.Call cl = findCallInChain(uv, fn, visited);
                if (cl != null) return cl;
            }
        } else if (def instanceof TacInstruction.Cast ca) {
            if (ca.source() instanceof TacOperand.TacVar sv
                    && visited.add(sv.name() + "_" + sv.version())) {
                TacInstruction.Call cl = findCallInChain(sv, fn, visited);
                if (cl != null) return cl;
            }
        } else if (def instanceof TacInstruction.Assign asg) {
            if (asg.source() instanceof TacOperand.TacVar sv
                    && visited.add(sv.name() + "_" + sv.version())) {
                TacInstruction.Call cl = findCallInChain(sv, fn, visited);
                if (cl != null) return cl;
            }
        }
        return null;
    }

    private static boolean isHandleCalleeName(String callee) {
        return handleReturnKind(callee) != HandleReturnKind.NONE;
    }

    /**
     * R70: classify a HANDLE-returning callee by the
     * sentinel value it returns on failure. The Win32 API
     * has two failure-sentinel conventions:
     *
     * <ul>
     *   <li>{@code NULL} ({@code 0}) — CreateMutex,
     *   CreateEvent, CreateSemaphore, RegOpenKey,
     *   LoadLibrary, GetProcessHeap, OpenSCManager,
     *   HeapCreate. The only correct check is
     *   {@code == NULL}.</li>
     *
     *   <li>{@code INVALID_HANDLE_VALUE} ({@code -1}) —
     *   CreateFile, CreateNamedPipe, CreateFileMapping,
     *   MapViewOfFile, CreatePipe, BeginPaint,
     *   FindFirstFile, CreateProcess (returns
     *   INVALID_HANDLE_VALUE for some failure modes).
     *   The only correct check is
     *   {@code == INVALID_HANDLE_VALUE}.</li>
     * </ul>
     *
     * A third family (BOOL-returning, e.g. Impersonate*,
     * LogonUser) returns 0 on failure; we don't flag
     * those as INCORRECT here (the existing v1 R60
     * wrong-check logic in {@code checkCorrectness} for
     * sign-comparison on bool still applies).
     *
     * The classification is conservative: a callee name
     * not in either list falls into {@code NONE} and is
     * treated as "unknown", which keeps the v1 R60
     * "any non-zero EQ/NE comparison is wrong" rule
     * OFF (so we don't regress for unseen callees).
     */
    private static HandleReturnKind handleReturnKind(String callee) {
        if (callee == null) return HandleReturnKind.NONE;
        // NULL-returning HANDLE
        if (callee.startsWith("CreateMutex")
                || callee.startsWith("CreateEvent")
                || callee.startsWith("CreateSemaphore")
                || callee.startsWith("CreateIoCompletionPort")
                || callee.startsWith("RegOpenKey")
                || callee.startsWith("RegCreateKey")
                || callee.startsWith("OpenSCManager")
                || callee.startsWith("LoadLibrary")
                || callee.startsWith("GetProcessHeap")
                || callee.startsWith("HeapCreate")
                || callee.startsWith("Duplicate")) {
            return HandleReturnKind.NULL;
        }
        // INVALID_HANDLE_VALUE-returning HANDLE
        if (callee.startsWith("CreateFile")
                || callee.startsWith("CreateNamedPipe")
                || callee.startsWith("CreateFileMapping")
                || callee.startsWith("MapViewOfFile")
                || callee.startsWith("CreatePipe")
                || callee.startsWith("BeginPaint")
                || callee.startsWith("FindFirstFile")
                || callee.startsWith("CreateProcess")) {
            return HandleReturnKind.INVALID_HANDLE_VALUE;
        }
        // R71: RpcImpersonateClient / HRESULT / Win32 BOOL
        // — returns 0 on success, non-zero on failure.
        // The correct failure-check is `!= 0` (or
        // `!= RPC_S_OK` for RpcImpersonateClient, or
        // `!= S_OK` for HRESULT). The bad pattern
        // `== 0` (or `== RPC_S_OK`) is INCORRECT.
        if (callee.startsWith("RpcImpersonateClient")) {
            return HandleReturnKind.RETURNS_ZERO_ON_SUCCESS;
        }
        // R72: status-returning functions
        // (fprintf / sprintf / scanf / etc.) — return a
        // non-negative count or 0 on success, negative
        // on failure. The correct failure-check is
        // `< 0` (LT 0). The bad patterns are
        // `== 0` (checking for success) and
        // `>= 0` (GE 0, also checking for success).
        // Status-returning callees are kept distinct
        // from RETURNS_ZERO_ON_SUCCESS because the
        // `== 0` and `< 0` semantics are inverted: for
        // RETURNS_ZERO_ON_SUCCESS, `== 0` is success
        // (CORRECT), for STATUS_RETURNING, `== 0` is
        // also success but the bad check is the same
        // EQ form because the user should be checking
        // for the failure indicator (`< 0`).
        //
        // R72 caveat: NOT all Cwe253 status-returning
        // families use `== 0` as the BAD pattern. The
        // Cwe253 char_fgets family uses `< 0` as the
        // BAD (because fgets returns char* which is
        // NULL on failure — the GOOD uses `== NULL`).
        // fgets is therefore in the NULL family, not
        // STATUS_RETURNING.
        // R72 + R72b: status-returning functions
        // (fprintf / sprintf / scanf / etc.) — return
        // a non-negative count or 0 on success, negative
        // on failure. The correct failure-check is
        // `< 0` (LT 0). The bad patterns are
        // `== 0` (checking for success) and
        // `>= 0` (GE 0, also checking for success).
        //
        // R72b: extended with wide-char variants
        // (wprintf / fwprintf / wscanf / fwscanf /
        // swprintf / swscanf / fputws), the
        // C-standard status-returning file ops
        // (puts / remove / rename), and the Win32
        // macro-expanded forms
        // (`_putws` / `_wremove` / `_wrename`).
        // The Cwe253 wchar_t_puts_01 case uses
        // `PUTS` which expands to `_putws` on Win32
        // and `puts` on POSIX — both return int and
        // the BAD pattern `== 0` is INCORRECT for
        // STATUS_RETURNING. The Cwe253
        // wchar_t_remove_01 / wchar_t_rename_01
        // cases use `REMOVE` / `RENAME` which expand
        // to `_wremove` / `_wrename` (Win32) or
        // `remove` / `rename` (POSIX) — same
        // status-returning semantics.
        if (callee.startsWith("fprintf") || callee.startsWith("printf")
                || callee.startsWith("sprintf") || callee.startsWith("snprintf")
                || callee.startsWith("vfprintf") || callee.startsWith("vprintf")
                || callee.startsWith("vsprintf") || callee.startsWith("vsnprintf")
                || callee.startsWith("fscanf") || callee.startsWith("scanf")
                || callee.startsWith("sscanf") || callee.startsWith("vscanf")
                || callee.startsWith("vfscanf") || callee.startsWith("vsscanf")
                // R131: fread / fwrite / read / write /
                // recv* / send* / writev are *moved out*
                // of STATUS_RETURNING into the new
                // RETURNS_SIZE kind. These callees
                // return size_t (unsigned); a sign-
                // comparison like `< 0` is a
                // tautology. R72's STATUS_RETURNING
                // `< 0` → CORRECT rule was meant to
                // protect the printf family's correct
                // `< 0` check on signed-int returns,
                // but it accidentally also marked
                // fwrite's bad() `< 0` as CORRECT
                // (Cwe253 char_/wchar_t_fwrite_* 36 FN).
                // Splitting the family lets us keep
                // the printf protection (STATUS_RETURNING
                // → CORRECT for `< 0`) while flagging
                // fwrite's tautology (RETURNS_SIZE →
                // INCORRECT for `< 0`).
                || callee.startsWith("fputs")
                // R72b: wide-char variants of the
                // above (matched individually because
                // startsWith would not match e.g.
                // `wprintf` against `fprintf`).
                || callee.startsWith("wprintf")
                || callee.startsWith("fwprintf")
                || callee.startsWith("wscanf")
                || callee.startsWith("fwscanf")
                || callee.startsWith("swprintf")
                || callee.startsWith("swscanf")
                || callee.startsWith("_snwprintf")
                || callee.startsWith("fputws")
                // R72b: C-standard status-returning
                // file ops. `puts` returns non-
                // negative on success, EOF on
                // failure. `remove` / `rename`
                // return 0 on success, non-zero on
                // failure. The BAD pattern `== 0`
                // is INCORRECT (it checks for
                // success, not failure).
                || callee.equals("puts") || callee.equals("_putws")
                || callee.equals("remove") || callee.equals("_wremove")
                || callee.equals("rename") || callee.equals("_wrename")) {
            return HandleReturnKind.STATUS_RETURNING;
        }
        // R131: size_t-returning file / socket I/O.
        // fread / fwrite / read / write / recv* /
        // send* / writev all return size_t (or
        // ssize_t which is signed but on most
        // platforms the failure indicator is the
        // *count* being short, not the sign).
        // For these callees:
        //   - `< 0` / `<= 0` / `> 0` / `>= 0` are
        //     tautologies or wrong comparisons
        //     (the return is unsigned).
        //   - `== 0` is INCORRECT (should compare
        //     against expected count).
        //   - `!= expected_count` is CORRECT.
        if (callee.startsWith("fread") || callee.startsWith("fwrite")
                || callee.startsWith("read") || callee.startsWith("recv")
                || callee.startsWith("recvfrom") || callee.startsWith("recvmsg")
                || callee.startsWith("write") || callee.startsWith("send")
                || callee.startsWith("sendto") || callee.startsWith("writev")) {
            return HandleReturnKind.RETURNS_SIZE;
        }
        // R72: NULL-returning pointer callees
        // (fgets / fgetc / getc / getchar / gets).
        // The Cwe253 BAD pattern is `< 0` (sign-
        // comparison on a pointer, always wrong).
        // The GOOD pattern is `== NULL` (correct
        // failure-check).
        //
        // R72b: add the wide-char variant `fgetws`
        // (which is the wide-char counterpart of
        // fgets and returns NULL on failure —
        // the Cwe253 wchar_t_fgets_01 BAD is
        // `if (fgetws(...) < 0)`).
        if (callee.startsWith("fgets") || callee.startsWith("fgetc")
                || callee.startsWith("getc") || callee.startsWith("getchar")
                || callee.startsWith("gets")
                || callee.startsWith("fgetws")) {
            return HandleReturnKind.NULL;
        }
        // R72: int callees that fail with -1 (EOF).
        // (fputc / fputs / putc / putchar). The
        // Cwe253 BAD pattern is `== 0` (the user
        // should be checking `== EOF` or `< 0`).
        // The GOOD pattern is `== EOF` (=-1).
        //
        // R72b: add wide-char variants
        // `fputwc` / `putwc` / `putwchar`
        // (which return wint_t and use WEOF = -1
        // as the failure sentinel — same as EOF).
        if (callee.startsWith("fputc") || callee.startsWith("fputs")
                || callee.startsWith("putc") || callee.startsWith("putchar")
                || callee.startsWith("fputwc") || callee.startsWith("putwc")
                || callee.startsWith("putwchar")) {
            return HandleReturnKind.INT_FAILS_NEGATIVE;
        }
        // Legacy HANDLE families (kept for the v1 R60
        // checkCompleteness call paths but not used for
        // the R70 wrong-check classification).
        if (callee.startsWith("Create") || callee.startsWith("Open")
                || callee.startsWith("Heap") || callee.startsWith("Global")
                || callee.startsWith("Local") || callee.startsWith("Virtual")
                || (callee.startsWith("Get") && callee.contains("Handle"))
                || (callee.startsWith("Find") && (callee.contains("Window")
                    || callee.contains("File")))
                || callee.startsWith("Begin")) {
            return HandleReturnKind.NONE;
        }
        return HandleReturnKind.NONE;
    }

    /** R70: failure-sentinel classification for HANDLE callees. */
    private enum HandleReturnKind {
        /** Callee is not in any HANDLE family. */
        NONE,
        /** Returns NULL (= 0) on failure. */
        NULL,
        /** Returns INVALID_HANDLE_VALUE (= -1) on failure. */
        INVALID_HANDLE_VALUE,
        /** R71: returns 0 on SUCCESS, non-zero on
         * failure. The correct failure-check is
         * `!= 0`; the bad pattern `== 0` is
         * INCORRECT. Used for RpcImpersonateClient,
         * HRESULT-returning functions, and Win32
         * BOOL-returning functions. */
        RETURNS_ZERO_ON_SUCCESS,
        /** R72: returns a non-negative count or 0 on
         * success, negative on failure. The correct
         * failure-check is `< 0`; the bad pattern
         * `== 0` (or `>= 0`) is INCORRECT. Used for
         * fprintf / sprintf / scanf family. These
         * callees return <code>int</code> (signed), so
         * a negative return on failure is a meaningful
         * signal. */
        STATUS_RETURNING,
        /** R131: returns a <code>size_t</code> (unsigned)
         * count of items transferred — never negative.
         * The failure-mode indicators are: 0 (zero items
         * transferred, possibly due to error or EOF) or a
         * short count (less than the requested count). The
         * correct failure-check is <code>!= expected_count</code>
         * (a NE with the requested item count, often
         * <code>!= nmemb</code> or <code>!= (size_t)100-1</code>).
         * The bad patterns are:
         * <ul>
         *   <li>any sign-comparison — <code>&lt; 0</code>,
         *       <code>&lt;= 0</code>, <code>&gt; 0</code>,
         *       <code>&gt;= 0</code> — because a size_t
         *       is unsigned and can never be negative. The
         *       Cwe253 fwrite bad() pattern
         *       <code>if (fwrite(...) &lt; 0)</code> is
         *       a tautology and never fires. R72's
         *       STATUS_RETURNING logic incorrectly marked
         *       this as CORRECT (to avoid FP on the printf
         *       family's good() pattern, which uses
         *       <code>&lt; 0</code> legitimately on a
         *       signed-int return).</li>
         *   <li><code>== 0</code> — this is a partial check
         *       that misses short-write errors (a transfer
         *       of 5 items out of a requested 10 returns
         *       5, not 0, and <code>== 0</code> would not
         *       fire). The Cwe253 fread bad() pattern
         *       <code>if (fread(...) == 0)</code> is
         *       INCORRECT for the same reason as fwrite's
         *       sign-comparison.</li>
         * </ul>
         * Used for fread / fwrite / read / write / recv /
         * send / recvfrom / recvmsg / writev (the C stdio
         * + POSIX file/socket I/O family). */
        RETURNS_SIZE,
        /** R72: int callees that fail with -1 (EOF).
         * (fputc / fputs / putc / putchar). The
         * correct failure-check is `== -1` (or
         * `< 0`); the bad pattern `== 0` is
         * INCORRECT. */
        INT_FAILS_NEGATIVE
    }

    /**
     * R60: extract the constant on the other side of a
     * comparison BinaryOp, if there is one. Returns the
     * long value when the RHS is a TacConst with a numeric
     * or character value, or {@link Long#MIN_VALUE} when
     * the comparison has no constant side (e.g. compares
     * two vars).
     *
     * <p>R70: walk through {@code TacVar} →
     * {@link TacInstruction.Cast} → {@link TacInstruction.UnaryOp}
     * → {@code TacConst} to recover the underlying
     * constant. The Cwe253 w32CreateMutex BAD pattern
     * {@code if (hMutex == INVALID_HANDLE_VALUE)} lowers
     * to
     * <pre>
     *   unop_0 = -1              // (HANDLE)-1 expands to UnaryOp(MINUS, 1)
     *   cast_0 = (int*) unop_0   // Cast to pointer
     *   binop_0 = hMutex_1 == cast_0
     * </pre>
     * so the RHS of the comparison is a {@code TacVar}
     * ({@code cast_0}), not a {@code TacConst}. Without the
     * walk the comparison looks like "compares two vars"
     * and the Cwe253 INCORRECT detection misses the case.
     * With the walk, {@code cast_0} → {@code unop_0} → 1,
     * negate to -1, and the check fires.</p>
     */
    private static long extractRhsConstant(TacFunction fn,
                                           TacInstruction.BinaryOp bo,
                                           TacOperand.TacVar target) {
        // R70: walk both sides of the comparison through
        // the Assign / Cast / Call chain to find the
        // "target" (or an alias of it) and the
        // "other" (the constant side, possibly wrapped
        // in Cast / UnaryOp). The Cwe253 w32CreateMutex
        // BAD pattern lowers to
        //   call_0 = CreateMutexA(...)
        //   hMutex_1 = call_0
        //   unop_0 = -1
        //   cast_0 = (int*) unop_0
        //   binop_0 = hMutex_1 == cast_0
        // so the LHS is `hMutex_1` (an alias of the call's
        // `call_0` target) and the RHS is `cast_0` (a
        // Cast of a UnaryOp of a constant).
        TacOperand other = findOtherSide(fn, bo, target);
        if (other == null) return Long.MIN_VALUE;
        java.util.OptionalLong v = constantValue(other, fn, new java.util.HashSet<>());
        return v.isPresent() ? v.getAsLong() : Long.MIN_VALUE;
    }

    /**
     * R70: return the operand on the non-target side of a
     * comparison BinaryOp. The "target" may appear as the
     * exact LHS / RHS name or as an alias (one or more
     * Assign / Cast / UnaryOp / Call hops). The "other"
     * side is returned for further constant extraction by
     * {@link #constantValue}.
     */
    private static TacOperand findOtherSide(TacFunction fn,
                                              TacInstruction.BinaryOp bo,
                                              TacOperand.TacVar target) {
        // Direct match on LHS / RHS
        if (isTargetVar(bo.left(), target, fn, new java.util.HashSet<>())) {
            return bo.right();
        }
        if (isTargetVar(bo.right(), target, fn, new java.util.HashSet<>())) {
            return bo.left();
        }
        // Fall back: if either side is a literal TacConst,
        // return the other side (the variable side) so the
        // caller can extract the constant.
        if (bo.left() instanceof TacOperand.TacConst) {
            return bo.right();
        }
        if (bo.right() instanceof TacOperand.TacConst) {
            return bo.left();
        }
        return null;
    }

    /**
     * R70: is {@code op} the target var (or an alias of
     * it)? Walks through Assign, Cast, UnaryOp (operand
     * only — UnaryOp may be a no-op on the alias chain),
     * and Call (target leaf) to recognise
     * {@code hMutex_1 = call_0} where the call's result
     * (`call_0`) is the target. The walk is bounded by
     * {@code visited} to avoid runaway on cycles.
     */
    private static boolean isTargetVar(TacOperand op,
                                        TacOperand.TacVar target,
                                        TacFunction fn,
                                        java.util.Set<String> visited) {
        if (op == null) return false;
        if (op instanceof TacOperand.TacVar tv) {
            if (tv.name().equals(target.name())
                    && tv.version() == target.version()) {
                return true;
            }
            String key = tv.name() + "#" + tv.version();
            if (!visited.add(key)) return false;
            TacInstruction def = findSingleDef(fn, tv);
            if (def == null) return false;
            if (def instanceof TacInstruction.Assign asg) {
                return isTargetVar(asg.source(), target, fn, visited);
            }
            if (def instanceof TacInstruction.Cast ca) {
                return isTargetVar(ca.source(), target, fn, visited);
            }
            if (def instanceof TacInstruction.UnaryOp uo) {
                return isTargetVar(uo.operand(), target, fn, visited);
            }
            if (def instanceof TacInstruction.Call call) {
                if (call.target() instanceof TacOperand.TacVar ct
                        && ct.name().equals(target.name())
                        && ct.version() == target.version()) {
                    return true;
                }
            }
            return false;
        }
        return false;
    }

    /**
     * R70: walk back through {@code Cast} and {@code UnaryOp}
     * to find the underlying numeric constant of an
     * operand. The walk is bounded by {@code visited} to
     * avoid runaway on cycles. Returns
     * {@link java.util.OptionalLong#empty()} when the
     * operand is not a recognised constant.
     *
     * <p>UnaryOp operators handled: {@code PLUS} (identity),
     * {@code MINUS} (negate), {@code BITNOT} (bitwise
     * complement). Other operators (NOT for booleans, DEREF,
     * ADDR, etc.) return empty because their result is
     * not a pure numeric constant.</p>
     */
    private static java.util.OptionalLong constantValue(TacOperand op,
                                                       TacFunction fn,
                                                       java.util.Set<String> visited) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Number n) return java.util.OptionalLong.of(n.longValue());
            if (v instanceof Character ch) return java.util.OptionalLong.of((long) ch);
            return java.util.OptionalLong.empty();
        }
        if (op instanceof TacOperand.TacVar tv) {
            // R70: Win32 HANDLE-error sentinels. The
            // Cwe253 w32CreateMutex BAD pattern
            //   if (hMutex == INVALID_HANDLE_VALUE)
            // lowers to
            //   binop_0 = hMutex_1 == INVALID_HANDLE_VALUE_0
            // where `INVALID_HANDLE_VALUE_0` is a
            // TacVar the TAC preserves without a
            // definition in the function (the macro
            // is treated as a magic global). Without
            // this case the RHS is a "no constant"
            // and the INCORRECT detection misses the
            // Win32 wrong-check shape. The numeric
            // value of `INVALID_HANDLE_VALUE` is
            // `((HANDLE)(LONG_PTR)-1)` = -1.
            if (tv.name().startsWith("INVALID_HANDLE_VALUE")
                    || tv.name().startsWith("INVALID_HANDLE")) {
                return java.util.OptionalLong.of(-1L);
            }
            // R71: Win32 success sentinels. The
            // Cwe253 w32_RpcImpersonateClient BAD
            // pattern
            //   if (RpcImpersonateClient(0) == RPC_S_OK)
            // lowers to
            //   binop_0 = call_0 == RPC_S_OK_0
            // where `RPC_S_OK_0` is a TacVar the
            // TAC preserves. The numeric value of
            // `RPC_S_OK` is 0 (also matches `S_OK`
            // for HRESULT, `TRUE` (== 1) and `FALSE`
            // (== 0) for Win32 BOOL, etc.).
            if (tv.name().startsWith("RPC_S_OK")
                    || tv.name().equals("S_OK_0")
                    || tv.name().startsWith("S_OK_")) {
                return java.util.OptionalLong.of(0L);
            }
            String key = tv.name() + "#" + tv.version();
            if (!visited.add(key)) return java.util.OptionalLong.empty();
            TacInstruction def = findSingleDef(fn, tv);
            if (def == null) return java.util.OptionalLong.empty();
            if (def instanceof TacInstruction.Cast ca) {
                return constantValue(ca.source(), fn, visited);
            }
            if (def instanceof TacInstruction.UnaryOp u) {
                java.util.OptionalLong inner = constantValue(u.operand(), fn, visited);
                if (inner.isEmpty()) return java.util.OptionalLong.empty();
                long v = inner.getAsLong();
                switch (u.op()) {
                    case PLUS:   return java.util.OptionalLong.of(v);
                    case MINUS:  return java.util.OptionalLong.of(-v);
                    case BITNOT: return java.util.OptionalLong.of(~v);
                    default:     return java.util.OptionalLong.empty();
                }
            }
            return java.util.OptionalLong.empty();
        }
        return java.util.OptionalLong.empty();
    }

    private static TacInstruction findSingleDef(TacFunction fn, TacOperand.TacVar v) {
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar dst = null;
                if (ins instanceof TacInstruction.Assign) {
                    TacOperand tgt = ((TacInstruction.Assign) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.UnaryOp) {
                    TacOperand tgt = ((TacInstruction.UnaryOp) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.BinaryOp) {
                    TacOperand tgt = ((TacInstruction.BinaryOp) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.GetElementPtr) {
                    TacOperand tgt = ((TacInstruction.GetElementPtr) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.Cast) {
                    TacOperand tgt = ((TacInstruction.Cast) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                }
                // R70: a `Call`'s `target` is the SSA variable
                // that holds the return value (e.g.
                // `call_0 = CreateMutexA(...)`). We
                // intentionally do NOT match the Call here
                // because that would let the v1
                // `referencesVarDeep` and `checkCorrectness`
                // walks follow the Call's def into its
                // arguments, which would re-classify the
                // Cwe252 `w32CreateNamedPipe` BAD
                // (`hPipe = CreateNamedPipeA(...);` followed
                // by `ConnectNamedPipe(hPipe, ...)` in a
                // ternary Branch) as CORRECTLY_CHECKED —
                // the Branch on `ConnectNamedPipe`'s result
                // would see `hPipe` (and therefore
                // `CreateNamedPipeA`'s `call_0`) through
                // the Call's argument list. The Cwe252
                // semantics is that "passed to another
                // function" is NOT a check on the result.
                // We instead use the explicit
                // `isTargetVar` helper (which does follow
                // the Call into its arguments) for the
                // R70 wrong-check classification, and a
                // direct Call-destination scan at the top
                // of `findCallInChain` for the
                // `isHandleLikeTarget` flow.
                //
                // R94: the CWE-253 fgetws < 0 / fprintf
                // < 0 / etc. flow variant family
                // (02/04/06/.../18, complex control
                // flow) is FN'd by the v1 R70 fix.
                // The Branch condition is
                //   `binop_0 = fgetws(...) < 0`
                //   `if binop_0 goto ...`
                // — the Branch references the
                // fgetws result (binop_0 → Call).
                // With the v1 R70 fix, `findSingleDef`
                // returns null for binop_0's Call
                // sibling (the Call that produced
                // `call_1`); `referencesVarDeep` cannot
                // reach the Call and the Branch is
                // classified as NOT_REFERENCED, which
                // means the CWE-253 wrong-check is
                // missed (reported as CWE-252
                // unchecked only, and the CWE-253
                // test runner doesn't see it). The
                // v1 R70 fix was correct for the
                // Cwe252 w32CreateNamedPipe BAD
                // pattern (where the Branch is on a
                // DIFFERENT call's result); for the
                // CWE-253 fgetws < 0 case the Branch
                // is on the same call's result. We
                // keep findSingleDef as-is (no Call
                // match) and instead add a special
                // case in referencesVarDeep that
                // recognises the Call as the def
                // when the target matches the Call's
                // destination. The referencesVarDeep
                // call is "did the Branch condition
                // touch the call's result?" — it
                // does NOT walk into the Call's
                // argument list, so the R70
                // w32CreateNamedPipe regression is
                // preserved.
                if (dst != null
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()) {
                    return ins;
                }
            }
        }
        return null;
    }

    /**
     * R94: find a Call in {@code fn} whose destination
     * is exactly {@code target} (the SSA version matches).
     * Returns the matching Call, or {@code null}. The Call's
     * destination is the SSA variable that holds the
     * function's return value; this is a directed lookup
     * that only recognises the call that produced
     * {@code target}, never the calls that consumed it.
     *
     * <p>This is the foundation for re-enabling
     * CWE-253 wrong-check detection for the
     * {@code `if (fgetws(...) < 0)`} family. The v1 R70
     * fix removed Call-as-def from {@link #findSingleDef}
     * because following the Call's def into its
     * arguments caused the Cwe252 w32CreateNamedPipe BAD
     * pattern to be mis-classified as CORRECTLY_CHECKED.
     * The R94 fix takes the opposite approach: in
     * {@link #referencesVarDeep}, when the search
     * target matches a Call's destination, the Call IS
     * the def (positive signal: the Branch IS checking
     * the call's result). The referencesVarDeep call
     * does not recurse into the Call's argument list
     * (the R70 concern), so the w32CreateNamedPipe
     * regression is preserved.</p>
     */
    private static TacInstruction.Call findCallAsDef(
            TacFunction fn, TacOperand.TacVar target) {
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c
                        && c.target() instanceof TacOperand.TacVar ct
                        && ct.name().equals(target.name())
                        && ct.version() == target.version()) {
                    return c;
                }
            }
        }
        return null;
    }

    @Override
    public void initState(DfaState s) {
        TacInstruction ins = s.instruction();
        if (ins instanceof TacInstruction.Call c
                && c.target() instanceof TacOperand.TacVar dst
                && matchesAny(SinkFamilyRegistry.defaults().family("error-return.functions"),
                        calleeName(c.function()))) {
            s.annotate(errRetKind);
        }
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        Map<String, TacInstruction> unchecked = uncheckedByFunction.get(fn);
        if (unchecked != null) {
            for (Map.Entry<String, TacInstruction> e : unchecked.entrySet()) {
                reporter.report(new Finding(
                        Finding.Kind.SUSPICIOUS_PATH,
                        defaultSeverity(),
                        "Return value of " + calleeName(
                                ((TacInstruction.Call) e.getValue()).function())
                                + " is unchecked (CWE-252)",
                        fn, e.getValue(), null, null));
            }
        }
        Map<String, TacInstruction> wrongChecked = wrongCheckedByFunction.get(fn);
        if (wrongChecked != null) {
            for (Map.Entry<String, TacInstruction> e : wrongChecked.entrySet()) {
                reporter.report(new Finding(
                        Finding.Kind.SUSPICIOUS_PATH,
                        defaultSeverity(),
                        "Return value of " + calleeName(
                                ((TacInstruction.Call) e.getValue()).function())
                                + " is incorrectly checked (CWE-253)",
                        fn, e.getValue(), null, null));
            }
        }
    }

    private static boolean matchesAny(Set<String> family, String name) {
        if (name == null) return false;
        for (String f : family) {
            // R60: match the family base, the digit-variant
            // (`fgets_2`), the Windows A/W API variant
            // (`CreateMutexA`, `CreateMutexW`), and the
            // digit-variant of the A/W form
            // (`CreateMutexA_2`). Without the A/W branch the
            // entire w32CreateMutex / w32CreateNamedPipe /
            // w32ImpersonateSelf Juliet families would slip
            // through as UNKNOWN and never be reported.
            if (name.equals(f)
                    || name.startsWith(f + "_")
                    || name.equals(f + "A") || name.equals(f + "W")
                    || name.startsWith(f + "A_") || name.startsWith(f + "W_")) {
                return true;
            }
        }
        return false;
    }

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
}
