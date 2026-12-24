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
package io.github.maijunsec.fathom.dfa.checkers;

import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;
import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.crypto.HardcodedCredentialChecker;
import io.github.maijunsec.fathom.dfa.checkers.crypto.WeakCryptoChecker;
import io.github.maijunsec.fathom.dfa.checkers.integer.DivideByZeroChecker;
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowChecker;
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowProductionChecker;
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerUnderflowNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.BadAllocStrlenChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.BufferBoundsNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.BufferSizeCalculationNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.FreeNonHeapChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.LoopBoundArrayAccessChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.MemoryLeakChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.MemoryLeakNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPointerDereferenceNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPtrDereferenceChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OobProductionChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OobShadowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsReadNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsWriteNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.ReturnStackAddressChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.SizeofMismatchChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.UseAfterFreeChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.UseAfterFreeNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.platform.DangerousFunctionChecker;
import io.github.maijunsec.fathom.dfa.checkers.platform.SignalHandlerErrnoChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.AssigningInsteadOfComparingChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.BadEqChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.DeadCodeChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.InfiniteLoopChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.MixedEnumsChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.NoEffectChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.UnboundedRecursionChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.UninitializedReadChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.UnreachableChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.UnusedValueChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.UselessCallChecker;
import io.github.maijunsec.fathom.dfa.checkers.resource.LockLeakChecker;
import io.github.maijunsec.fathom.dfa.checkers.resource.LockOrderChecker;
import io.github.maijunsec.fathom.dfa.checkers.resource.UncheckedReturnChecker;
import io.github.maijunsec.fathom.dfa.checkers.taint.FormatStringNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintPathSensitiveChecker;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintProductionChecker;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintShadowChecker;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintedScalarChecker;

/**
 * Factory for the v1 default registry. Holds the built-in
 * CWE checkers.
 *
 * <p>As more checkers land (UseAfterFree, UninitRead,
 * IntegerOverflow, MemoryLeak, Taint, ...), they are added
 * here.</p>
 *
 * <p>The ruleset-driven factory (which used to live here and
 * consumed the {@code RuleSet} produced by the DSL loader) has
 * been removed now that the project abandoned the rules DSL in
 * favour of native Java rule implementations. The remaining
 * entry points are all always-available pure built-in checker
 * factories.</p>
 */
public final class DefaultCheckerRegistry {

    private DefaultCheckerRegistry() {}

    /** Build a registry with all built-in v1 checkers. */
    public static CheckerRegistry all() {
        return CheckerRegistry.builder()
                .addClass(NullPtrDereferenceChecker.class)
                .addClass(OutOfBoundsChecker.class)
                .addClass(UseAfterFreeChecker.class)
                .addClass(DoubleFreeChecker.class)
                .addClass(MemoryLeakChecker.class)
                .addClass(DangerousFunctionChecker.class)
                .addClass(DivideByZeroChecker.class)
                .addClass(TaintChecker.class)
                .addClass(IntegerOverflowChecker.class)
                .addClass(UncheckedReturnChecker.class)
                .addClass(UninitializedReadChecker.class)
                .addClass(WeakCryptoChecker.class)
                .addClass(FreeNonHeapChecker.class)
                .addClass(HardcodedCredentialChecker.class)
                .addClass(ReturnStackAddressChecker.class)
                // R460-11: shadow taint checker (rule id
                // bu-0900-cwe78-shadow). Used for
                // shadow-vs-production comparison.
                .addClass(TaintShadowChecker.class)
                // R460-23: production migration of
                // TaintShadowChecker. Uses the full
                // Cooddy-style cross-function taint
                // analysis (TaintCrossFunctionAnalyzer)
                // and emits findings with rule id
                // bu-0902-cwe78-r460. Independent of
                // the legacy TaintChecker; both can run
                // in parallel and be filtered separately.
                .addClass(TaintProductionChecker.class)
                // R459 phase 2 step 2c: shadow
                // path-sensitive taint production
                // twin. Inherits cross-fn analysis
                // from TaintProductionChecker
                // and layers
                // PathConditionTaintTransfer on
                // top. The actual path-sensitive
                // findings emission is R459 phase
                // 3 (Z3 path-feasibility + per-
                // path finding filter).
                .addClass(TaintPathSensitiveChecker.class)
                // R460-22: shadow OOB checker (BufferSize
                // + cross-fn PointsTo). Rule id
                // bu-0901-cwe122-shadow.
                .addClass(OobShadowChecker.class)
                // R460-39: production twin of the
                // OobShadowChecker. Same logic,
                // different rule id
                // ("OobProduction" without the
                // "-shadow" suffix). Default-ON
                // alongside the shadow so the
                // production code path is
                // exercised in parallel for 0-FP
                // validation (future R460-39
                // stage 2/3 will compare and
                // retire the shadow if they
                // match).
                .addClass(OobProductionChecker.class)
                // R460-24: production migration of
                // R460IntegerOverflowShadowChecker.
                // Rule ids bu-0100-cwe190-r460 and
                // bu-0101-cwe191-r460. Uses Z3
                // (mkBVAddNoOverflow /
                // mkBVSubNoUnderflow /
                // mkBVMulNoOverflow) + path-condition
                // suppression. Independent of the
                // legacy IntegerOverflowChecker; both
                // can run in parallel and be filtered
                // separately.
                .addClass(IntegerOverflowProductionChecker.class)
                // R124: TAINTED_SCALAR check capability
                // (covers CWE-129 / CWE-805 / CWE-121 /
                // CWE-122 from the tainted-scalar root
                // cause). Extends TaintChecker and shares
                // the taint propagation.
                .addClass(io.github.maijunsec.fathom.dfa.checkers.taint.TaintedScalarChecker.class)
                // R134: MIXED_ENUMS check (CWE-704). Consumer of
                // the per-TacVar enum tags populated by
                // DeclarationTranslator; fires when a var is
                // tagged with two different enum names in the
                // same function. Mirrors the TaintedScalar
                // registration pattern.
                .addClass(io.github.maijunsec.fathom.dfa.checkers.quality.MixedEnumsChecker.class)
                // R135: BAD_EQ check (CWE-697). Consumer of
                // the per-TacVar enum tags populated by
                // DeclarationTranslator (R134); fires when
                // an enum-typed var is used in a bitwise
                // AND expression. Companion to MIXED_ENUMS.
                .addClass(io.github.maijunsec.fathom.dfa.checkers.quality.BadEqChecker.class)
                // R136: LOCK check (CWE-667 / CWE-832). Pure
                // callee-name count comparison against the
                // lock.acquire / lock.release sink families.
                // Imbalance (more acquire than release, or
                // vice versa) is reported as the respective
                // CWE. Path-insensitive MVP — R136+ would
                // extend to cross-function lock passing and
                // lock-order analysis.
                .addClass(LockLeakChecker.class)
                // R311: LOCK ORDER check (CWE-833). The other
                // half of the lock family: where the leak
                // checker counts the acquires, this one
                // compares their ORDER - two functions that
                // take the same set of locks in opposite
                // orders are a potential AB-BA deadlock.
                // Ported from Plumb's DeadlockChecker.
                .addClass(LockOrderChecker.class)
                // R137: MISSING_RESTORE check (CWE-696).
                // Cross-function: scans every function for
                // signal() / sigaction() registrations,
                // resolves the handler argument, and
                // verifies the handler body has an errno
                // save. No Juliet coverage yet.
                .addClass(SignalHandlerErrnoChecker.class)
                // R138: LOOP_BOUND check (CWE-121/122/124
                // from a loop-bound angle). Consumer of
                // the R132 LoopInfo side-table: walks
                // every function for canonical for-loops
                // and detects array accesses indexed by
                // the loop induction variable. The
                // check ships the capability; integration
                // with the OOB checker's Z3 path (to
                // suppress connect_socket FPs) is R138+.
                .addClass(LoopBoundArrayAccessChecker.class)
                // R156: UNBOUNDED_RECURSION check (CWE-674).
                // Narrow-whitelist detector for functions
                // that call themselves without a recognisable
                // base case (canonical `if (level == 0)
                // return;` idiom). Covers the Juliet
                // CWE-674 __infinite_recursive_call_01.c
                // pattern; the __unbounded_recursive_call
                // variant is out of scope (would need Z3
                // depth-bound proof, R156+).
                .addClass(UnboundedRecursionChecker.class)
                // R157: ASSIGNING_INSTEAD_OF_COMPARING check
                // (CWE-481). Narrow-whitelist detector for
                // `if (x = y)` patterns where the C source
                // uses single `=` (assignment) in the
                // condition instead of `==` (comparison).
                // The TAC IR represents the condition as an
                // Assign def that flows into the Branch,
                // rather than a BinaryOp comparison.
                .addClass(AssigningInsteadOfComparingChecker.class)
                // R161: CWE-119 narrow-whitelist check (R160 catalog).
                // Detects 3 canonical patterns from 2024-2025 C/C++ CVEs:
                //   Pattern A: strcpy/strcat into fixed-size local array (CVE-2024-7795).
                //   Pattern B: memcpy/memmove with attacker-controlled size (CVE-2025-11721).
                //   Pattern C: array access with attacker-controlled index (CVE-2024-7966).
                // Tagged as cwe-119 / cwe-121 / cwe-122 with r160-catalog:cve-*-*
                // standards for downstream dashboard routing.
                .addClass(BufferBoundsNarrowChecker.class)
                // R162: CWE-125 (out-of-bounds read) narrow-whitelist.
                // FP-suppressed by same-block constant-fold, same-block
                // bounds guard, and for-loop induction detection.
                .addClass(OutOfBoundsReadNarrowChecker.class)
                // R163: CWE-416 (use-after-free) narrow-whitelist.
                // Complements R83 UseAfterFreeChecker with return-after-free
                // and 1-hop caller-free patterns.
                .addClass(UseAfterFreeNarrowChecker.class)
                // R164: CWE-476 (NULL pointer dereference) narrow-whitelist.
                // Complements the detailed NullPtrDereferenceChecker with
                // 4-rule FP suppression (same-block / predecessor-Branch
                // null guard + immediate non-null init).
                .addClass(NullPointerDereferenceNarrowChecker.class)
                // R165: CWE-787 (out-of-bounds write) narrow-whitelist.
                // Complements R162 (read-side) with write-side detection.
                .addClass(OutOfBoundsWriteNarrowChecker.class)
                // R166: CWE-190 / CWE-191 (integer overflow / underflow)
                // narrow-whitelist with 5-rule FP suppression.
                .addClass(IntegerOverflowNarrowChecker.class)
                // R218: CWE-191 (integer underflow) focused sub-only
                // checker. Complements Cwe190 (which covers ADD / SUB /
                // MUL) with a separate ruleId for fine-grained
                // routing AND a tighter a >= b underflow guard
                // (Cwe190's a < N guard does not match this shape).
                .addClass(IntegerUnderflowNarrowChecker.class)
                // R167a: CWE-134 (format string) narrow-whitelist.
                // Complements TaintRuleChecker's taint-flow with a
                // dedicated narrow pattern (printf-family with
                // non-const first arg).
                .addClass(FormatStringNarrowChecker.class)
                // R167b: CWE-415 (double free) narrow-whitelist.
                // Complements R83 / R163 (use-after-free) with a
                // dedicated narrow pattern (same pointer freed
                // twice, no realloc in between).
                .addClass(DoubleFreeNarrowChecker.class)
                // R168a: CWE-131 (incorrect buffer size
                // calculation) narrow-whitelist. Complements
                // SizeofMismatchChecker / BadAllocStrlenChecker
                // with a dedicated narrow pattern
                // (strlen-then-memcpy off-by-one).
                .addClass(BufferSizeCalculationNarrowChecker.class)
                // R168b: CWE-401 (memory leak) narrow-whitelist.
                // Complements MemoryLeakChecker (R69) with a
                // dedicated narrow pattern (alloc + early return
                // without free).
                .addClass(MemoryLeakNarrowChecker.class)
                // R117: code-quality checkers (DEADCODE / UNREACHABLE /
                // INFINITE_LOOP / USELESS_CALL / NO_EFFECT / UNUSED_VALUE).
                .addClass(DeadCodeChecker.class)
                .addClass(UnreachableChecker.class)
                .addClass(InfiniteLoopChecker.class)
                .addClass(UselessCallChecker.class)
                .addClass(NoEffectChecker.class)
                .addClass(UnusedValueChecker.class)
                // R118-1: SIZEOF_MISMATCH (CWE-467).
                .addClass(SizeofMismatchChecker.class)
                // R118-2: BAD_ALLOC_STRLEN (CWE-131/467).
                .addClass(BadAllocStrlenChecker.class)
                .build();
    }

    /** Null-pointer checkers only. For focused tests. */
    public static CheckerRegistry nullPointerOnly() {
        return CheckerRegistry.builder()
                .addClass(NullPtrDereferenceChecker.class)
                .build();
    }

    /** Out-of-bounds checker only. */
    public static CheckerRegistry outOfBoundsOnly() {
        return CheckerRegistry.builder()
                .addClass(OutOfBoundsChecker.class)
                .build();
    }

    /** Memory-safety checkers only (R1: UAF / DoubleFree / Leak). */
    public static CheckerRegistry memorySafetyOnly() {
        return CheckerRegistry.builder()
                .addClass(UseAfterFreeChecker.class)
                .addClass(DoubleFreeChecker.class)
                .addClass(MemoryLeakChecker.class)
                .build();
    }

    /** Dangerous-function name-match checker only. */
    public static CheckerRegistry dangerousFunctionOnly() {
        return CheckerRegistry.builder()
                .addClass(DangerousFunctionChecker.class)
                .build();
    }

    /** Divide-by-zero checker only. */
    public static CheckerRegistry divideByZeroOnly() {
        return CheckerRegistry.builder()
                .addClass(DivideByZeroChecker.class)
                .build();
    }

    /** Taint checker only (CWE-134/78/22 driver). */
    public static CheckerRegistry taintOnly() {
        return CheckerRegistry.builder()
                .addClass(TaintChecker.class)
                .build();
    }

    /** R124: TAINTED_SCALAR checker only. For focused
     *  tests; production code uses
     *  {@link #all()}, which already includes the
     *  TaintedScalarChecker. */
    public static CheckerRegistry taintedScalarOnly() {
        return CheckerRegistry.builder()
                .addClass(io.github.maijunsec.fathom.dfa.checkers.taint.TaintedScalarChecker.class)
                .build();
    }

    /** R134: MIXED_ENUMS checker only. For focused tests;
     *  production code uses {@link #all()}, which already
     *  includes the MixedEnumsChecker. */
    public static CheckerRegistry mixedEnumsOnly() {
        return CheckerRegistry.builder()
                .addClass(io.github.maijunsec.fathom.dfa.checkers.quality.MixedEnumsChecker.class)
                .build();
    }

    /** R135: BAD_EQ checker only. For focused tests;
     *  production code uses {@link #all()}, which
     *  already includes the BadEqChecker. */
    public static CheckerRegistry badEqOnly() {
        return CheckerRegistry.builder()
                .addClass(io.github.maijunsec.fathom.dfa.checkers.quality.BadEqChecker.class)
                .build();
    }

    /** Integer-overflow checker only (CWE-190/191 driver). */
    public static CheckerRegistry integerOverflowOnly() {
        return CheckerRegistry.builder()
                .addClass(IntegerOverflowChecker.class)
                .build();
    }

    /**
     * R40.1: OOB + IntegerOverflow combination. Used by the
     * Cwe680 (Integer Overflow to Buffer Overflow) driver,
     * because every Cwe680 bad pattern involves both (e.g.
     * `intPointer = (int*)malloc(data * sizeof(int));
     * intPointer[100] = ...;`, where the multiplication
     * overflow yields a wrong size). IntegerOverflowChecker
     * raises the overflow finding; without that as an
     * upstream, OutOfBoundsChecker would only emit misleading
     * OOBs for the wrong-size access. Cwe190/191 (already
     * using IntegerOverflowOnly) are unaffected because their
     * test cases do not go through OutOfBoundsChecker's bind
     * path.
     */
    public static CheckerRegistry oobAndIntegerOverflow() {
        return CheckerRegistry.builder()
                .addClass(OutOfBoundsChecker.class)
                .addClass(IntegerOverflowChecker.class)
                .build();
    }

    /** Unchecked-return checker only (CWE-252/253 driver). */
    public static CheckerRegistry uncheckedReturnOnly() {
        return CheckerRegistry.builder()
                .addClass(UncheckedReturnChecker.class)
                .build();
    }

    /** Uninitialized-read checker only (CWE-457 driver). */
    public static CheckerRegistry uninitReadOnly() {
        return CheckerRegistry.builder()
                .addClass(UninitializedReadChecker.class)
                .build();
    }

    /** Only weak-crypto / weak-PRNG checker (CWE-327/338 driver). */
    public static CheckerRegistry weakCryptoOnly() {
        return CheckerRegistry.builder()
                .addClass(WeakCryptoChecker.class)
                .build();
    }

    /** Only free-non-heap / allocator-mismatch checker
     *  (CWE-590/761/762 driver). */
    public static CheckerRegistry freeNonHeapOnly() {
        return CheckerRegistry.builder()
                .addClass(FreeNonHeapChecker.class)
                .build();
    }

    /** Only hardcoded-credential checker (CWE-259/321/798). */
    public static CheckerRegistry hardcodedCredOnly() {
        return CheckerRegistry.builder()
                .addClass(HardcodedCredentialChecker.class)
                .build();
    }

    /** Only return-stack-address checker (CWE-562). */
    public static CheckerRegistry returnStackAddrOnly() {
        return CheckerRegistry.builder()
                .addClass(ReturnStackAddressChecker.class)
                .build();
    }

    /** R117: only the code-quality checkers (DEADCODE / UNREACHABLE /
     *  INFINITE_LOOP / USELESS_CALL / NO_EFFECT / UNUSED_VALUE). */
    public static CheckerRegistry codeQualityOnly() {
        return CheckerRegistry.builder()
                .addClass(DeadCodeChecker.class)
                .addClass(UnreachableChecker.class)
                .addClass(InfiniteLoopChecker.class)
                .addClass(UselessCallChecker.class)
                .addClass(NoEffectChecker.class)
                .addClass(UnusedValueChecker.class)
                .build();
    }

    /** R118: R117 (code-quality) + R118-1 (SIZEOF_MISMATCH). */
    public static CheckerRegistry r118Only() {
        return CheckerRegistry.builder()
                .addClass(DeadCodeChecker.class)
                .addClass(UnreachableChecker.class)
                .addClass(InfiniteLoopChecker.class)
                .addClass(UselessCallChecker.class)
                .addClass(NoEffectChecker.class)
                .addClass(UnusedValueChecker.class)
                .addClass(SizeofMismatchChecker.class)
                // R118-2: BAD_ALLOC_STRLEN (CWE-131/467).
                .addClass(BadAllocStrlenChecker.class)
                .build();
    }

    /** Only use-after-free checker. */
    public static CheckerRegistry useAfterFreeOnly() {
        return CheckerRegistry.builder()
                .addClass(UseAfterFreeChecker.class)
                .build();
    }

    /** Only double-free checker. */
    public static CheckerRegistry doubleFreeOnly() {
        return CheckerRegistry.builder()
                .addClass(DoubleFreeChecker.class)
                .build();
    }

    /** Only memory-leak checker. */
    public static CheckerRegistry memoryLeakOnly() {
        return CheckerRegistry.builder()
                .addClass(MemoryLeakChecker.class)
                .build();
    }

    /** R136: only the lock-leak checker (CWE-667 / CWE-832
     *  driver). For focused tests; production code uses
     *  {@link #all()}, which already includes the
     *  LockLeakChecker. */
    public static CheckerRegistry lockLeakOnly() {
        return CheckerRegistry.builder()
                .addClass(LockLeakChecker.class)
                .build();
    }

    /** Only the supplied checkers. */
    public static CheckerRegistry of(Class<? extends Checker>... classes) {
        CheckerRegistry.Builder b = CheckerRegistry.builder();
        for (Class<? extends Checker> c : classes) b.addClass(c);
        return b.build();
    }
}
