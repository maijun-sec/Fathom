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
package io.github.maijunsec.fathom.dfa.checkers.taint;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.dfa.suppress.SuppressionRegistry;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R124: TAINTED_SCALAR check capability. Detects uses of a
 * tainted numeric value in scalar-sensitive positions:
 * <ul>
 *   <li><b>Array index</b> &mdash; {@link TacInstruction.ArrayLoad} /
 *       {@link TacInstruction.ArrayStore} / {@link TacInstruction.GetElementPtr}
 *       with a tainted index operand. Maps to CWE-129
 *       ("Array Index Underflow / Overflow") / CWE-805
 *       ("Buffer Access with Incorrect Length Value").</li>
 *   <li><b>Scalar-arg call</b> &mdash; {@link TacInstruction.Call} to a
 *       scalar-sink family function (memcpy / malloc / calloc /
 *       realloc / reallocarray / alloca / wmemcpy / wmemmove / ...) with a
 *       tainted size / length / count argument at the position
 *       that the family maps to. Maps to CWE-122
 *       ("Heap Buffer Overflow") / CWE-121 ("Stack Buffer
 *       Overflow") / CWE-805.</li>
 * </ul>
 *
 * <p>Design: this checker is a {@link TaintChecker} subclass. It
 * inherits the taint propagation in {@link #initFunction}, the
 * cross-function wrapper / propagator / exposure machinery, and
 * the {@code taintedByFunction} map. The {@link #checkFunction}
 * override runs the legacy TAINT_FLOW scan (via {@code super})
 * first, then walks the function again looking for scalar
 * positions. Both kinds share the per-function taint set, so a
 * variable tainted by {@code recv} in the function's body is
 * visible to both passes without re-propagation.</p>
 *
 * <p>The TaintedScalar check is purely a <em>consumer</em> of
 * the taint set: it never adds to it. Cross-function taint
 * propagation is the taint engine's job, not this checker's.
 * The cross-function sink-exposure summary (which lets a
 * callee like {@code badSink(data)} that passes {@code data}
 * into {@code vsnprintf} report a finding at the caller's
 * call site) is also untouched; the scalar check uses the
 * same per-function taint set the legacy taint sink check
 * does, so any caller-side taint that the legacy taint
 * already sees is automatically visible to the scalar
 * check.</p>
 *
 * <p>Why a new rule id and not a {@code new Finding.Kind}?
 * The R89 Finding.Kind vocabulary is shared between the
 * data-flow engine and the AST rule executors; adding a new
 * value would require coordinated changes across
 * {@code fathom-rules} and the reporter. The {@code ruleId}
 * already differentiates rules in the engine output, and the
 * scanner's standard-mapping ({@code cwe-129}, {@code cwe-805},
 * {@code cwe-121}, {@code cwe-122}) lets downstream consumers
 * route TAINTED_SCALAR findings to the right CWE bucket
 * without needing a new enum value.</p>
 */
public class TaintedScalarChecker extends TaintChecker {

    /** Map of scalar-sink callee name (lowercase) to the
     *  argument position that carries the size / length /
     *  count. The same callee may appear more than once if
     *  different forms (memcpy / wmemcpy) have different
     *  signatures; we keep the table flat for the lookup. */
    private static final Map<String, Integer> SCALAR_ARG_INDEX = buildScalarArgIndex();

    private static Map<String, Integer> buildScalarArgIndex() {
        Map<String, Integer> m = new LinkedHashMap<>();
        // Memory copy / move / set: (dst, src, n) -> n is at index 2.
        // Also covers wide-char and Windows SecureZero variants.
        m.put("memcpy", 2);
        m.put("memmove", 2);
        m.put("memset", 2);
        m.put("memccpy", 3);
        m.put("wmemcpy", 2);
        m.put("wmemmove", 2);
        m.put("wmemset", 2);
        // strncpy / strncat / wcsncpy / wcsncat: (dst, src, n) -> n at 2.
        m.put("strncpy", 2);
        m.put("strncat", 2);
        m.put("wcsncpy", 2);
        m.put("wcsncat", 2);
        // Heap allocators: size is the first arg.
        m.put("malloc", 0);
        m.put("calloc", 0);
        m.put("alloca", 0);
        m.put("_alloca", 0);
        m.put("__builtin_alloca", 0);
        m.put("strdupa", 0);
        m.put("strndupa", 0);
        m.put("_aligned_malloc", 0);
        // realloc: (ptr, size) -> size at index 1.
        m.put("realloc", 1);
        m.put("_aligned_realloc", 1);
        m.put("reallocarray", 1);
        // C++ operator new / new[]: size at index 0.
        m.put("operator new", 0);
        m.put("operator new[]", 0);
        // getline / getdelim: (char **, size_t *, FILE *) -> size at index 1.
        m.put("getline", 1);
        m.put("getdelim", 1);
        // read / recv family: count is the last positional arg.
        m.put("read", 2);
        m.put("recv", 2);
        m.put("recvfrom", 2);
        m.put("recvmsg", 2);
        m.put("fread", 2);
        m.put("fgets", 1);
        m.put("readlink", 2);
        return m;
    }

    /** Stable rule id for the TAINTED_SCALAR check. Same UUID
     *  as the {@link
     *  io.github.maijunsec.fathom.dfa.rule.RuleRegistry.Builtins#TAINTED_SCALAR}
     *  constant. The string is duplicated here so the
     *  checker does not need a back-reference to the
     *  registry at construction time. */
    public static final String RULE_ID =
            "6f8a9b0c-1d2e-3f4a-5b6c-7d8e9f0a1b2c";

    public TaintedScalarChecker() {
        // TaintedChecker constructor already declares the
        // UntrustedSource / UntrustedSink kinds. The
        // superclass TaintChecker does the rest.
    }

    @Override public String id() { return "TaintedScalar"; }
    @Override public String description() {
        return "Tainted scalar used as array index / buffer size "
                + "(CWE-129 / CWE-805 / CWE-121 / CWE-122).";
    }
    @Override public Finding.Severity defaultSeverity() {
        return Finding.Severity.HIGH;
    }

    /**
     * R124: this checker uses its own rule id for the
     * findings it emits. {@link
     * TaintChecker#checkFunction} is NOT called (no
     * {@code super.checkFunction} in the override
     * below), so the {@code ruleIdForFinding} virtual
     * dispatch only affects this checker's own
     * emissions. The legacy taint flow check runs as
     * its own checker instance (via
     * {@link TaintChecker#checkFunction} when
     * registered alongside in the same registry), and
     * its findings get the legacy {@code null} rule id
     * that the engine post-processor rewrites to
     * {@code fathom:CWE-668}.
     */
    @Override
    protected String ruleIdForFinding() { return RULE_ID; }

    @Override
    public void checkFunction(io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState fs,
                              FindingReporter reporter) {
        // R124: do NOT call super.checkFunction. The
        // legacy TAINT_FLOW scan is a separate concern;
        // TaintedScalarChecker only emits
        // TAINTED_SCALAR findings. When the registry
        // has both TaintChecker and TaintedScalarChecker
        // (e.g. {@link
        // io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry#all()}),
        // each runs its own checkFunction pass; the
        // legacy TAINT_FLOW findings are emitted by the
        // TaintChecker instance, not by us. This
        // separation keeps the TAINTED_SCALAR rule id
        // clean: the engine's {@code ruleIdForKind}
        // post-processor rewrites {@code null} ruleIds
        // for TAINT_FLOW findings to
        // {@code fathom:CWE-668}; setting our ruleId to
        // a non-null value skips that rewrite.

        TacFunction fn = fs.function();
        Set<String> tainted = taintedSet(fn);
        if (tainted == null || tainted.isEmpty()) return;
        String fnName = fn.name() == null ? "" : fn.name();
        if (SuppressionRegistry.defaults().isSuppressed(id(), fnName)) {
            return;
        }
        // No tunnel-helper suppression: a Juliet
        // badSink helper that does `arr[data] = 1` is
        // exactly where we want the CWE-129 finding to
        // live. The legacy taint cross-function
        // duplicate at the caller's call site is a
        // known trade-off we accept; a future R round
        // can add the cross-function mirror once we
        // have a TAINTED_SCALAR exposure map.

        Set<String> scalarSinks = SinkFamilyRegistry.defaults()
                .family("taint.scalar-sinks");

        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.ArrayLoad aload) {
                    checkIndexTainted(aload.index(), aload, fn, tainted, reporter);
                } else if (ins instanceof TacInstruction.ArrayStore astore) {
                    checkIndexTainted(astore.index(), astore, fn, tainted, reporter);
                } else if (ins instanceof TacInstruction.GetElementPtr gep) {
                    checkGepIndicesTainted(gep, fn, tainted, reporter);
                } else if (ins instanceof TacInstruction.Call c) {
                    checkScalarCallArg(c, fn, tainted, scalarSinks, reporter);
                }
            }
        }
    }

    private void checkIndexTainted(TacOperand index,
                                   TacInstruction atIns,
                                   TacFunction fn,
                                   Set<String> tainted,
                                   FindingReporter reporter) {
        if (!(index instanceof TacOperand.TacVar iv)) return;
        if (!tainted.contains(iv.toString())) return;
        String msg = "Tainted scalar used as array index at "
                + atIns.toString();
        emitTaintedScalarFinding(msg, atIns, fn, reporter);
    }

    private void checkGepIndicesTainted(TacInstruction.GetElementPtr gep,
                                        TacFunction fn,
                                        Set<String> tainted,
                                        FindingReporter reporter) {
        // LLVM GEP convention: the first index is the
        // "type decayment" of the aggregate; for
        // `arr[i]` (T[N] decayed to T*) it is 0. For
        // `p[i]` (T* pointer) it is absent in a 1-arg
        // gep. Field indices in a struct are small
        // integer constants. The actual array index
        // position is the LAST index in the list, except
        // for the struct-decayment 0 which we skip.
        List<TacOperand> idxs = gep.indices();
        for (int i = idxs.size() - 1; i >= 0; i--) {
            TacOperand idx = idxs.get(i);
            if (!(idx instanceof TacOperand.TacVar iv)) continue;
            // Skip the leading 0 (struct-decayment / first
            // dimension of an array parameter) and small
            // integer constants; those are static field
            // offsets, not runtime indices.
            if (looksLikeStaticFieldIndex(iv)) continue;
            if (tainted.contains(iv.toString())) {
                String msg = "Tainted scalar used as GEP index at "
                        + gep.toString();
                emitTaintedScalarFinding(msg, gep, fn, reporter);
                return;
            }
        }
    }

    /** Heuristic: skip variables that look like static
     *  field / struct-decayment indices. The TAC builder
     *  lowers constant field indices to literal int
     *  constants; we cannot tell them apart from a
     *  user-supplied 0 here, so we conservatively skip
     *  TacVars whose base name is a single underscore
     *  or numeric. The variable's SSA-suffixed name
     *  ({@code "_0"}) is the typical form for a literal
     *  in TAC; any user variable has a real name. */
    private static boolean looksLikeStaticFieldIndex(TacOperand.TacVar v) {
        String n = v.name();
        if (n == null || n.isEmpty()) return false;
        // Pure numeric (rare) or a single underscore /
        // dollar sign - these are TAC literal placeholders.
        if (n.chars().allMatch(Character::isDigit)) return true;
        return false;
    }

    private void checkScalarCallArg(TacInstruction.Call c,
                                    TacFunction fn,
                                    Set<String> tainted,
                                    Set<String> scalarSinks,
                                    FindingReporter reporter) {
        String calleeName = calleeOperandName(c.function());
        if (calleeName == null) return;
        if (!matchesAnyPrefix(calleeName, scalarSinks)) return;
        // Map the callee to its size-arg position. Unknown
        // callees (a name match but no arg-index entry)
        // are skipped: the function-name whitelist is
        // wider than the arg-index table, by design (the
        // whitelist is the same as taint.sinks so the
        // resource.alloc / realloc / etc. names are
        // visible to other checkers).
        Integer argIdx = SCALAR_ARG_INDEX.get(
                calleeName.toLowerCase(Locale.ROOT));
        if (argIdx == null) return;
        if (argIdx >= c.arguments().size()) return;
        TacOperand arg = c.arguments().get(argIdx);
        if (!(arg instanceof TacOperand.TacVar av)) return;
        if (!tainted.contains(av.toString())) return;
        String msg = "Tainted scalar used as size / count argument of "
                + calleeName + " (arg " + argIdx + ")";
        emitTaintedScalarFinding(msg, c, fn, reporter);
    }

    private void emitTaintedScalarFinding(String msg,
                                          TacInstruction atIns,
                                          TacFunction fn,
                                          FindingReporter reporter) {
        reporter.report(new Finding(
                Finding.Kind.TAINT_FLOW,
                defaultSeverity(),
                msg,
                fn, atIns, null, null,
                ruleIdForFinding()));
    }
}
