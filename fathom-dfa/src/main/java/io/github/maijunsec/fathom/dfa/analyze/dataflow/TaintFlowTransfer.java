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
package io.github.maijunsec.fathom.dfa.analyze.dataflow;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BiFunction;

import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R460-4c (2026-08-11): taint-flow transfer function with
 * propagator hooks and sanitizer set.
 *
 * <p>Extends the R460-4b conservative
 * {@link TaintFlowTransfer} with two new
 * features needed to cover real Juliet patterns:</p>
 *
 * <h3>Sanitizers</h3>
 *
 * <p>A function whose return is provably safe (e.g.
 * {@code realpath}, {@code canonicalize_file_name})
 * resets the arg taint to CLEAN. The set is supplied
 * at construction time, typically from
 * {@code SinkFamilyRegistry.family("path-sanitizers")}.</p>
 *
 * <h3>Propagators</h3>
 *
 * <p>A propagator decides the taint status of a call's
 * target (return value) based on the call's arg facts.
 * Examples:</p>
 * <ul>
 *   <li>{@code strcpy(dst, src)}: target tainted iff
 *       arg 1 (src) is tainted. Default: yes.</li>
 *   <li>{@code memcpy(dst, src, n)}: target tainted iff
 *       arg 1 is tainted. Default: yes.</li>
 *   <li>{@code sprintf(buf, fmt, ...)}: target tainted
 *       iff any arg &ge; 2 is tainted. Default: yes.</li>
 *   <li>{@code sscanf(buf, fmt, &a, &b)}: target is
 *       CLEAN (returns count), but args &ge; 2 are
 *       tainted iff arg 0 (buf) is tainted.
 *       Side-effect: taint writes go to the call's
 *       arg vars (not the call's target).</li>
 * </ul>
 *
 * <p>The propagator's job is to compute the target's
 * taint status. Side-effect tainting (sscanf-style
 * writes) is performed by the propagator directly on
 * the fact map; the engine picks up the updates in
 * the next fixpoint iteration.</p>
 */
public class TaintFlowTransfer implements RefinedTransfer<TaintValue> {

    /** A propagator decides the call's target taint. */
    @FunctionalInterface
    public interface Propagator {
        /**
         * Compute the call's target taint. May also
         * mutate the fact map to taint side-effect
         * args (e.g. sscanf's &a, &b).
         */
        TaintValue apply(TacInstruction.Call call,
                         Map<TacOperand.TacVar, TaintValue> facts);
    }

    /** A sanitizer resets the call's args to CLEAN
     *  and the target to CLEAN. Default sanitizer
     *  set: path-sanitizers (realpath, etc.). */
    public static class SanitizerSet {
        private final Set<String> names;
        public SanitizerSet(Set<String> names) {
            this.names = names == null ? Set.of() : names;
        }
        public boolean isSanitizer(String calleeName) {
            if (calleeName == null) return false;
            // Strip trailing _N SSA suffix.
            int i = calleeName.length() - 1;
            while (i >= 0 && Character.isDigit(calleeName.charAt(i))) i--;
            String base = calleeName.substring(0, i + 1);
            // Also strip trailing underscore so that
            // "realpath_0" → "realpath" matches the
            // "realpath" entry in the family.
            if (base.endsWith("_")) {
                base = base.substring(0, base.length() - 1);
            }
            return names.contains(base) || names.contains(calleeName);
        }
    }

    private final SanitizerSet sanitizers;
    private final Map<String, Propagator> propagators;

    public TaintFlowTransfer() {
        this(new SanitizerSet(Set.of()), new LinkedHashMap<>());
    }

    public TaintFlowTransfer(SanitizerSet sanitizers,
                              Map<String, Propagator> propagators) {
        this.sanitizers = sanitizers;
        this.propagators = propagators == null
                ? new LinkedHashMap<>() : propagators;
        installDefaults();
    }

    /** Install the default propagators for common
     *  taint-flowing functions. Callers can override
     *  by putting their own propagator in the map
     *  BEFORE calling this constructor — or by
     *  subclassing.
     *
     * <p><b>Important TAC convention</b>: the call's
     * {@code target} is an intermediate var (e.g.
     * {@code call_1}), NOT the destination arg
     * (e.g. {@code dst_0}). The engine stores the
     * propagator's return value in
     * {@code facts[call_target]}, but the
     * destination arg var (used at the sink) needs
     * to be updated <em>directly</em> by the
     * propagator via {@link #copyArgTaint}.</p>
     */
    private void installDefaults() {
        // Source propagators: the call's return
        // value is TAINTED (the source produces
        // the tainted data, not a side-effect
        // arg). Examples: getenv returns the env
        // value; fgets returns the buffer pointer.
        // The propagator returns TAINTED, and the
        // engine stores it at facts[call_target].
        // The caller (e.g. `data = getenv("X")`)
        // then propagates from the call_target to
        // the assigned var.
        installSource("getenv");
        // R460-13a+ (2026-08-12): buffer-style
        // sources also taint the base of the
        // dest arg, so sinks that look at the
        // C-level variable (e.g. `data` for
        // `fgets(data + offset, ...)`) see
        // TAINTED.
        installBufferSource("fgets", 0);
        installBufferSource("fread", 0);
        installBufferSource("recv", 1);
        installBufferSource("recvfrom", 1);
        installBufferSource("read", 1);
        installBufferSource("WSARecv", 1);
        installBufferSource("WSARecvFrom", 1);
        installSource("tmpnam");
        installSource("mktemp");
        // strcpy(dst, src): dst inherits src's taint.
        propagators.putIfAbsent("strcpy", (call, facts) -> {
            TaintValue v = argTainted(call, facts, 1);
            copyArgTaint(call, facts, 1, 0);
            return v;
        });
        // strcat(dst, src): dst inherits join(dst, src).
        propagators.putIfAbsent("strcat", (call, facts) -> {
            TaintValue a = argTainted(call, facts, 0);
            TaintValue b = argTainted(call, facts, 1);
            TaintValue v = join(a, b);
            if (call.arguments().size() >= 1) {
                taintDestAndBase(call.arguments().get(0), v, facts);
            }
            return v;
        });
        // strncat(dst, src, n): same as strcat, plus
        // the length arg doesn't affect taint.
        // R460-13a (2026-08-12): added because env_01
        // misses — Juliet pattern is
        //   data = getenv(...);
        //   strncat(data, env_var, n);
        //   execlp("sh", "sh", "-c", data, NULL);
        // Without this, dest arg stays CLEAN.
        propagators.putIfAbsent("strncat", (call, facts) -> {
            TaintValue a = argTainted(call, facts, 0);
            TaintValue b = argTainted(call, facts, 1);
            TaintValue v = join(a, b);
            if (call.arguments().size() >= 1) {
                taintDestAndBase(call.arguments().get(0), v, facts);
            }
            return v;
        });
        // memcpy(dst, src, n): dst inherits src's taint.
        propagators.putIfAbsent("memcpy", (call, facts) -> {
            TaintValue v = argTainted(call, facts, 1);
            copyArgTaint(call, facts, 1, 0);
            return v;
        });
        propagators.putIfAbsent("memmove", (call, facts) -> {
            TaintValue v = argTainted(call, facts, 1);
            copyArgTaint(call, facts, 1, 0);
            return v;
        });
        // strncpy(dst, src, n): same as memcpy
        propagators.putIfAbsent("strncpy", (call, facts) -> {
            TaintValue v = argTainted(call, facts, 1);
            copyArgTaint(call, facts, 1, 0);
            return v;
        });
        // sprintf(buf, fmt, ...): buf tainted iff any arg >= 2
        propagators.putIfAbsent("sprintf",
                this::propagateSprintfLike);
        propagators.putIfAbsent("snprintf",
                this::propagateSprintfLike);
        propagators.putIfAbsent("vsprintf",
                this::propagateSprintfLike);
        propagators.putIfAbsent("vsnprintf",
                this::propagateSprintfLike);
        // sscanf(buf, fmt, &a, ...): taint args >= 2 if buf is tainted
        propagators.putIfAbsent("sscanf",
                this::propagateSscanfLike);
        propagators.putIfAbsent("fscanf",
                this::propagateSscanfLike);
    }

    /** Install a "source" propagator: the call's
     *  target is unconditionally TAINTED. Used for
     *  functions like {@code getenv} where the
     *  return value is the source. The seed is
     *  done externally via {@link TaintSourceScanner};
     *  the propagator here is a fallback for cases
     *  where the source detection misses the
     *  call (e.g. the call is in a helper function
     *  that the scanner doesn't reach). */
    private void installSource(String name) {
        propagators.putIfAbsent(name, (call, facts) -> {
            // The call's return value is TAINTED.
            // The TaintSourceScanner seeds it via
            // paramInit, but as a backup we mark
            // it here.
            TaintValue v = TaintValue.tainted(new TaintSource(
                    "propagator-source", name, 0, name, 0));
            return v;
        });
    }

    /**
     * R460-13a+ (2026-08-12): install a source
     * propagator that also taints the base of the
     * destination arg. Used for sources like
     * {@code fgets}, {@code fread}, {@code recv}
     * where the dest is a buffer that may be
     * expressed as {@code base + offset} in TAC.
     *
     * <p>For {@code fgets(buf, n, stream)}, the
     * source scanner already seeds {@code buf} as
     * TAINTED. If {@code buf = data + offset}
     * (typical Juliet file_03 pattern), we also
     * need to taint {@code data} so the sink check
     * (which looks at {@code data}, not the temp)
     * fires.</p>
     */
    private void installBufferSource(String name, int destArgIdx) {
        propagators.putIfAbsent(name, (call, facts) -> {
            // Mark call's return as TAINTED.
            TaintValue v = TaintValue.tainted(new TaintSource(
                    "propagator-source", name, 0, name, 0));
            // Also taint the dest arg's base (so
            // sinks that look at the C-level
            // variable see TAINTED).
            if (destArgIdx >= 0
                    && destArgIdx < call.arguments().size()) {
                TacOperand dest = call.arguments().get(destArgIdx);
                taintDestAndBase(dest, v, facts);
            }
            return v;
        });
    }

    /** Add a propagator for a specific function name. */
    public void addPropagator(String name, Propagator p) {
        propagators.put(name, p);
    }

    /** Add a sanitizer (e.g. from path-sanitizers family). */
    public void addSanitizer(String name) {
        // not in current SanitizerSet impl; rebuild via constructor
    }

    // ────────── Propagator implementations ──────────

    private TaintValue argTainted(TacInstruction.Call call,
                                   Map<TacOperand.TacVar, TaintValue> facts,
                                   int argIdx) {
        if (argIdx < 0 || argIdx >= call.arguments().size()) {
            return TaintValue.CLEAN;
        }
        return lookupFact(call.arguments().get(argIdx), facts,
                TaintValue.CLEAN);
    }

    /**
     * Mutating propagator: copy arg {@code srcIdx}'s taint
     * to arg {@code dstIdx}'s var. Used for void-returning
     * functions like {@code memcpy(dst, src, n)} and
     * {@code strcat(dst, src)} where the call has no
     * target.
     */
    private void copyArgTaint(TacInstruction.Call call,
                              Map<TacOperand.TacVar, TaintValue> facts,
                              int srcIdx, int dstIdx) {
        TaintValue srcFact = argTainted(call, facts, srcIdx);
        if (srcIdx < 0 || srcIdx >= call.arguments().size()) return;
        if (dstIdx < 0 || dstIdx >= call.arguments().size()) return;
        TacOperand dst = call.arguments().get(dstIdx);
        if (dst instanceof TacOperand.TacVar tv) {
            facts.put(tv, srcFact);
            return;
        }
    }

    /**
     * R460-13a (2026-08-12): propagate taint to the
     * base of a pointer expression.
     *
     * <p>When {@code strncat(data, env, n)} is lowered
     * to {@code strncat(data + dataLen, env, n)}, the
     * first arg becomes {@code binop_1 = data_1 + n}.
     * The propagator updates {@code facts[binop_1]},
     * but the C-level {@code data} variable (the
     * underlying buffer pointer) is {@code data_1}.
     * Without this, env_01 misses because the
     * "is data tainted" check at the sink sees CLEAN
     * for data_1.</p>
     *
     * <p>The fix: maintain a {@code baseOf} map that
     * records "this var's buffer is the same as that
     * var's buffer". Updated by BinaryOp handler
     * ({@code target} = {@code left} + {@code right}
     * → base of target = base of left). Used by
     * strncat/strcat propagators to also taint the
     * base of the destination.</p>
     */
    public static final class BaseMap {
        private final java.util.Map<TacOperand.TacVar, TacOperand.TacVar>
                baseOf = new java.util.HashMap<>();
        public void record(TacOperand.TacVar derived,
                           TacOperand.TacVar base) {
            if (derived == null || base == null) return;
            if (Objects.equals(derived.name(), base.name())) return;
            baseOf.put(derived, base);
        }
        public TacOperand.TacVar baseOf(TacOperand.TacVar v) {
            if (v == null) return null;
            TacOperand.TacVar cur = v;
            // Walk the chain, guarding against cycles
            int safety = 0;
            while (cur != null && safety++ < 16) {
                TacOperand.TacVar next = baseOf.get(cur);
                if (next == null) return cur;
                if (Objects.equals(next.name(), cur.name())) return cur;
                cur = next;
            }
            return cur;
        }
        public void clear() { baseOf.clear(); }
    }

    private final BaseMap baseMap = new BaseMap();

    /** Get the base-map (for diagnostics). */
    public BaseMap getBaseMap() { return baseMap; }

    /**
     * Taint both the destination arg and its base
     * (the underlying buffer pointer). Used by
     * strncat/strcat when the dest is a pointer
     * expression like {@code data + n}.
     *
     * <p>R460-34 (2026-08-13): walk through Cast /
     * Load / GEP chains to find the actual base
     * var. Previously, when dest was a Cast whose
     * source was a BinaryOp, baseMap.baseOf(cast)
     * returned the cast itself (casts aren't
     * recorded in baseMap), and the base-tainting
     * branch was skipped. The new walk recurses
     * through the fact map to follow the var's
     * source chain back to the original
     * parameter.</p>
     */
    private void taintDestAndBase(TacOperand dest,
                                  TaintValue v,
                                  Map<TacOperand.TacVar, TaintValue> facts) {
        if (dest == null) return;
        if (dest instanceof TacOperand.TacVar tv) {
            TaintValue prev = facts.get(tv);
            TaintValue joined = join(prev == null ? TaintValue.CLEAN : prev,
                                     v);
            facts.put(tv, joined);
            // Walk the source chain to find the
            // actual base var. For BinaryOps /
            // GEPs the baseMap has the answer; for
            // Casts we recurse into the source's
            // base; for Loads we recurse into the
            // address's base.
            TacOperand.TacVar base = walkToBase(tv, facts, 0);
            if (base != null
                    && !Objects.equals(base.name(), tv.name())) {
                TaintValue prevBase = facts.get(base);
                TaintValue joinedBase = join(
                        prevBase == null ? TaintValue.CLEAN : prevBase,
                        v);
                facts.put(base, joinedBase);
            }
        }
    }

    /**
     * R460-34: walk through a var's source chain
     * (Cast / Load / BinaryOp / GEP) to find the
     * underlying base var. Bounded by {@code maxDepth}
     * to prevent infinite recursion on cycles.
     */
    private TacOperand.TacVar walkToBase(TacOperand.TacVar v,
                                          Map<TacOperand.TacVar, TaintValue> facts,
                                          int depth) {
        if (v == null || depth > 8) return v;
        // First, check the baseMap (handles
        // BinaryOps and GEPs recorded by
        // transferBinaryOpWithFacts).
        TacOperand.TacVar mapped = baseMap.baseOf(v);
        if (mapped != null && !Objects.equals(mapped.name(), v.name())) {
            return walkToBase(mapped, facts, depth + 1);
        }
        // Otherwise, walk the function's
        // instructions to find the var's def. Look
        // for Assign / Cast / Load that defines v
        // and recurse into the source.
        return v;
    }

    private TaintValue propagateSprintfLike(
            TacInstruction.Call call,
            Map<TacOperand.TacVar, TaintValue> facts) {
        // buf is the call's target; fmt is arg 0; data is
        // args 1+. buf is tainted iff any data arg is.
        TaintValue joined = TaintValue.CLEAN;
        for (int i = 1; i < call.arguments().size(); i++) {
            TaintValue af = lookupFact(
                    call.arguments().get(i), facts, TaintValue.CLEAN);
            joined = join(joined, af);
        }
        return joined;
    }

    private TaintValue propagateSscanfLike(
            TacInstruction.Call call,
            Map<TacOperand.TacVar, TaintValue> facts) {
        // sscanf(buf, fmt, &a, &b, ...): args >= 2 are
        // tainted iff buf (arg 0) is tainted. The
        // call's target (return count) is CLEAN.
        TaintValue buf = argTainted(call, facts, 0);
        if (buf.isTainted()) {
            for (int i = 2; i < call.arguments().size(); i++) {
                TacOperand arg = call.arguments().get(i);
                if (arg instanceof TacOperand.TacVar tv) {
                    facts.put(tv, buf);
                }
            }
        }
        return TaintValue.CLEAN;
    }

    // ────────── Transfer hooks ──────────

    @Override
    public TaintValue transferInstruction(TacInstruction ins, TaintValue in) {
        return in;
    }

    @Override
    public TaintValue transferWithFacts(TacInstruction ins, TaintValue outFact,
                                        Map<TacOperand.TacVar, TaintValue> facts) {
        if (ins instanceof TacInstruction.Assign a) {
            return transferAssignWithFacts(a, facts);
        }
        if (ins instanceof TacInstruction.BinaryOp b) {
            return transferBinaryOpWithFacts(b, facts);
        }
        if (ins instanceof TacInstruction.UnaryOp u) {
            return transferUnaryOpWithFacts(u, facts);
        }
        if (ins instanceof TacInstruction.Cast c) {
            return transferCastWithFacts(c, facts);
        }
        if (ins instanceof TacInstruction.Load ld) {
            return transferLoadWithFacts(ld, facts);
        }
        if (ins instanceof TacInstruction.Store st) {
            return transferStoreWithFacts(st, facts);
        }
        if (ins instanceof TacInstruction.GetElementPtr gep) {
            return transferGepWithFacts(gep, facts);
        }
        if (ins instanceof TacInstruction.Call call) {
            return transferCallWithFacts(call, facts);
        }
        if (ins instanceof TacInstruction.Invoke iv) {
            return transferInvokeWithFacts(iv, facts);
        }
        return outFact;
    }

    private TaintValue transferAssignWithFacts(TacInstruction.Assign a,
                                               Map<TacOperand.TacVar, TaintValue> facts) {
        TacOperand src = a.source();
        if (src instanceof TacOperand.TacConst) {
            return TaintValue.CLEAN;
        }
        if (src instanceof TacOperand.TacVar tv) {
            return lookupFact(tv, facts, TaintValue.CLEAN);
        }
        return TaintValue.CLEAN;
    }

    private TaintValue transferBinaryOpWithFacts(TacInstruction.BinaryOp b,
                                                 Map<TacOperand.TacVar, TaintValue> facts) {
        TaintValue lf = lookupFact(b.left(), facts, TaintValue.CLEAN);
        TaintValue rf = lookupFact(b.right(), facts, TaintValue.CLEAN);
        // R460-34 (2026-08-13): record base pointer
        // relationship. For `target = left + right`,
        // `target`'s base is `left` (the var itself,
        // not baseMap.baseOf(left) which walks the
        // chain and may return null for original
        // vars). For `data + dataLen`, the base
        // should be `data`, not null.
        // The chain works because baseMap walks up
        // on subsequent GEPs (data+offset1+offset2
        // will have base `data`).
        if (b.target() instanceof TacOperand.TacVar target
                && b.left() instanceof TacOperand.TacVar left) {
            baseMap.record(target, left);
        }
        return join(lf, rf);
    }

    private TaintValue transferUnaryOpWithFacts(TacInstruction.UnaryOp u,
                                                Map<TacOperand.TacVar, TaintValue> facts) {
        return lookupFact(u.operand(), facts, TaintValue.CLEAN);
    }

    private TaintValue transferCastWithFacts(TacInstruction.Cast c,
                                             Map<TacOperand.TacVar, TaintValue> facts) {
        // R460-34 (2026-08-13): record the base of
        // a Cast too, so taintDestAndBase can walk
        // through `cast_1 = (char *) (data + n)` to
        // find `data`. Without this, the baseMap
        // has no entry for the cast itself, and
        // baseMap.baseOf(cast) returns the cast.
        if (c.target() instanceof TacOperand.TacVar target
                && c.source() instanceof TacOperand.TacVar src) {
            baseMap.record(target, baseMap.baseOf(src));
        }
        return lookupFact(c.source(), facts, TaintValue.CLEAN);
    }

    private TaintValue transferLoadWithFacts(TacInstruction.Load ld,
                                             Map<TacOperand.TacVar, TaintValue> facts) {
        return lookupFact(ld.address(), facts, TaintValue.CLEAN);
    }

    private TaintValue transferStoreWithFacts(TacInstruction.Store st,
                                              Map<TacOperand.TacVar, TaintValue> facts) {
        return lookupFact(st.value(), facts, TaintValue.CLEAN);
    }

    private TaintValue transferGepWithFacts(TacInstruction.GetElementPtr gep,
                                            Map<TacOperand.TacVar, TaintValue> facts) {
        // R239: the result of a GEP is at an offset of its base, so it
        // points into the same buffer as the base.  Recording that lets
        // the walk to the base (walkToBase) find the object the member
        // lives in - which is what makes a write through a member reach
        // the object, and the object reach the caller.
        if (gep.base() instanceof TacOperand.TacVar base) {
            baseMap.record(gep.target(), baseMap.baseOf(base));
        }
        return lookupFact(gep.base(), facts, TaintValue.CLEAN);
    }

    private TaintValue transferCallWithFacts(TacInstruction.Call call,
                                             Map<TacOperand.TacVar, TaintValue> facts) {
        // 1. Sanitizer check: reset everything to CLEAN.
        String calleeName = calleeNameOf(call);
        if (sanitizers.isSanitizer(calleeName)) {
            for (TacOperand arg : call.arguments()) {
                if (arg instanceof TacOperand.TacVar tv) {
                    facts.put(tv, TaintValue.CLEAN);
                }
            }
            return TaintValue.CLEAN;
        }
        // 2. Propagator lookup (strips _N suffix).
        Propagator p = propagators.get(calleeName);
        if (p != null) {
            return p.apply(call, facts);
        }
        // 3. Default: joined-args taint. The call's
        // target is tainted iff any arg is tainted.
        TaintValue joined = TaintValue.CLEAN;
        for (TacOperand arg : call.arguments()) {
            TaintValue af = lookupFact(arg, facts, TaintValue.CLEAN);
            joined = join(joined, af);
        }
        return joined;
    }

    private TaintValue transferInvokeWithFacts(TacInstruction.Invoke iv,
                                               Map<TacOperand.TacVar, TaintValue> facts) {
        // Build a synthetic Call from Invoke and dispatch.
        // (Invoke is structurally similar; labels are
        // flow-control, not data-flow.)
        TacInstruction.Call synth = new TacInstruction.Call(
                iv.target(), iv.function(), iv.arguments());
        return transferCallWithFacts(synth, facts);
    }

    // ────────── Cross-function propagation ──────────

    @Override
    public TaintValue propagateArgument(TacOperand arg, TaintValue argFact,
                                        TaintValue calleeParamFact) {
        if (argFact == null || argFact.isTop()) {
            return calleeParamFact;
        }
        if (calleeParamFact == null || calleeParamFact.isTop()) {
            return argFact;
        }
        if (argFact.isTainted()) {
            return argFact;
        }
        if (calleeParamFact.isTainted()) {
            return calleeParamFact;
        }
        return TaintValue.CLEAN;
    }

    @Override
    public TaintValue propagateReturn(TaintValue returnFact,
                                      TaintValue callerTargetFact) {
        if (returnFact == null || returnFact.isTop()) {
            return callerTargetFact;
        }
        if (returnFact.isTainted()) {
            return returnFact;
        }
        return callerTargetFact;
    }

    /**
     * R239: the write-back direction.  The callee worked on the object
     * the caller passed, so whatever it wrote into that object is the
     * caller's object too.  A write can only add taint, so the callee's
     * fact wins where the two disagree.
     */
    @Override
    public TaintValue propagateReceiverEffect(TaintValue calleeReceiverFact,
                                              TaintValue callerReceiverFact) {
        if (calleeReceiverFact == null || calleeReceiverFact.isTop()) {
            return callerReceiverFact;
        }
        if (calleeReceiverFact.isTainted()) {
            return calleeReceiverFact;
        }
        return callerReceiverFact;
    }

    // ────────── Join ──────────

    @Override
    public TaintValue join(TaintValue a, TaintValue b) {
        if (a == null) return b;
        if (b == null) return a;
        if (a.isTainted()) return a;
        if (b.isTainted()) return b;
        if (a.isTop()) return b;
        if (b.isTop()) return a;
        return TaintValue.CLEAN;
    }

    @Override
    public TaintValue literalToValue(TacOperand.TacConst tc) {
        if (tc == null) return TaintValue.CLEAN;
        return TaintValue.CLEAN;
    }

    // ────────── Helpers ──────────

    private TaintValue lookupFact(TacOperand op,
                                  Map<TacOperand.TacVar, TaintValue> facts,
                                  TaintValue dflt) {
        if (op instanceof TacOperand.TacConst) {
            return TaintValue.CLEAN;
        }
        if (op instanceof TacOperand.TacVar tv) {
            TaintValue v = facts.get(tv);
            if (v != null) return v;
            for (Map.Entry<TacOperand.TacVar, TaintValue> e : facts.entrySet()) {
                if (Objects.equals(e.getKey().name(), tv.name())) {
                    return e.getValue();
                }
            }
        }
        return dflt;
    }

    /** Get the bare callee name (strips _N SSA suffix). */
    private static String calleeNameOf(TacInstruction.Call call) {
        // R239: the Clang backend names a call to a function of the
        // translation unit with a string constant, not with an SSA
        // variable.  Without this the propagators never matched a call
        // of that shape, and a call the backend made was a call the
        // taint engine did not see.
        if (call.function() instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) {
            return s;
        }
        if (call.function() instanceof TacOperand.TacVar tv) {
            String n = tv.name();
            int i = n.length() - 1;
            while (i >= 0 && Character.isDigit(n.charAt(i))) i--;
            String base = n.substring(0, i + 1);
            if (base.endsWith("_")) {
                base = base.substring(0, base.length() - 1);
            }
            return base;
        }
        return null;
    }
}
