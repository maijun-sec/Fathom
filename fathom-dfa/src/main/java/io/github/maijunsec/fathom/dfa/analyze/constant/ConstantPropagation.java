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
package io.github.maijunsec.fathom.dfa.analyze.constant;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.tac.ir.UnaryOperator;

/**
 * R91-1: intra-procedural constant propagation analysis.
 *
 * <p>For each function, computes the constant value of every
 * {@link TacOperand.TacVar} defined in the function. The
 * analysis is a single forward pass that handles:
 *
 * <ul>
 *   <li>{@code Assign} from a {@link TacOperand.TacConst} &mdash;
 *       the LHS becomes {@link ConstantValue#INT} (or
 *       {@link ConstantValue#STRING} when the literal is a
 *       string).</li>
 *   <li>{@code BinaryOp} on two constant operands &mdash; the
 *       result is constant-folded; otherwise the LHS becomes
 *       {@link ConstantValue#UNKNOWN}.</li>
 *   <li>{@code Cast} of a constant &mdash; the LHS becomes the
 *       same constant value.</li>
 *   <li>{@code Call} / {@code Invoke} &mdash; the LHS becomes
 *       {@link ConstantValue#UNKNOWN} (side effects).</li>
 *   <li>Function parameters &mdash; {@link ConstantValue#UNKNOWN}
 *       (we don't track incoming values in R91-1; R91-2 adds
 *       call-site propagation).</li>
 *   <li>All other definitions &mdash;
 *       {@link ConstantValue#UNKNOWN}.</li>
 * </ul>
 *
 * <h2>R91-1 scope</h2>
 *
 * <p>This is the foundation. It does NOT cross function
 * boundaries &mdash; that's R91-2. It also does NOT track
 * memory aliasing, so {@code *p = 5; f(p);} will (correctly)
 * mark {@code p} as {@code UNKNOWN} after the call. The
 * analysis is intentionally conservative on purpose: a
 * "definitely constant" classification must hold for every
 * path through the function.</p>
 *
 * <h2>Why this matters for the 65-family fix</h2>
 *
 * <p>For the Juliet 65-family pattern, the constant analysis
 * on {@code goodG2B} reports:
 *
 * <pre>
 * void goodG2B() {
 *     char * data = "constant";   // data: STRING("constant")
 *     tunnel_helper(data);
 * }
 * </pre>
 *
 * <p>R91-2 will propagate {@code STRING("constant")} across the
 * call site into {@code tunnel_helper}'s parameter, and
 * R91-3 will let the forward taint skip the auto-taint step
 * for parameters with a known constant. The combined effect
 * is that the {@code goodG2B -> goodG2BSink} flow no longer
 * produces a false positive.</p>
 */
public final class ConstantPropagation {

    private ConstantPropagation() {}

    /**
     * The result of constant-folding a single operand or
     * instruction. Each instance carries either a constant
     * value (an {@link Long}, a {@link Double}, a {@link String},
     * or a special sentinel for {@code null}) or the
     * {@code UNKNOWN} classification.
     *
     * <p>R101 (2026-07-24): added {@link Kind#FLOAT} for
     * floating-point literals ({@code 2.0F}, {@code 3.14},
     * etc.). Float values are stored as {@link Double} for
     * uniform non-zero / NaN handling in the divide-by-zero
     * check (the {@code isConstNonZero} helper treats
     * {@code 0.0F} and {@code -0.0F} the same way). Before
     * R101, R91-1's {@link #of} returned {@code UNKNOWN} for
     * any float literal, so the CWE-369 goodG2B
     * {@code data = 2.0F; printIntLine((int)(100.0 / data));}
     * pattern was reported as a (false) divide-by-zero
     * finding, contributing ~230 of the 549 CWE-369 FPs.
     * After R101 the value is folded as
     * {@code FLOAT(2.0)}, the DBZ short-circuit
     * ({@code isDivisorConstNonZero}) recognises
     * {@code 2.0 != 0.0} and suppresses.</p>
     */
    public static final class ConstantValue {
        /** No information; the var's value is not a known constant. */
        public static final ConstantValue UNKNOWN = new ConstantValue(Kind.UNKNOWN, null);

        /** The var is provably {@code null}. */
        public static final ConstantValue NULL = new ConstantValue(Kind.NULL, null);

        public enum Kind { UNKNOWN, NULL, INT, STRING, FLOAT }

        public final Kind kind;
        /** The folded value (boxed). {@code null} for UNKNOWN / NULL. */
        public final Object value;

        private ConstantValue(Kind kind, Object value) {
            this.kind = Objects.requireNonNull(kind, "kind");
            this.value = value;
        }

        public static ConstantValue intValue(long v) {
            return new ConstantValue(Kind.INT, v);
        }

        public static ConstantValue stringValue(String s) {
            return new ConstantValue(Kind.STRING, s);
        }

        /**
         * R101: fold a floating-point literal. Both
         * {@link Float} and {@link Double} are stored as
         * {@link Double} so the {@code isConstNonZero}
         * helper in {@code DivideByZeroChecker} can
         * use the same check for both precisions. NaN
         * is treated as UNKNOWN (not a definite value).
         */
        public static ConstantValue floatValue(double v) {
            if (Double.isNaN(v)) return UNKNOWN;
            return new ConstantValue(Kind.FLOAT, v);
        }

        public static ConstantValue of(Object v) {
            if (v == null) return NULL;
            if (v instanceof Long l) return intValue(l);
            if (v instanceof Integer i) return intValue(i.longValue());
            if (v instanceof String s) return stringValue(s);
            // R101: float literals. The Juliet CWE-369
            // goodG2B family has `data = 2.0F;` and
            // `data = 0.0F; ...`; the second pattern
            // is the bad() case (fgets -> data, then
            // div) so we don't want to over-suppress.
            // Storing the value as Double preserves
            // precision for the constants actually used
            // in Juliet (1.0, 2.0, 0.0, 0.000001, etc.).
            if (v instanceof Double d) return floatValue(d);
            if (v instanceof Float f) return floatValue(f.doubleValue());
            // Other literal types (Character, etc.) are
            // not folded in R91-1; the engine already
            // handles them conservatively via UNKNOWN.
            return UNKNOWN;
        }

        @Override public String toString() {
            if (kind == Kind.UNKNOWN) return "UNKNOWN";
            if (kind == Kind.NULL) return "NULL";
            return kind + "(" + value + ")";
        }

        @Override public boolean equals(Object o) {
            if (!(o instanceof ConstantValue)) return false;
            ConstantValue cv = (ConstantValue) o;
            if (kind != cv.kind) return false;
            return Objects.equals(value, cv.value);
        }

        @Override public int hashCode() {
            return Objects.hash(kind, value);
        }
    }

    /**
     * Run the constant analysis on {@code fn} and return a
     * map from every {@link TacOperand.TacVar} defined in the
     * function to its final constant value. Variables that are
     * never assigned a constant (or are assigned by a call /
     * memory op) end up as {@link ConstantValue#UNKNOWN}.
     *
     * <p>The returned map is per-function; a separate map per
     * function is the natural shape for the R91-2 cross-
     * function propagation pass that will look up call-site
     * arg values in the caller's map.</p>
     */
    public static Map<TacOperand.TacVar, ConstantValue> analyze(
            TacFunction fn) {
        return analyze(fn, java.util.Collections.emptyMap());
    }

    /**
     * R269: the file-scope constants a function may read.
     *
     * <p>{@link #byName} maps a global's source name to its
     * constant value. {@link #shadowed} holds the names the
     * function defines itself; a name in that set is never
     * resolved through the global table, because a local
     * definition shadows the global.</p>
     */
    public static final class GlobalConstants {
        public static final GlobalConstants EMPTY = new GlobalConstants(
                java.util.Collections.emptyMap(),
                java.util.Collections.emptySet());

        private final Map<String, ConstantValue> byName;
        private final java.util.Set<String> shadowed;

        public GlobalConstants(Map<String, ConstantValue> byName,
                               java.util.Set<String> shadowed) {
            this.byName = byName == null
                    ? java.util.Collections.emptyMap() : byName;
            this.shadowed = shadowed == null
                    ? java.util.Collections.emptySet() : shadowed;
        }

        /**
         * The value of the file-scope constant named {@code name},
         * or {@link ConstantValue#UNKNOWN} when the name is not a
         * known constant or the function defines it itself.
         */
        public ConstantValue lookup(String name) {
            if (name == null || shadowed.contains(name)) {
                return ConstantValue.UNKNOWN;
            }
            ConstantValue v = byName.get(name);
            return v == null ? ConstantValue.UNKNOWN : v;
        }
    }

    /**
     * R269: variant that also resolves the file-scope constants the
     * function reads.
     *
     * <p>A branch whose condition is a file-scope {@code const}
     * (e.g. {@code static const int STATIC_CONST_FALSE = 0;}) has
     * one unreachable arm. Without the global's value the analysis
     * cannot tell which arm, so the arm stays live, the merge Phi
     * joins two different values and the merged variable's value is
     * lost. That loss is what turned a number of Juliet good-cases
     * into findings.</p>
     */
    public static Map<TacOperand.TacVar, ConstantValue> analyze(
            TacFunction fn,
            Map<TacOperand.TacVar, ConstantValue> paramInit,
            GlobalConstants globals) {
        if (globals == null || globals.byName.isEmpty()) {
            return analyze(fn, paramInit);
        }
        // A name the function defines itself shadows the global.
        GlobalConstants scoped = new GlobalConstants(globals.byName,
                locallyDefinedNames(fn));
        CURRENT_GLOBALS.set(scoped);
        try {
            return analyze(fn, paramInit);
        } finally {
            CURRENT_GLOBALS.remove();
        }
    }

    /**
     * The names this function defines itself. A global with the
     * same name is shadowed by the local definition, so the global
     * table must not answer for it.
     */
    private static java.util.Set<String> locallyDefinedNames(
            TacFunction fn) {
        java.util.Set<String> names = new java.util.HashSet<>();
        if (fn == null) return names;
        for (TacBasicBlock b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                Def d = defineOf(ins);
                if (d != null && d.target() != null) {
                    names.add(d.target().name());
                }
            }
        }
        return names;
    }

    /**
     * R269: the globals of the analysis currently running.
     *
     * <p>The forward pass is a single method with many call sites;
     * threading the global table through every one of them would
     * make the signature unreadable. A thread-local keeps the
     * existing call graph intact while still being per-thread
     * (the engine may run analyses concurrently).</p>
     */
    private static final ThreadLocal<GlobalConstants> CURRENT_GLOBALS =
            new ThreadLocal<>();

    /**
     * R100: variant that accepts a per-function param
     * initial value map. The R91-2 cross-function
     * pre-scan uses this overload to seed the function
     * parameters with their caller-side propagated
     * values before the forward pass, so a multi-hop
     * chain like {@code bad -> badHelper -> badSink}
     * where {@code badHelper} forwards its parameter
     * unchanged ends up with {@code badSink}'s param
     * set to the original caller's argument value
     * (e.g. {@code INT(2)} for the goodG2B chain).
     * The map's key is the same {@link TacOperand.TacVar}
     * object that the standard {@link #analyze} uses
     * for the parameter; an entry whose name+version
     * does not match any parameter is silently
     * ignored. An absent entry defaults to
     * {@link ConstantValue#UNKNOWN} (the original
     * R91-1 behaviour).
     *
     * <p>R102: extended to seed non-parameter entries
     * too. The R102 return-value propagation puts the
     * call-target value (e.g. {@code call_0}) into the
     * caller's env so the forward pass sees the
     * propagated return value as a starting point.
     * The forward pass may overwrite the seeded value
     * if the function has its own definition for the
     * same name+version, which is the right semantics
     * (the local definition wins for any name defined
     * locally).</p>
     */
    public static Map<TacOperand.TacVar, ConstantValue> analyze(
            TacFunction fn,
            Map<TacOperand.TacVar, ConstantValue> paramInit) {
        Map<TacOperand.TacVar, ConstantValue> result =
                new LinkedHashMap<>();
        if (fn == null) return result;
        // Function parameters: seed from paramInit when
        // present (R91-2 cross-function propagation), else
        // default to UNKNOWN (R91-1 intra only).
        for (TacOperand.TacVar p : fn.parameters()) {
            ConstantValue v = null;
            if (paramInit != null) {
                // R100: walk entries by name+version. The
                // TacVar stored in paramInit may be a
                // different object (different type) from
                // the one in fn.parameters(); the same
                // TacVar identity gotcha as in the
                // pre-scan's call-arg lookup.
                for (java.util.Map.Entry<TacOperand.TacVar, ConstantValue> e
                        : paramInit.entrySet()) {
                    TacOperand.TacVar k = e.getKey();
                    if (k.name().equals(p.name())
                            && k.version() == p.version()) {
                        v = e.getValue();
                        break;
                    }
                }
            }
            result.put(p, v != null ? v : ConstantValue.UNKNOWN);
        }
        // R102: seed non-parameter entries too. This
        // is the "return value propagation" hook:
        // the cross pre-scan puts the call's target
        // (e.g. {@code call_0 = FLOAT(2.0)}) into the
        // caller's env so the forward pass sees the
        // propagated return value as the starting
        // value for the call's result var. The forward
        // pass may overwrite the seeded value if the
        // function has its own definition for the
        // same name+version (e.g. a local `call_0`
        // variable); in that case the local
        // definition wins, which is the right
        // semantics.
        if (paramInit != null) {
            for (java.util.Map.Entry<TacOperand.TacVar, ConstantValue> e
                    : paramInit.entrySet()) {
                TacOperand.TacVar k = e.getKey();
                // Only seed if the var is NOT a
                // parameter (params were handled
                // above) AND not already in the result
                // (we don't want to overwrite a local
                // definition with a seeded value).
                if (!result.containsKey(k)) {
                    boolean isParam = false;
                    for (TacOperand.TacVar p : fn.parameters()) {
                        if (p.name().equals(k.name())
                                && p.version() == k.version()) {
                            isParam = true;
                            break;
                        }
                    }
                    if (!isParam) {
                        result.put(k, e.getValue());
                    }
                }
            }
        }
        // R93: per-variable-name "may be UNKNOWN" tracker.
        // A single SSA forward pass uses "last write
        // wins" semantics, which over-approximates when
        // the same variable is assigned a constant in
        // one path and a Call result in another (the
        // Juliet CWE-369 flow variant 12 pattern). The
        // fix is to track, per variable name, whether
        // ANY of its in-function assignments was a
        // Call / Invoke / Load (an in-function unknown
        // source). If yes, no later constant assignment
        // can re-establish a "definitely constant"
        // classification for that variable; every
        // version of the variable the function ever
        // defines is forced to UNKNOWN.
        //
        // Important: the rule is "Call-induced
        // UNKNOWN", not "any two different constants
        // assigned to the same name". The CWE-369 01
        // goodG2B pattern `data = -1; data = 7;` is
        // just a sequence of literal assigns in the
        // same block — last-write-wins applies, and
        // data is INT(7) at the div site. Demoting
        // because the two constants differ would be
        // too conservative. Only Call / Invoke / Load
        // results count as "may be anything".
        //
        // R93.1: also track address-taken Call args
        // (e.g. `fscanf(stdin, "%d", &data)`). The
        // CWE-369 fscanf_divide_01 bad() pattern is
        // `data = -1; fscanf(..., &data); div by data`.
        // The Call's arg list contains `&data` (a
        // plain TacVar, no GEP/Load wrapper), which
        // means the callee writes to data through
        // the address. Without R93.1, the v1 R91-1
        // result was data = INT(-1) (the initial
        // literal) and the CWE-369 DBZ short-circuit
        // suppressed the finding as a false negative.
        // Marking `data` as ever-UNKNOWN whenever a
        // Call has `&data` as a direct arg mirrors
        // the R33.1 logic in
        // {@link SparseConstantPropagation#killAddressTakenArgs}.
        java.util.Set<String> everUnknownByName = new java.util.HashSet<>();
        // R93.1 pre-scan: find every Call / Invoke
        // that passes an address (`&var`) and mark
        // the addressed var as ever-UNKNOWN. We do
        // this as a separate pass over the function's
        // Call list so the address-taken effect is
        // visible before the forward data-flow pass
        // reports the var's final value.
        //
        // R93.2 (2026-07-23): the CWE-369 fscanf
        // source family lowers the address-of
        // operand (`fscanf(stdin, "%d", &data)`)
        // to a {@link TacOperand.TacConst} with
        // string value {@code "&data"} (the IR
        // builder pre-processes the AST-level
        // AddressOf and emits a literal
        // placeholder). A plain TacVar arg (e.g.
        // {@code g(x)} pass-by-value) does NOT
        // count &mdash; the callee can't modify
        // the caller's x through pass-by-value,
        // and treating every Call arg as
        // address-taken would over-approximate
        // the CWE-369 01 goodG2B pattern
        // (`x = 5; g(x);` should keep x = INT(5),
        // not UNKNOWN).
        //
        // The CWE-369 fscanf_divide_01 bad()
        // pattern is `data = -1; fscanf(..., &data);
        // div by data`; without R93.2 the
        // fscanf family loses ~36 TP to FN (the
        // v1 R91-1 reported data = INT(-1) and
        // the DBZ short-circuit suppressed the
        // finding).
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                java.util.List<TacOperand> args = java.util.List.of();
                if (ins instanceof TacInstruction.Call c) {
                    args = c.arguments();
                } else if (ins instanceof TacInstruction.Invoke iv) {
                    args = iv.arguments();
                }
                for (TacOperand arg : args) {
                    // R607: the address is now a typed AddressOf
                    // constant; TacAddresses recognises it (and the
                    // legacy "&name" string) and yields the variable
                    // it designates.
                    String addressed = TacAddresses.designatedVariable(arg);
                    if (addressed != null) {
                        everUnknownByName.add(addressed);
                    }
                }
            }
        }
        // Single forward pass: process every instruction in
        // block order. We rely on the function's block order
        // being topologically valid for the simple patterns
        // R91-1 handles; the analysis is intentionally
        // conservative on CFG joins (a var assigned on one
        // path and not the other is reported as UNKNOWN).
        //
        // R269: a branch whose condition is a known constant
        // makes one of its outgoing edges unreachable. The Juliet
        // corpus is full of that shape - a helper that always
        // returns 0 or 1, used as the condition of an if:
        //
        //   if (staticReturnsFalse()) { ... } else { data = 2; }
        //
        // The untaken arm never runs, so the value the taken
        // arm leaves behind is the only one that reaches the
        // merge, and the merge Phi's incoming edge from the
        // dead arm must be ignored. Without that, the merge
        // joins two different values and the constant is lost.
        //
        // The pruning is per EDGE, not per block: an if without
        // an else clause branches straight to the merge block, so
        // the merge is reachable through the other arm and must
        // not be dropped. An edge is recorded as "from->to".
        java.util.Set<String> killedEdges = new java.util.HashSet<>();
        java.util.Map<String, TacBasicBlock> blocksByLabel =
                new java.util.LinkedHashMap<>();
        for (TacBasicBlock b : fn.blocks()) {
            blocksByLabel.put(b.label(), b);
        }
        java.util.Map<String, Boolean> deadMemo = new java.util.HashMap<>();
        java.util.Set<String> deadInProgress = new java.util.HashSet<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                Def def = defineOf(ins);
                if (def == null) {
                    // R269: record the unreachable edge of a constant
                    // branch.
                    if (ins instanceof TacInstruction.Branch br) {
                        ConstantValue cv = foldOperand(br.condition(), result);
                        if (cv != null && cv.kind == ConstantValue.Kind.INT) {
                            long v = (Long) cv.value;
                            String dead = (v != 0) ? br.falseLabel() : br.trueLabel();
                            if (dead != null) {
                                killedEdges.add(block.label() + "->" + dead);
                            }
                        }
                    }
                    // R102: Return instructions don't
                    // define a var, so the main
                    // forward pass skips them. We
                    // handle them here: if the
                    // function has marked the
                    // return value's name as
                    // ever-UNKNOWN (e.g. via R93.2
                    // address-taken tracking), demote
                    // the result entry to UNKNOWN so
                    // the R102 (c) step in
                    // CrossFunctionConstantPropagation
                    // derives an UNKNOWN return value.
                    // Without this, the
                    //   data = -1; fscanf(&data);
                    //   return data;
                    // pattern in CWE-369 badSource
                    // 42-family helpers would
                    // propagate INT(-1) to the
                    // caller's data, suppressing the
                    // real bad() finding as a (false)
                    // divide-by-zero-FP. The
                    // demotion is the right
                    // semantics: a function whose
                    // body has an address-taken Call
                    // may have written any value to
                    // the var, and the return is
                    // therefore UNKNOWN.
                    if (ins instanceof TacInstruction.Return ret) {
                        TacOperand val = ret.value();
                        if (val instanceof TacOperand.TacVar tv) {
                            if (everUnknownByName.contains(tv.name())) {
                                String rname = tv.name();
                                int rver = tv.version();
                                java.util.List<TacOperand.TacVar>
                                        toRemove =
                                        new java.util.ArrayList<>();
                                TacOperand.TacVar firstKey = null;
                                for (TacOperand.TacVar k
                                        : result.keySet()) {
                                    if (k.name().equals(rname)
                                            && k.version() == rver) {
                                        if (firstKey == null) {
                                            firstKey = k;
                                        } else {
                                            toRemove.add(k);
                                        }
                                    }
                                }
                                for (TacOperand.TacVar k
                                        : toRemove) {
                                    result.remove(k);
                                }
                                if (firstKey != null) {
                                    result.put(firstKey,
                                            ConstantValue.UNKNOWN);
                                } else {
                                    result.put(tv,
                                            ConstantValue.UNKNOWN);
                                }
                            }
                        }
                    }
                    continue;
                }
                // R102: if the forward pass is about to
                // overwrite a seeded entry (e.g. a
                // Call instruction overwriting a
                // cross-function-returned value), keep
                // the seeded value if the local
                // definition is UNKNOWN. The seeded
                // value is the result of a more precise
                // analysis (callee's return value); the
                // local UNKNOWN is the conservative
                // R91-1 default. Picking the seeded
                // value gives the R102 win
                // (`data = call_0 = FLOAT(2.0)` instead
                // of `data = UNKNOWN`).
                if (paramInit != null
                        && ins instanceof TacInstruction.Call) {
                    // Check if there's a seeded
                    // value for this call's target.
                    TacOperand tgtOp =
                            ((TacInstruction.Call) ins).target();
                    if (tgtOp instanceof TacOperand.TacVar tgt) {
                        for (java.util.Map.Entry<TacOperand.TacVar,
                                ConstantValue> e
                                : paramInit.entrySet()) {
                            TacOperand.TacVar k = e.getKey();
                            if (k.name().equals(tgt.name())
                                    && k.version() == tgt.version()) {
                                // Use the seeded
                                // value rather
                                // than UNKNOWN.
                                result.put(def.target, e.getValue());
                                continue;
                            }
                        }
                    }
                }
                ConstantValue v = computeValue(ins, result, killedEdges,
                        block.label(), blocksByLabel, deadMemo, deadInProgress);
                // R93: per-name lattice demotion. If
                // this definition ultimately derives
                // from a Call / Invoke / Load (the
                // RHS is UNKNOWN because the source
                // was a Call result, or the LHS is a
                // fresh Call / Invoke / Load / Alloca
                // binding), the var becomes "may be
                // anything" forever.
                String nm = def.target.name();
                if (v == ConstantValue.UNKNOWN
                        && (isInFunctionUnknown(ins)
                                || isCallResultAssignment(ins))) {
                    everUnknownByName.add(nm);
                }
                if (everUnknownByName.contains(nm)) {
                    v = ConstantValue.UNKNOWN;
                }
                // R102: prefer the seeded value if
                // the local v is UNKNOWN. The local
                // v is the conservative R91-1
                // result; the seeded value is the
                // cross-function return-propagation
                // result, which is more precise.
                if (v == ConstantValue.UNKNOWN
                        && paramInit != null) {
                    for (java.util.Map.Entry<TacOperand.TacVar,
                            ConstantValue> e
                            : paramInit.entrySet()) {
                        TacOperand.TacVar k = e.getKey();
                        if (k.name().equals(def.target.name())
                                && k.version() == def.target.version()) {
                            v = e.getValue();
                            break;
                        }
                    }
                }
                result.put(def.target, v);
                // R102: also walk Return instructions
                // and demote the return value's name
                // if the function has marked that name
                // as ever-UNKNOWN. The forward pass
                // doesn't put Returns into `result`
                // (they don't define a var), so this
                // demotion is invisible to local
                // lookups. The R102 (c) step in
                // CrossFunctionConstantPropagation
                // reads the return value's
                // name+version from `result` to derive
                // the per-function return value; if
                // the name is ever-UNKNOWN, the
                // derived return value is silently
                // wrong (e.g. `data = -1; fscanf(&data);
                // return data;` reports data = INT(-1)
                // but the function's actual return
                // semantics are UNKNOWN). The
                // fix: when we walk a Return
                // instruction, also demote the
                // return value's name in
                // everUnknownByName. The forward pass
                // never overrides the demoted entry
                // (the var's def already happened
                // earlier), but the R102 (c) lookup
                // will see the demoted name.
                //
                // We use name+version lookup (R99
                // style) because the TAC builder may
                // have created different TacVar
                // objects for the same logical SSA
                // variable (different type at the
                // call site vs at the param). A direct
                // `result.put(tv, ...)` would miss the
                // param's entry and the demotion would
                // be invisible to the R102 (c) lookup.
                if (ins instanceof TacInstruction.Return ret) {
                    TacOperand val = ret.value();
                    if (val instanceof TacOperand.TacVar tv) {
                        System.err.println("[R102-DBG] Return in " + fn.name() + ": val=" + tv + " name=" + tv.name() + " everUnknown=" + everUnknownByName + " contains=" + everUnknownByName.contains(tv.name()));
                        if (everUnknownByName.contains(tv.name())) {
                            // Find every existing
                            // entry in result with
                            // the same name+version
                            // and overwrite to
                            // UNKNOWN. This is the
                            // name+version
                            // demotion: every
                            // TacVar object that
                            // represents the
                            // same logical SSA
                            // variable gets the
                            // UNKNOWN value.
                            String rname = tv.name();
                            int rver = tv.version();
                            java.util.List<TacOperand.TacVar> toRemove =
                                    new java.util.ArrayList<>();
                            TacOperand.TacVar firstKey = null;
                            for (TacOperand.TacVar k : result.keySet()) {
                                if (k.name().equals(rname)
                                        && k.version() == rver) {
                                    if (firstKey == null) {
                                        firstKey = k;
                                    } else {
                                        toRemove.add(k);
                                    }
                                }
                            }
                            for (TacOperand.TacVar k : toRemove) {
                                result.remove(k);
                            }
                            if (firstKey != null) {
                                result.put(firstKey,
                                        ConstantValue.UNKNOWN);
                            } else {
                                result.put(tv,
                                        ConstantValue.UNKNOWN);
                            }
                        }
                    }
                }
            }
        }
        return result;
    }

    /**
     * R93: returns true iff {@code ins} is an in-function
     * definition whose RHS is genuinely an unknown value
     * (a Call / Invoke result, a load from an untracked
     * address, etc.). A plain Assign from a TacVar that
     * happens to have UNKNOWN in the env (because the
     * function parameter is UNKNOWN, or because of the
     * lattice join) does NOT count — those are derivations
     * from known-UNKNOWN sources that have already been
     * accounted for, and re-flagging them would over-
     * approximate (the CWE-369 01 goodG2B pattern would
     * become UNKNOWN even though the function body has no
     * Call at all).
     */
    private static boolean isInFunctionUnknown(TacInstruction ins) {
        if (ins instanceof TacInstruction.Call) return true;
        if (ins instanceof TacInstruction.Invoke) return true;
        if (ins instanceof TacInstruction.Load) return true;
        if (ins instanceof TacInstruction.Alloca) return true;
        return false;
    }

    /**
     * R93.3: returns true iff {@code ins} is an
     * {@link TacInstruction.Assign} (or {@link Cast} /
     * {@link UnaryOp} / {@link BinaryOp} that defines
     * a var) whose RHS is a TacVar carrying a Call /
     * Invoke / Load result. The CWE-369 12 bad() pattern
     * is `data = atoi(fgets(...))` which lowers to
     * {@code tmp = fgets(...); data = atoi(tmp); data_2
     * = tmp; div by data_2}. The Assign of the atoi
     * result to data_2 is the call-derived definition
     * that should demote "data" to "may be anything"
     * forever. Without R93.3 the demote would miss
     * this case (the Assign itself isn't a Call, so
     * {@link #isInFunctionUnknown} returns false).
     */
    private static boolean isCallResultAssignment(TacInstruction ins) {
        TacOperand src = null;
        if (ins instanceof TacInstruction.Assign a) {
            src = a.source();
        } else if (ins instanceof TacInstruction.Cast c) {
            src = c.source();
        } else if (ins instanceof TacInstruction.UnaryOp u) {
            src = u.operand();
        } else if (ins instanceof TacInstruction.BinaryOp b) {
            return isCallVar(b.left()) || isCallVar(b.right());
        }
        return src != null && isCallVar(src);
    }

    private static boolean isCallVar(TacOperand op) {
        if (!(op instanceof TacOperand.TacVar tv)) return false;
        String n = tv.name();
        // R93.3: TAC names Call / Invoke / Load
        // results with the bare name "call" /
        // "invoke" / "load" (the version is a
        // separate {@link TacOperand.TacVar#version}
        // field). The full SSA identifier
        // {@code "call_<v>"} is the toString; we
        // match the bare name to recognise the
        // result. Other vars named "callable",
        // "callback", etc. are not affected because
        // the bare-name equality is exact.
        return "call".equals(n)
                || "invoke".equals(n)
                || "load".equals(n);
    }

    /** A single def: the target variable and the position
     *  of the def in the function's instruction list. */
    private record Def(TacOperand.TacVar target) {}

    /**
     * If {@code ins} defines a {@link TacOperand.TacVar},
     * return that var; otherwise return {@code null}
     * (instructions that don't define a var: branches,
     * returns, stores, etc. &mdash; these don't add to the
     * constant map).
     */
    private static Def defineOf(TacInstruction ins) {
        TacOperand.TacVar t = null;
        if (ins instanceof TacInstruction.Assign) {
            t = ((TacInstruction.Assign) ins).target() instanceof TacOperand.TacVar tv ? tv : null;
        } else if (ins instanceof TacInstruction.BinaryOp) {
            TacOperand tgt = ((TacInstruction.BinaryOp) ins).target();
            t = tgt instanceof TacOperand.TacVar tv ? tv : null;
        } else if (ins instanceof TacInstruction.UnaryOp) {
            TacOperand tgt = ((TacInstruction.UnaryOp) ins).target();
            t = tgt instanceof TacOperand.TacVar tv ? tv : null;
        } else if (ins instanceof TacInstruction.Cast) {
            TacOperand tgt = ((TacInstruction.Cast) ins).target();
            t = tgt instanceof TacOperand.TacVar tv ? tv : null;
        } else if (ins instanceof TacInstruction.Call) {
            TacOperand tgt = ((TacInstruction.Call) ins).target();
            t = tgt instanceof TacOperand.TacVar tv ? tv : null;
        } else if (ins instanceof TacInstruction.Invoke) {
            TacOperand tgt = ((TacInstruction.Invoke) ins).target();
            t = tgt instanceof TacOperand.TacVar tv ? tv : null;
        } else if (ins instanceof TacInstruction.Alloca) {
            TacOperand tgt = ((TacInstruction.Alloca) ins).target();
            t = tgt instanceof TacOperand.TacVar tv ? tv : null;
        } else if (ins instanceof TacInstruction.Phi p) {
            // R269: a merge Phi defines its target like any other
            // instruction. Before this the target was never entered
            // into the map at all, so every merged variable read
            // after a join was UNKNOWN even when both arms agreed.
            TacOperand tgt = p.target();
            t = tgt instanceof TacOperand.TacVar tv ? tv : null;
        }
        return t == null ? null : new Def(t);
    }

    /** Fold an instruction's RHS into a {@link ConstantValue}. */
    private static ConstantValue computeValue(
            TacInstruction ins,
            Map<TacOperand.TacVar, ConstantValue> env) {
        return computeValue(ins, env, java.util.Collections.emptySet(), null,
                java.util.Collections.emptyMap(),
                new java.util.HashMap<>(), new java.util.HashSet<>());
    }

    /**
     * R269: variant that knows which CFG edges a constant branch proved
     * unreachable, so a merge Phi can ignore their incoming edge.
     *
     * @param killedEdges the unreachable edges, keyed "from-&gt;to"
     * @param blockLabel the label of the block the instruction sits in
     * @param blocksByLabel every block of the function, by label
     * @param deadMemo memo for {@link #isBlockDead}
     * @param deadInProgress the recursion guard for {@link #isBlockDead}
     */
    private static ConstantValue computeValue(
            TacInstruction ins,
            Map<TacOperand.TacVar, ConstantValue> env,
            java.util.Set<String> killedEdges,
            String blockLabel,
            java.util.Map<String, TacBasicBlock> blocksByLabel,
            java.util.Map<String, Boolean> deadMemo,
            java.util.Set<String> deadInProgress) {
        if (ins instanceof TacInstruction.Assign a) {
            return foldOperand(a.source(), env);
        }
        if (ins instanceof TacInstruction.BinaryOp b) {
            return foldBinaryOp(b.op(),
                    foldOperand(b.left(), env),
                    foldOperand(b.right(), env));
        }
        if (ins instanceof TacInstruction.UnaryOp u) {
            return foldUnaryOp(u.op(),
                    foldOperand(u.operand(), env));
        }
        if (ins instanceof TacInstruction.Cast c) {
            return foldOperand(c.source(), env);
        }
        if (ins instanceof TacInstruction.Call) {
            // Side effects: the LHS is unknown.
            return ConstantValue.UNKNOWN;
        }
        if (ins instanceof TacInstruction.Invoke) {
            return ConstantValue.UNKNOWN;
        }
        if (ins instanceof TacInstruction.Alloca) {
            // Alloca returns a pointer to uninitialised memory.
            return ConstantValue.UNKNOWN;
        }
        if (ins instanceof TacInstruction.Phi p) {
            // R269: a merge Phi holds the value the incoming edges
            // agree on. If every incoming folds to the same constant,
            // the merged value is that constant; if the arms disagree
            // or one of them is unknown, the merged value is unknown.
            // This is what keeps the const-fold usable after the merge
            // Phi is emitted for a join whose arms assign the same
            // value (the `if (c) { x = 1; } else { x = 1; }` shape).
            ConstantValue merged = null;
            for (TacInstruction.Phi.Incoming inc : p.incoming()) {
                // R269: an incoming edge carries no value when the
                // edge itself was killed by a constant branch, or
                // when the block it comes from is unreachable (all
                // of its own incoming edges are dead).
                if (killedEdges != null && blockLabel != null
                        && killedEdges.contains(
                                inc.predecessorLabel() + "->" + blockLabel)) {
                    continue;
                }
                if (inc.predecessorLabel() != null
                        && isBlockDead(inc.predecessorLabel(), blocksByLabel,
                                killedEdges, deadMemo, deadInProgress)) {
                    continue;
                }
                ConstantValue v = foldOperand(inc.source(), env);
                if (merged == null) {
                    merged = v;
                } else if (!merged.equals(v)) {
                    return ConstantValue.UNKNOWN;
                }
            }
            return merged != null ? merged : ConstantValue.UNKNOWN;
        }
        return ConstantValue.UNKNOWN;
    }

    /**
     * R269: is this block unreachable?
     *
     * <p>A block is unreachable when every edge into it is unreachable:
     * either the edge was killed by a constant branch, or the block the
     * edge comes from is itself unreachable. The recursion breaks on a
     * cycle by treating a block that is currently being visited as live —
     * a loop is never "dead" just because its back edge was killed.</p>
     */
    private static boolean isBlockDead(
            String label,
            java.util.Map<String, TacBasicBlock> blocksByLabel,
            java.util.Set<String> killedEdges,
            java.util.Map<String, Boolean> deadMemo,
            java.util.Set<String> deadInProgress) {
        if (label == null) return false;
        Boolean memo = deadMemo.get(label);
        if (memo != null) return memo;
        if (!deadInProgress.add(label)) {
            // Cycle: treat the block as live so the walk terminates.
            return false;
        }
        boolean dead;
        try {
            TacBasicBlock b = blocksByLabel.get(label);
            java.util.List<String> preds =
                    (b == null) ? java.util.List.of() : b.predecessors();
            if (preds.isEmpty()) {
                // The entry block is always live.
                dead = false;
            } else {
                dead = true;
                for (String p : preds) {
                    if (!killedEdges.contains(p + "->" + label)
                            && !isBlockDead(p, blocksByLabel, killedEdges,
                                    deadMemo, deadInProgress)) {
                        dead = false;
                        break;
                    }
                }
            }
        } finally {
            deadInProgress.remove(label);
        }
        deadMemo.put(label, dead);
        return dead;
    }

    /**
     * Look up an operand's constant value. Literals
     * (TacConst) are wrapped directly; SSA vars are looked
     * up in the environment; everything else is
     * {@code UNKNOWN}.
     */
    private static ConstantValue foldOperand(
            TacOperand op,
            Map<TacOperand.TacVar, ConstantValue> env) {
        if (op == null) return ConstantValue.UNKNOWN;
        if (op instanceof TacOperand.TacConst tc) {
            return ConstantValue.of(tc.value());
        }
        if (op instanceof TacOperand.TacVar tv) {
            ConstantValue v = env.get(tv);
            if (v != null) return v;
            // R269: the var has no local definition, so it may be a
            // read of a file-scope constant. Resolving it lets the
            // branch pruning see which arm is unreachable.
            GlobalConstants globals = CURRENT_GLOBALS.get();
            if (globals != null) return globals.lookup(tv.name());
            return ConstantValue.UNKNOWN;
        }
        return ConstantValue.UNKNOWN;
    }

    /** Fold a binary op. Returns UNKNOWN on any non-numeric
     *  operand or on integer overflow. */
    private static ConstantValue foldBinaryOp(BinaryOperator op,
                                              ConstantValue left,
                                              ConstantValue right) {
        if (left.kind != ConstantValue.Kind.INT
                || right.kind != ConstantValue.Kind.INT) {
            return ConstantValue.UNKNOWN;
        }
        long a = (Long) left.value;
        long b = (Long) right.value;
        // R269: the relational operators fold too. C evaluates a
        // comparison to 1 (true) or 0 (false), and the Juliet corpus
        // is full of constant conditions (`if (5 == 5)`,
        // `if (5 != 5)`). Before this the comparison result stayed
        // UNKNOWN, so the branch was never recognised as constant,
        // the dead-edge pruning never fired, and the merge Phi joined
        // the two arms' different values into UNKNOWN - the merged
        // variable lost the constant the surviving arm had written.
        // The boolean result is carried as an INT 0/1, the same
        // encoding foldUnaryOp already uses for the logical NOT.
        switch (op) {
            case EQ:          return ConstantValue.intValue(a == b ? 1 : 0);
            case NE:          return ConstantValue.intValue(a != b ? 1 : 0);
            case LT:          return ConstantValue.intValue(a <  b ? 1 : 0);
            case LE:          return ConstantValue.intValue(a <= b ? 1 : 0);
            case GT:          return ConstantValue.intValue(a >  b ? 1 : 0);
            case GE:          return ConstantValue.intValue(a >= b ? 1 : 0);
            // C's && / || short-circuit and yield 0 or 1.
            case LOGICAL_AND: return ConstantValue.intValue(
                    (a != 0 && b != 0) ? 1 : 0);
            case LOGICAL_OR:  return ConstantValue.intValue(
                    (a != 0 || b != 0) ? 1 : 0);
            default: break;
        }
        try {
            long r = switch (op) {
                case PLUS  -> Math.addExact(a, b);
                case MINUS -> Math.subtractExact(a, b);
                case MULT  -> Math.multiplyExact(a, b);
                case DIV   -> b == 0 ? Long.MIN_VALUE : a / b;
                case MOD   -> b == 0 ? Long.MIN_VALUE : a % b;
                case SHL   -> a << b;
                case SHR   -> a >> b;
                case BITAND -> a & b;
                case BITOR  -> a | b;
                case BITXOR -> a ^ b;
                default -> throw new UnsupportedOperationException(
                        "binary op not foldable: " + op);
            };
            return ConstantValue.intValue(r);
        } catch (ArithmeticException | UnsupportedOperationException e) {
            return ConstantValue.UNKNOWN;
        }
    }

    /** Fold a unary op. Returns UNKNOWN on any non-numeric
     *  operand or on an op we don't yet fold
     *  (DEREF, ADDR, increments, SIZEOF, ...). */
    private static ConstantValue foldUnaryOp(
            io.github.maijunsec.fathom.tac.ir.UnaryOperator op,
            ConstantValue operand) {
        if (operand.kind != ConstantValue.Kind.INT) {
            return ConstantValue.UNKNOWN;
        }
        long v = (Long) operand.value;
        return switch (op) {
            case MINUS  -> ConstantValue.intValue(-v);
            case BITNOT -> ConstantValue.intValue(~v);
            case NOT    -> ConstantValue.intValue(v == 0 ? 1 : 0);
            default     -> ConstantValue.UNKNOWN;
        };
    }
}
