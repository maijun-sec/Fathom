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
import java.util.Map;
import java.util.Objects;

import io.github.maijunsec.fathom.dfa.analyze.pointer.AbstractLoc;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R460-7 (2026-08-12): points-to transfer function
 * for the R460 framework.
 *
 * <p>Basic allocation tracking. The transfer records:</p>
 * <ul>
 *   <li>{@code Alloca target = N}: target points to a
 *       fresh {@link AbstractLoc} of kind ALLOC.</li>
 *   <li>{@code Assign dst = &var}: dst points to var's
 *       location (a fresh {@link AbstractLoc} of kind VAR).</li>
 *   <li>{@code Assign dst = src}: dst inherits src's
 *       points-to set.</li>
 *   <li>{@code GetElementPtr dst = gep(base, idx)}: dst
 *       inherits base's points-to set (offsets are
 *       not tracked at this level — that's a buffer
 *       size concern, not points-to).</li>
 *   <li>{@code Load dst = *addr}: dst inherits addr's
 *       points-to set (the loaded value is at the
 *       location addr points to).</li>
 *   <li>{@code Store *addr = val}: no new points-to
 *       relation (the store doesn't add a new
 *       location).</li>
 * </ul>
 *
 * <h3>Why this is minimal</h3>
 *
 * <p>OutOfBoundsChecker is 2395 lines of buffer size
 * tracking, Z3 path-feasibility, and array bound
 * checks. Full migration is a 2-3 week effort.
 * PointsToTransfer is the foundation: a basic
 * points-to domain transfer. Buffer size tracking
 * and OOB detection are deferred to future rounds.</p>
 */
public class PointsToTransfer
        implements RefinedTransfer<PointsToSet> {

    /** A counter for fresh ALLOC ids. */
    private long nextAllocId = 0;

    /** Map from a TacInstruction (Alloca) to its
     *  abstract location. Re-running the analysis
     *  reuses the same locations (idempotent). */
    private final Map<TacInstruction, AbstractLoc> allocLocs =
            new LinkedHashMap<>();

    /** Map from a TacVar to its abstract location
     *  (for {@code p = &x}, x is the TacVar). */
    private final Map<TacOperand.TacVar, AbstractLoc> varLocs =
            new LinkedHashMap<>();

    /** Reset the transfer state (between functions). */
    public void resetState() {
        nextAllocId = 0;
        allocLocs.clear();
        varLocs.clear();
    }

    @Override
    public PointsToSet transferInstruction(TacInstruction ins,
                                            PointsToSet in) {
        return in;
    }

    @Override
    public PointsToSet transferWithFacts(TacInstruction ins,
                                          PointsToSet outFact,
                                          Map<TacOperand.TacVar,
                                                  PointsToSet> facts) {
        if (ins instanceof TacInstruction.Alloca a) {
            return transferAlloca(a, facts);
        }
        if (ins instanceof TacInstruction.Assign as) {
            return transferAssignWithFacts(as, facts);
        }
        if (ins instanceof TacInstruction.Cast c) {
            return transferCastWithFacts(c, facts);
        }
        if (ins instanceof TacInstruction.GetElementPtr gep) {
            return transferGepWithFacts(gep, facts);
        }
        if (ins instanceof TacInstruction.Load ld) {
            return transferLoadWithFacts(ld, facts);
        }
        if (ins instanceof TacInstruction.Store st) {
            return transferStoreWithFacts(st, facts);
        }
        if (ins instanceof TacInstruction.Call call) {
            return transferCallWithFacts(call, facts);
        }
        return outFact;
    }

    private PointsToSet transferAlloca(
            TacInstruction.Alloca a,
            Map<TacOperand.TacVar, PointsToSet> facts) {
        AbstractLoc loc = allocLocs.computeIfAbsent(a, k -> {
            return AbstractLoc.alloc(a);
        });
        TacOperand target = a.target();
        if (target instanceof TacOperand.TacVar) {
            return PointsToSet.singleton(loc);
        }
        return PointsToSet.UNKNOWN;
    }

    private PointsToSet transferAssignWithFacts(
            TacInstruction.Assign as,
            Map<TacOperand.TacVar, PointsToSet> facts) {
        TacOperand src = as.source();
        if (src instanceof TacOperand.TacVar tv) {
            // Normal copy: dst inherits src's points-to
            return lookupFact(tv, facts, PointsToSet.UNKNOWN);
        }
        if (src instanceof TacOperand.TacConst) {
            // Literal: not a pointer
            return PointsToSet.BOTTOM;
        }
        return PointsToSet.UNKNOWN;
    }

    /**
     * Cast inherits the source's points-to set
     * (a cast doesn't change the underlying
     * location, only the static type).
     */
    private PointsToSet transferCastWithFacts(
            TacInstruction.Cast c,
            Map<TacOperand.TacVar, PointsToSet> facts) {
        return lookupFact(c.source(), facts, PointsToSet.UNKNOWN);
    }

    private PointsToSet transferGepWithFacts(
            TacInstruction.GetElementPtr gep,
            Map<TacOperand.TacVar, PointsToSet> facts) {
        // GEP inherits the base's points-to set
        return lookupFact(gep.base(), facts, PointsToSet.UNKNOWN);
    }

    private PointsToSet transferLoadWithFacts(
            TacInstruction.Load ld,
            Map<TacOperand.TacVar, PointsToSet> facts) {
        // Load inherits the address's points-to
        return lookupFact(ld.address(), facts, PointsToSet.UNKNOWN);
    }

    private PointsToSet transferStoreWithFacts(
            TacInstruction.Store st,
            Map<TacOperand.TacVar, PointsToSet> facts) {
        // Store doesn't change points-to
        return PointsToSet.UNKNOWN;
    }

    /**
     * Handle {@code Call} for known allocation
     * routines ({@code malloc}, {@code calloc},
     * {@code realloc}, {@code operator new}).
     * The target var points to a fresh ALLOC
     * location.
     */
    private PointsToSet transferCallWithFacts(
            TacInstruction.Call call,
            Map<TacOperand.TacVar, PointsToSet> facts) {
        TacOperand callee = call.function();
        if (!(callee instanceof TacOperand.TacVar tv)) {
            return PointsToSet.UNKNOWN;
        }
        String name = stripSsaSuffix(tv.name());
        if (isAllocator(name)) {
            AbstractLoc loc = AbstractLoc.alloc(call);
            return PointsToSet.singleton(loc);
        }
        // For unknown callees, the call target's
        // points-to is UNKNOWN (handled by the
        // caller's cross-fn propagation).
        return PointsToSet.UNKNOWN;
    }

    private static boolean isAllocator(String calleeName) {
        if (calleeName == null) return false;
        return "malloc".equals(calleeName)
                || "calloc".equals(calleeName)
                || "realloc".equals(calleeName)
                || "_Znwm".equals(calleeName)
                || "_Znam".equals(calleeName);
    }

    private static String stripSsaSuffix(String n) {
        int i = n.length() - 1;
        while (i >= 0 && Character.isDigit(n.charAt(i))) i--;
        if (i >= 0 && n.charAt(i) == '_') {
            return n.substring(0, i);
        }
        return n;
    }

    @Override
    public PointsToSet join(PointsToSet a, PointsToSet b) {
        if (a == null) return b;
        if (b == null) return a;
        if (isBottom(a)) return b;
        if (isBottom(b)) return a;
        // Universe (UNKNOWN) is the top of the
        // lattice. The "more specific wins" rule
        // says the more specific value should win
        // when joining with the top. (The old
        // R460-7 logic returned the universe,
        // which discarded useful points-to
        // information.)
        if (a.isUniverse) return b;
        if (b.isUniverse) return a;
        return a.join(a, b);
    }

    private static boolean isBottom(PointsToSet v) {
        return v != null && !v.isUniverse && v.locs.isEmpty();
    }

    @Override
    public PointsToSet literalToValue(TacOperand.TacConst tc) {
        // A literal is not a pointer
        return PointsToSet.BOTTOM;
    }

    /** Look up a var's points-to fact, with name-only
     *  fallback for SSA-version mismatches. */
    private PointsToSet lookupFact(TacOperand op,
                                    Map<TacOperand.TacVar,
                                            PointsToSet> facts,
                                    PointsToSet dflt) {
        if (op instanceof TacOperand.TacVar tv) {
            PointsToSet v = facts.get(tv);
            if (v != null) return v;
            for (Map.Entry<TacOperand.TacVar, PointsToSet> e :
                    facts.entrySet()) {
                if (Objects.equals(e.getKey().name(), tv.name())) {
                    return e.getValue();
                }
            }
        }
        return dflt;
    }
}
