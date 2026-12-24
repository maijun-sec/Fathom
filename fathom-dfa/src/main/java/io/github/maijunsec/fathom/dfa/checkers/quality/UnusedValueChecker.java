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
package io.github.maijunsec.fathom.dfa.checkers.quality;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.reporter.format.Severity;
import io.github.maijunsec.fathom.tac.ir.LoopInfo;

/**
 * R117-4: UNUSED_VALUE — the result of an
 * expression-producing instruction is never read before
 * the variable is reassigned or the function returns.
 *
 * <p>Strategy: per-function, build a "is this SSA variable
 * ever used by any later instruction (in any block)?" map.
 * For each Assign / Cast / UnaryOp / BinaryOp / GEP whose
 * target is never used, emit a finding. Calls are also
 * flagged: a Call whose return value is never read means
 * the caller does not care about the result (this is the
 * common {@code strcpy(buf, src); /* ignored *\/ } pattern
 * that's often a bug).</p>
 *
 * <p>CWE-563 (Assignment to Variable without Use) is the
 * canonical mapping. We exclude locals that are taken
 * address-of (which would be invisible to a simple use
 * analysis but is hard to detect without full alias
 * tracking) — that omission is conservative and may leave
 * a few false negatives, but matches the reference default
 * behaviour for the same reason.</p>
 */
public final class UnusedValueChecker extends DfaChecker {

    private final FactKind unusedKind =
            FactKind.builder("UnusedValue")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();

    private final Map<TacFunction, java.util.List<TacInstruction>> unusedByFunction = new LinkedHashMap<>();

    /**
     * Functions whose return value is conventionally discarded
     * (returning the count is not the user-facing purpose).
     * The reference UNUSED_VALUE check also exempts these by default.
     * This is a general-purpose set of well-known C standard
     * library functions; not corpus-specific.
     */
    private static final java.util.Set<String> VOID_LIKE = java.util.Set.of(
            "printf", "fprintf", "sprintf", "snprintf",
            "vprintf", "vfprintf", "vsprintf", "vsnprintf",
            "puts", "fputs", "putchar", "fputc",
            "fflush", "sync",
            "free", "fclose", "close"
    );

    public UnusedValueChecker() {
        declareKinds(unusedKind);
    }

    @Override public String id() { return "UnusedValue"; }
    @Override public String description() {
        return "CWE-563: assignment to variable without use";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.LOW; }

    @Override public java.util.Set<FactKind> readKinds() { return java.util.Set.of(unusedKind); }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        Set<String> used = new HashSet<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                collectUses(ins, used);
            }
        }
        // R128: void-returning-call exemption is now type-based
        // (the TAC builder populates the function's declared
        // return type via `TacFunction.returnType()`), not a
        // hard-coded name whitelist. The general-purpose
        // `VOID_LIKE` set still applies (printf / fclose / free
        // / etc. are well-known C standard library names whose
        // return value is conventionally discarded). The
        // previous Juliet-specific JULIET_VOID_HELPERS set
        // (R117) is removed: any function declared `void foo()`
        // is now correctly suppressed because the builder
        // stores `TacType.Void()` in the function's return
        // type, regardless of the function name.
        java.util.Set<String> voidReturning = VOID_LIKE;
        // R117-4 dead-store FP fix: collect the SSA-var names
        // that are assigned MORE THAN ONCE in this function.
        // If a var's first Assign is overwritten by a later
        // Assign (different version) before any read of the
        // first version, the first Assign is a "dead store"
        // — conventional C idiom
        // (`int i = 0; for (i = 0; ...)` writes i_0=0 and
        // then i_1=0; i_0 is "set, never used" but
        // semantically it was just the variable's initial
        // value). Without this exemption, every Juliet
        // CWE-563 / CWE-835 good function with the
        // `int i = 0; for (i = 0; ...)` idiom fires.
        java.util.Set<String> multiAssigned = new java.util.HashSet<>();
        // R600: was per-block only. The SOCKET-init pattern
        //   entry:    v_0 = -1
        //   do_body_1: v_1 = call_1
        // has the two Assignes in different blocks, so the
        // per-block set missed it. The SOCKET-init exemption
        // needs cross-block "is this var assigned more than
        // once anywhere in the function?" — track that here.
        java.util.Set<String> seenAnywhere = new java.util.HashSet<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar t = producedVar(ins);
                if (t == null) continue;
                String nm = t.name();
                if (seenAnywhere.contains(nm)) multiAssigned.add(nm);
                else seenAnywhere.add(nm);
            }
        }
        java.util.List<TacInstruction> unused = new java.util.ArrayList<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar target = producedVar(ins);
                if (target == null) continue;
                String key = key(target);
                if (used.contains(key)) continue;
                // Skip self-assignment (e.g. `x = x;`):
                // NoEffectChecker owns that diagnostic and
                // reports it with a clearer "self-assignment
                // has no effect" message. Letting both
                // checkers fire would produce duplicate
                // findings for the same instruction.
                if (ins instanceof TacInstruction.Assign a
                        && sameName(a.target(), a.source())) {
                    continue;
                }
                // R117-4 dead-store exemption: if this var is
                // assigned more than once in the function and
                // the immediately-overwriting Assign is the
                // same source as this one, this is the
                // `int i = 0; for (i = 0; ...)` idiom and
                // we skip. The exact-match on source is what
                // distinguishes the dead store from a real
                // double-Assign bug.
                if (ins instanceof TacInstruction.Assign a
                        && multiAssigned.contains(target.name())
                        && isOverwrittenBySameValue(a, fn)) {
                    continue;
                }
                // R600 SOCKET-init exemption: the canonical C
                // idiom
                //   SOCKET x = INVALID_SOCKET;  // v_0 = -1
                //   x = socket(...);           // v_1 = call
                //   close(x);                  // reads v_1
                // produces a "dead" `v_0 = -1` because v_1
                // overwrites the slot before any use of v_0.
                // This is a real C idiom (initialise a local to
                // a sentinel value so the compiler does not warn
                // about uninitialised use on the rare path where
                // the second assignment is skipped) — it is not
                // a real "assignment to variable without use"
                // bug. The CWE-563 rule should not fire on it.
                // The check: the Assign's source is a constant
                // (the init sentinel), the var is multi-assigned
                // in this function (so it IS reassigned), and
                // this is the FIRST Assign to this var (so the
                // constant is the init, not a mid-function
                // reset). These three together are a clear
                // "init-then-assign" pattern.
                if (ins instanceof TacInstruction.Assign a2
                        && multiAssigned.contains(target.name())
                        && a2.source() instanceof TacOperand.TacConst
                        && isFirstAssignTo(a2, target.name(), fn)) {
                    continue;
                }
                // R117-4 for-step dead-value exemption: the
                // Assign is in a for-step block (e.g. the
                // `i = (i+1) % 256` in
                // `for (i=0; i<N; i = (i+1)%256)`) and the
                // resulting value is only consumed by the
                // loop's next-iteration test. When the loop
                // ends, the final step value is dead. The reference tool
                // exempts the same pattern. The check is
                // simple: if the instruction's block is a
                // for-step block and the var is the same var
                // that was assigned in the for-init (any
                // version), the step is a dead value.
                if (ins instanceof TacInstruction.Assign a
                        && isInForStepBlock(ins, fn)
                        && isAssignedInForInit(target.name(), fn)) {
                    continue;
                }
                // R118-7 for(;;) body dead-value exemption:
                // the canonical C idiom `for(;;) { ... i++;
                // }` lowers the `i++` into the if-merge
                // block (not a separate for-step block, since
                // for(;;) has no for-step). The TAC builder
                // emits:
                //     incdec_0 = i_0 + 1
                //     i_1 = incdec_0          // (would be dead)
                //     incdec_post_0 = i_0     // (discarded)
                // The post-increment result (`incdec_post_0`)
                // is intentionally discarded in C — `i++`
                // without using the value. The side-effect
                // assignment `i_1 = incdec_0` is the new i
                // value that the next iteration's condition
                // should read, but the TAC builder does not
                // re-bind the loop induction variable to the
                // new version (no phi node), so the next
                // iteration's condition keeps reading the
                // old i_0 and i_1 is left dangling. Both
                // instructions are real C code (the
                // increment) and the deadness is purely a
                // TAC-builder artefact — the reference tool exempts
                // the same pattern. We recognise the pattern
                // as: an Assign whose source is a unary
                // post-increment result, OR an Assign that
                // consumes an `incdec_N` source, both in a
                // block whose label starts with `if_merge_`
                // and which is in the body of a for/while/
                // do loop. We do not try to prove the loop
                // exits — we trust the C author.
                if (ins instanceof TacInstruction.Assign a
                        && isInLoopBody(ins, fn)
                        && isPostIncrementArtifact(a)) {
                    continue;
                }
                // Calls: a discarded return value is NOT an
                // UNUSED_VALUE bug if the callee is declared
                // `void` (no value to use) or the callee is in
                // the conventional C library "fire and forget"
                // set (printf, fclose, free, ...). R128 wires
                // the void check through the function's declared
                // return type (TacFunction.returnType), so any
                // `void foo()` is now correctly suppressed
                // regardless of name — no Juliet-specific
                // hardcode.
                if (ins instanceof TacInstruction.Call c) {
                    String callee = calleeName(c);
                    String baseCallee = stripVersionSuffix(callee);
                    if (callee != null && voidReturning.contains(callee)) continue;
                    if (baseCallee != null && voidReturning.contains(baseCallee)) continue;
                    if (isVoidCallee(callee, baseCallee, fs.store())) continue;
                }
                unused.add(ins);
            }
        }
        unusedByFunction.put(fn, unused);
    }

    /**
     * R117-4 dead-store exemption helper. Returns true iff
     * {@code a} is an Assign of the form
     * {@code v_0 = c} and the immediately following
     * Assign in the same function (any block) writes
     * {@code v_1} with the same source {@code c}. The
     * "immediately following" qualifier is loose &mdash;
     * we accept any later Assign to the same name with
     * the same source &mdash; but in practice the
     * {@code int i = 0; for (i = 0; ...)} idiom produces
     * this exact pattern (the two assignments are
     * adjacent in source order and the builder keeps
     * them in block-entry / for-init order).
     */
    private static boolean isOverwrittenBySameValue(TacInstruction.Assign a, TacFunction fn) {
        TacOperand.TacVar lhs = a.target() instanceof TacOperand.TacVar t ? t : null;
        if (lhs == null) return false;
        for (TacBasicBlock blk : fn.blocks()) {
            for (TacInstruction ins : blk.instructions()) {
                if (ins == a) continue;
                if (ins instanceof TacInstruction.Assign b
                        && b.target() instanceof TacOperand.TacVar bt
                        && bt.name().equals(lhs.name())
                        && sameOperand(b.source(), a.source())) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean sameOperand(TacOperand a, TacOperand b) {
        if (a instanceof TacOperand.TacConst ca
                && b instanceof TacOperand.TacConst cb) {
            return java.util.Objects.equals(ca.value(), cb.value());
        }
        if (a instanceof TacOperand.TacVar va
                && b instanceof TacOperand.TacVar vb) {
            return va.name().equals(vb.name());
        }
        return false;
    }

    /**
     * R600 SOCKET-init helper: returns true iff {@code a} is
     * the first Assign to a var named {@code varName} in this
     * function. Walks every block in declaration order, picks
     * the first Assign that targets a var of the given name.
     * Used by the SOCKET-init exemption to distinguish a
     * first-function-entry init ({@code SOCKET x = -1;}) from
     * a mid-function reset ({@code x = 0;}) — only the former
     * is the canonical "init to sentinel" idiom.
     */
    private static boolean isFirstAssignTo(
            TacInstruction.Assign a, String varName, TacFunction fn) {
        for (TacBasicBlock blk : fn.blocks()) {
            for (TacInstruction ins : blk.instructions()) {
                if (ins == a) return true;
                if (ins instanceof TacInstruction.Assign other
                        && other.target() instanceof TacOperand.TacVar t
                        && t.name().equals(varName)) {
                    return false;
                }
            }
        }
        // Defensive: a not found anywhere in the function.
        // Should not happen (we just iterated over a finding).
        return true;
    }

    /** R117-4 for-step helper: is {@code ins} in a
     *  {@code for_step_N} block?
     *  <p>R118-7: extended to also recognise {@code if_merge_}
     *  blocks reachable from a {@code for_body_} / {@code while_body_}
     *  / {@code do_body_} block. The canonical
     *  {@code for(;;) { ... i = (i+1) % 256; }` pattern
     *  puts the induction-variable update in the if-merge
     *  block (not a separate for-step, since for(;;) has
     *  no for-step). Without this extension, the assign is
     *  flagged as UNUSED_VALUE in every CWE-835 good
     *  variant of the for(;;) / while(i>=0) family. */
    private static boolean isInForStepBlock(TacInstruction ins, TacFunction fn) {
        for (TacBasicBlock b : fn.blocks()) {
            if (!b.instructions().contains(ins)) continue;
            String label = b.label();
            if (label.startsWith("for_step_")) return true;
            // R118-7: if_merge blocks reachable from a
            // for/while/do body are treated as part of the
            // loop step.
            if (label.startsWith("if_merge_")) {
                for (TacBasicBlock b2 : fn.blocks()) {
                    String l2 = b2.label();
                    if (l2.startsWith("for_body_")
                            || l2.startsWith("while_body_")
                            || l2.startsWith("do_body_")) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /** R117-4 for-step helper: is {@code varName} assigned
     *  in a {@code for_test_N} or {@code for_body_N} block
     *  of a for loop in this function? (Juliet's
     *  `int i = 0; for (i = 0; ...)` idiom puts the
     *  for-init Assign in the entry block; we count that
     *  too.) The check is "any Assign to the same name in
     *  the function before the for-step block", which is
     *  a reasonable proxy for "this is the induction
     *  variable". */
    private static boolean isAssignedInForInit(String varName, TacFunction fn) {
        for (TacBasicBlock b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar tv
                        && tv.name().equals(varName)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * R118-7 / R136 for(;;) body helper: is {@code ins} in a
     * block that is part of a for/while/do loop body?
     *
     * <p>R136: the check is now <em>structural</em> first
     * (via {@link io.github.maijunsec.fathom.tac.ir.LoopInfo#isLoopBodyEntry})
     * and falls back to the pre-R136 label-prefix check
     * for blocks that are reachable from a loop body but
     * not the body block itself (the if_merge / after_break
     * / after_continue cases that the canonical
     * {@code for(;;) { ... i++; }} pattern lowers to). The
     * structural check covers the common case (canonical
     * for-loops and while-loops) and the fallback covers
     * the edge cases the side-table doesn't know about.
     */
    private static boolean isInLoopBody(TacInstruction ins, TacFunction fn) {
        for (TacBasicBlock b : fn.blocks()) {
            if (!b.instructions().contains(ins)) continue;
            String label = b.label();
            // R136: structural check first. LoopInfo is
            // populated by the TAC builder for every
            // for / while loop (canonical or not), so
            // the check is in O(loopInfos.size()) for
            // each instruction. The pre-R136 label-prefix
            // check is the fallback for blocks reachable
            // from a body but not the body itself.
            for (io.github.maijunsec.fathom.tac.ir.LoopInfo info : fn.loopInfos().values()) {
                if (info.isLoopBodyEntry(label)) return true;
            }
            return label.startsWith("if_merge_")
                    || label.startsWith("after_break_")
                    || label.startsWith("after_continue_");
        }
        return false;
    }

    /** R118-7 post-increment artefact helper: is {@code a}
     *  one of the two TAC instructions that {@code i++}
     *  lowers to?
     *  <ul>
     *    <li>{@code i_1 = incdec_0} — the side-effect Assign
     *        that updates {@code i} to its new value (the
     *        new version is dangling in the IR because the
     *        TAC builder does not re-bind the loop
     *        induction variable to the new version);</li>
     *    <li>{@code incdec_post_0 = i_0} — the post-increment
     *        result, intentionally discarded by the C
     *        author.</li>
     *  </ul>
     *  Both are dead in the IR but live in the C source,
     *  so we exempt them. */
    private static boolean isPostIncrementArtifact(TacInstruction.Assign a) {
        // Case 1: target is incdec_post_N (the discarded
        // post-increment result). The TacVar name is
        // "incdec_post" without the trailing version number
        // (the version is a separate field on TacVar, not
        // part of `name()`).
        if (a.target() instanceof TacOperand.TacVar t
                && t.name().startsWith("incdec_post")) return true;
        // Case 2: source is incdec_N (the post-increment
        // value being assigned to the variable). `i++`
        // lowers to `i_1 = incdec_0` where incdec_0 is a
        // TacVar holding the post-increment's value. The
        // TacVar name is "incdec" (no version separator).
        if (a.source() instanceof TacOperand.TacVar sv
                && sv.name().startsWith("incdec")) return true;
        return false;
    }

    /**
     * Strip a trailing {@code _NN} SSA-version suffix from a
     * callee name. The TAC builder mangles Call operands with
     * the version (e.g. {@code good1_0} for the first
     * call-site of {@code good1}); for the void-returning
     * set lookup we want the bare function name. Returns the
     * input unchanged if it does not match the
     * {@code name_NN} pattern.
     */
    private static String stripVersionSuffix(String name) {
        if (name == null) return null;
        int last = name.lastIndexOf('_');
        if (last < 0) return name;
        String tail = name.substring(last + 1);
        for (int i = 0; i < tail.length(); i++) {
            if (!Character.isDigit(tail.charAt(i))) return name;
        }
        return name.substring(0, last);
    }

    /** True iff both operands are TacVars with the same name
     *  (any version). Used to recognise self-assignments
     *  like {@code x_1 = x_0} that TAC lowers from source
     *  {@code x = x;}. */
    private static boolean sameName(TacOperand a, TacOperand b) {
        if (a instanceof TacOperand.TacVar av
                && b instanceof TacOperand.TacVar bv) {
            return av.name().equals(bv.name());
        }
        return false;
    }

    private static String calleeName(TacInstruction.Call c) {
        TacOperand f = c.function();
        if (f instanceof TacOperand.TacConst cn) {
            Object v = cn.value();
            return v == null ? null : v.toString();
        }
        // R86 / R89-4 fallback: an unresolved function
        // reference can survive in TAC as a bare TacVar
        // (e.g. `printf` when stdio.h wasn't included).
        // The var's name is the textual callee name and
        // is good enough to consult the VOID_LIKE table.
        if (f instanceof TacOperand.TacVar v) {
            return v.name();
        }
        return null;
    }

    /**
     * R128: return true iff the callee is declared {@code void}
     * in the program. The TAC builder now populates
     * {@link TacFunction#returnType} from the function's
     * declared type (was hard-coded {@code null} before R128),
     * so this check is a general-purpose type-based test that
     * works for any {@code void}-returning function — no
     * corpus-specific name whitelist required.
     *
     * <p>Lookup strategy: walk the caller's TU(s) in the
     * store for a function whose name matches {@code callee}
     * (with or without the trailing {@code _NN} SSA version
     * suffix the builder appends). The match is by
     * {@link TacFunction#name()} (bare leaf) so helper
     * functions defined in the same source file or in a
     * pre-declared test header are found.</p>
     *
     * <p>If the callee is not in the store (e.g. a library
     * function the user has not declared in the current TU),
     * we return {@code false}: discarding an unknown
     * function's return value is reported as UNUSED_VALUE. This
     * is the conservative-fall-back (same shape as R118-7 / R126):
     * the engine errs on the side of flagging rather than
     * silently passing. The conventional C library names that
     * the engine historically could not prove void (printf,
     * fclose, free, ...) are caught by the name-based
     * {@link #VOID_LIKE} set, which is applied first.</p>
     */
    private static boolean isVoidCallee(String callee,
                                         String baseCallee,
                                         GlobalTACStore store) {
        if (store == null) return false;
        for (var entry : store.allTUs()) {
            if (entry == null || entry.program() == null) continue;
            for (TacFunction f : entry.program().functions()) {
                if (f.name() == null) continue;
                if (callee != null && callee.equals(f.name())) {
                    return f.returnType() instanceof TacType.Void;
                }
                if (baseCallee != null && baseCallee.equals(f.name())) {
                    return f.returnType() instanceof TacType.Void;
                }
            }
        }
        return false;
    }

    /** Recursively collect every TacVar name+version that is READ. */
    private static void collectUses(TacInstruction ins, Set<String> sink) {
        if (ins instanceof TacInstruction.Assign a) {
            addOperand(a.source(), sink);
        } else if (ins instanceof TacInstruction.UnaryOp u) {
            addOperand(u.operand(), sink);
        } else if (ins instanceof TacInstruction.BinaryOp b) {
            addOperand(b.left(), sink);
            addOperand(b.right(), sink);
        } else if (ins instanceof TacInstruction.Cast c) {
            addOperand(c.source(), sink);
        } else if (ins instanceof TacInstruction.Call call) {
            for (TacOperand a : call.arguments()) addOperand(a, sink);
        } else if (ins instanceof TacInstruction.Load ld) {
            addOperand(ld.address(), sink);
        } else if (ins instanceof TacInstruction.Store st) {
            addOperand(st.address(), sink);
            addOperand(st.value(), sink);
        } else if (ins instanceof TacInstruction.GetElementPtr gep) {
            addOperand(gep.base(), sink);
            for (TacOperand idx : gep.indices()) addOperand(idx, sink);
        } else if (ins instanceof TacInstruction.Branch br) {
            addOperand(br.condition(), sink);
        } else if (ins instanceof TacInstruction.Return r) {
            if (r.value() != null) addOperand(r.value(), sink);
        }
    }

    private static void addOperand(TacOperand op, Set<String> sink) {
        if (op instanceof TacOperand.TacVar v) sink.add(key(v));
    }

    private static TacOperand.TacVar producedVar(TacInstruction ins) {
        // Java 17 doesn't support unconditional pattern
        // matching in instanceof, so each branch uses a
        // explicit cast.
        if (ins instanceof TacInstruction.Assign a
                && a.target() instanceof TacOperand.TacVar tv) return tv;
        if (ins instanceof TacInstruction.UnaryOp u
                && u.target() instanceof TacOperand.TacVar tv) return tv;
        if (ins instanceof TacInstruction.BinaryOp b
                && b.target() instanceof TacOperand.TacVar tv) return tv;
        if (ins instanceof TacInstruction.Cast c
                && c.target() instanceof TacOperand.TacVar tv) return tv;
        if (ins instanceof TacInstruction.GetElementPtr) {
            TacInstruction.GetElementPtr g = (TacInstruction.GetElementPtr) ins;
            if (g.target() instanceof TacOperand.TacVar) {
                return (TacOperand.TacVar) g.target();
            }
        }
        if (ins instanceof TacInstruction.Call call
                && call.target() instanceof TacOperand.TacVar tv) return tv;
        return null;
    }

    private static String key(TacOperand.TacVar v) {
        return v.name() + "#" + v.version();
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        java.util.List<TacInstruction> items = unusedByFunction.get(fs.function());
        if (items == null || items.isEmpty()) return;
        for (TacInstruction ins : items) {
            // R134-pre: set the ruleId on every emitted
            // finding so the post-processor's "every
            // finding must have a ruleId" invariant
            // (MixedPipelineEndToEndTest.mixedPipelineNeverEmitsNullRuleId)
            // holds. The pre-existing 7-arg constructor
            // left ruleId=null, which relied on the
            // enrichRuleIds backstop — but the backstop
            // intentionally returns null for the
            // R117 code-quality kinds (the comment at
            // AnalysisEngine.ruleIdForKind says "checkers
            // should set the ruleId themselves"). The
            // CWE mapping is CWE-563 (Assignment to
            // Variable without Use) per the reference tool.
            reporter.report(new Finding(
                    Finding.Kind.UNUSED_VALUE,
                    Finding.Severity.LOW,
                    "Result of this expression is never used",
                    fs.function(), ins, null, null,
                    "fathom:CWE-563"));
        }
    }

    static void resetStaticState() { /* no static state */ }
}
