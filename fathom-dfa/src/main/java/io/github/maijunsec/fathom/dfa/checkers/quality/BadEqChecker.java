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

import java.util.Map;
import java.util.Set;
import java.util.UUID;

import io.github.maijunsec.fathom.dfa.rule.RuleRegistry;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R135: <b>BAD_EQ</b> check capability (CWE-697 — Incorrect
 * Comparison). Detects the canonical C++ pattern where
 * an enum-typed variable is used in a bitwise-AND ({@code &})
 * expression that should be equality ({@code ==}).
 *
 * <p>Example buggy pattern:
 * <pre>
 * enum Color { RED, GREEN, BLUE };
 * void bad(Color c) {
 *     if (c & 0x1) {  // BUG: should be c == 0x1
 *         do_something();
 *     }
 * }
 * </pre>
 * The {@code c} value is an enum (one of {@code RED}, {@code GREEN},
 * {@code BLUE}); it cannot be a bitmask. The {@code & 0x1} check is
 * almost always a developer error — the intended check was
 * {@code c == RED} (or similar), but {@code & 0x1} instead evaluates
 * the integer bits of the enum value. (Note that the enum is
 * 0/1/2 here so {@code c & 0x1} happens to behave like
 * {@code c == RED}, but the intent — and the conventional reference
 * rule — is that enum values are not bit-flags and should be
 * compared with {@code ==}.)
 *
 * <h2>Why the consumer pattern</h2>
 * Pure consumer of the per-TacVar enum tags populated by
 * {@code DeclarationTranslator} (R134). The check does not
 * propagate, does not add new sources, and does not modify
 * any TAC instruction. Reuses {@code Finding.Kind.TAINT_FLOW}
 * (same trade-off as R124 / R134) so consumers route by
 * the {@code "BAD_EQ"} rule id. The mapping to CWE-697 is
 * standard for "incorrect comparison" findings.
 *
 * <h2>Scope</h2>
 * The MVP scope covers:
 * <ul>
 *   <li>{@code enumVar & literal} — any
 *       {@link TacInstruction.BinaryOp} with
 *       {@link BinaryOperator#BITAND} whose LHS or RHS
 *       is an enum-tagged {@link TacOperand.TacVar} and
 *       the other operand is a {@link TacOperand.TacConst}.
 *       The instruction's containing block is recorded
 *       so the finding is anchored to a real source
 *       location; the Branch terminator is a common
 *       but not required container (the MVP fires
 *       on the BinaryOp itself, not on the Branch).</li>
 * </ul>
 *
 * <p>The MVP does not cover:</p>
 * <ul>
 *   <li>Bit-flags enums (e.g. POSIX {@code O_RDONLY | O_WRONLY}).
 *       The default backstop fires on every {@code &} on an
 *       enum-typed var, so a bit-flags enum would also fire.
 *       R135+ will add a "bit-flags enum" exemption based
 *       on a project-configurable set of known bit-flag
 *       enum names, similar to the
 *       {@code error-return.functions} family exemption
 *       in {@code UncheckedReturnChecker}.</li>
 *   <li>{@code enumVar & enumVar2} (both sides enum). The
 *       MVP only flags {@code enumVar & literal}; the
 *       both-enum variant is R135+ scope (the more
 *       common bug is one-side-enum-one-side-literal,
 *       which is what the reference tool's C++ checker originally
 *       targets).</li>
 * </ul>
 */
public final class BadEqChecker extends DfaChecker {

    public BadEqChecker() {
        // No fact kinds — the check is a pure consumer of
        // the TacFunction-level side table populated by
        // the DeclarationTranslator.
    }

    @Override
    public String id() { return "BAD_EQ"; }

    @Override
    public String description() {
        return "Bitwise AND used on an enum-typed variable; should be "
                + "equality (==) instead (CWE-697).";
    }

    @Override
    public Finding.Severity defaultSeverity() { return Finding.Severity.LOW; }

    @Override
    public Set<FactKind> readKinds() { return Set.of(); }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        if (fn == null) return;
        Map<String, String> tags = fn.enumTags();
        if (tags == null || tags.isEmpty()) return;
        // Walk every BinaryOp in the function. The MVP
        // fires on the BinaryOp instruction itself, not
        // on the Branch terminator; this is correct
        // because a `c & 0x1` BinaryOp is the operation
        // the developer wrote, regardless of whether it
        // ends up in an `if` or `while` or a stand-alone
        // expression. The finding message names the
        // BinaryOp directly.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.BinaryOp bop)) continue;
                if (bop.op() != BinaryOperator.BITAND) continue;
                // Pattern: enumVar & literal OR literal & enumVar.
                TacOperand.TacVar enumVar = null;
                String lit = null;
                if (bop.left() instanceof TacOperand.TacVar lv
                        && isEnumVar(lv, tags)
                        && bop.right() instanceof TacOperand.TacConst) {
                    enumVar = lv;
                    lit = formatConst((TacOperand.TacConst) bop.right());
                } else if (bop.right() instanceof TacOperand.TacVar rv
                        && isEnumVar(rv, tags)
                        && bop.left() instanceof TacOperand.TacConst) {
                    enumVar = rv;
                    lit = formatConst((TacOperand.TacConst) bop.left());
                }
                if (enumVar == null) continue;
                String msg = "Bitwise AND ('&') used on enum-typed "
                        + "variable '" + enumVar.name() + "'"
                        + (lit != null ? " with literal " + lit : "")
                        + ". Enum values are not bit-flags; this "
                        + "should be equality ('==') instead "
                        + "(CWE-697).";
                report(reporter, fn, bop, enumVar, msg);
            }
        }
    }

    private static boolean isEnumVar(TacOperand.TacVar v,
                                      Map<String, String> tags) {
        if (v == null || tags == null) return false;
        // The R134 enumTags side table is keyed by
        // TacVar.toString() (the name_version form).
        String tag = tags.get(v.toString());
        if (tag == null) return false;
        // The tag is either a plain enum name or a
        // "MIXED:a+b+..." sentinel. Both indicate the
        // var has been tagged as an enum, which is
        // what R135 cares about.
        return true;
    }

    private static String formatConst(TacOperand.TacConst c) {
        if (c == null) return null;
        Object v = c.value();
        if (v == null) return null;
        return v.toString();
    }

    private void report(FindingReporter reporter,
                        TacFunction fn,
                        TacInstruction atIns,
                        TacOperand.TacVar var,
                        String msg) {
        reporter.report(new Finding(
                Finding.Kind.TAINT_FLOW,
                defaultSeverity(),
                msg,
                fn,
                atIns,
                /* location */ null,
                /* counterexample */ null,
                ruleIdForFinding()));
    }

    /**
     * The rule id assigned to BAD_EQ findings. Reads the
     * stable {@link RuleRegistry.Builtins#BAD_EQ} UUID so
     * the rule id survives refactors of the rule-def name
     * table.
     */
    public static String ruleIdForFinding() {
        UUID u = RuleRegistry.Builtins.BAD_EQ;
        return u.toString();
    }
}
