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
package io.github.maijunsec.fathom.dfa.misra;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPointerDereferenceNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.UseAfterFreeChecker;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.format.PathLocation;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * A MISRA rule that stands for a built-in rule has to take part in the
 * built-in rule's refinements.
 *
 * <p>The engine's reverse-validate post-pass asks the checker that
 * produced a path "is this path one of mine?".  The answer used to be
 * the RULE id, so a rule that stands for a built-in rule - a MISRA
 * section reported by the built-in detector, under its own id - was
 * answered "no", and the whole refinement was skipped for it.  The
 * answer is now the DETECTOR, which a standing rule inherits.</p>
 *
 * <p>These cases pin the behaviour, not the seam: they only use API
 * that exists before the seam, so the same file can be run against the
 * old engine - where the two "must drop" cases fail.</p>
 */
class MisraReverseValidateTest {

    private static final FactKind SINK =
            FactKind.builder("MisraReverseValidateSink")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build();

    private static final FactKind SOURCE =
            FactKind.builder("MisraReverseValidateSource")
                    .build();

    /** The MISRA lifetime rule, as the profile builds it. */
    private static MisraObjectLifetimeChecker lifetimeRule() {
        Checker c = new MisraCpp2023FlowRules()
                .profile(DefaultCheckerRegistry.all())
                .byId("MisraCpp_6_8_1");
        assertNotNull(c, "the MISRA lifetime rule is missing");
        return (MisraObjectLifetimeChecker) c;
    }

    /** The MISRA undefined-behaviour rule, as the profile builds it. */
    private static Checker taintRule() {
        Checker c = new MisraCpp2023FlowRules()
                .profile(DefaultCheckerRegistry.all())
                .byId("MisraCpp_4_1_3");
        assertNotNull(c, "the MISRA undefined-behaviour rule is missing");
        return c;
    }

    // ─────────────────── the lifetime rule ───────────────────

    /**
     * The reallocation refinement (R201) drops a path whose pointer is
     * in neither the local nor the inter-procedural freed set: the
     * forward check would not have emitted such a path, so it is
     * stale.  The MISRA rule is the same detector as the built-in
     * use-after-free rule and must reach the same verdict.
     */
    @Test
    void theLifetimeRuleDropsAStalePath() {
        MisraObjectLifetimeChecker checker = lifetimeRule();
        SuspiciousPath p = new SuspiciousPath(checker, SINK, SOURCE,
                "use-after-free",
                new TacOperand.TacVar("p_never_freed", 0, null, 0),
                List.of(), null, null, List.of());
        assertFalse(checker.reverseValidatePath(p, (TacFunction) null),
                "the MISRA lifetime rule must take part in the "
                        + "reallocation refinement, not skip it");
    }

    /**
     * The same verdict the built-in rule reaches - the control that
     * says the case above is a real refinement and not a quirk of the
     * MISRA rule.
     */
    @Test
    void theBuiltInLifetimeRuleDropsAStalePathToo() {
        UseAfterFreeChecker checker = new UseAfterFreeChecker();
        SuspiciousPath p = new SuspiciousPath(checker, SINK, SOURCE,
                "use-after-free",
                new TacOperand.TacVar("p_never_freed", 0, null, 0),
                List.of(), null, null, List.of());
        assertFalse(checker.reverseValidatePath(p, (TacFunction) null),
                "the built-in rule drops a stale path");
    }

    /**
     * A path of another detector is not this detector's business and
     * has to be kept - the refinement must not grow into "drop
     * everything".
     */
    @Test
    void theLifetimeRuleKeepsAPathOfAnotherDetector() {
        MisraObjectLifetimeChecker checker = lifetimeRule();
        SuspiciousPath p = new SuspiciousPath(
                new NullPointerDereferenceNarrowChecker(), SINK, SOURCE,
                "use-after-free",
                new TacOperand.TacVar("p", 0, null, 0),
                List.of(), null, null, List.of());
        assertTrue(checker.reverseValidatePath(p, (TacFunction) null),
                "a path of another detector must be kept");
    }

    // ─────────────────── the taint rule ───────────────────

    /**
     * The taint refinement walks back from the sink call and drops the
     * path when no taint source reaches the sink argument.  A formal
     * parameter is such a case: the engine auto-taints it ("the caller
     * may have handed over something dirty"), but the reverse walk
     * finds no source behind it.
     */
    @Test
    void theTaintRuleDropsAPathWithoutAReachableSource() {
        String source = ""
                + "extern int system(const char *cmd);\n"
                + "void taint_param(const char *c) {\n"
                + "    system(c);\n"
                + "}\n";
        TacProgram prog = new TacBuilder().build(TacDemo.parse(source));
        TacFunction fn = null;
        TacInstruction.Call sinkCall = null;
        for (TacFunction f : prog.functions()) {
            if (!"taint_param".equals(f.name())) continue;
            fn = f;
            for (TacBasicBlock b : f.blocks()) {
                for (TacInstruction ins : b.instructions()) {
                    if (ins instanceof TacInstruction.Call c
                            && c.function() != null
                            && c.function().toString().contains("system")) {
                        sinkCall = c;
                    }
                }
            }
        }
        assertNotNull(fn, "the function is missing from the TAC");
        assertNotNull(sinkCall, "the sink call is missing from the TAC");
        TacOperand arg = sinkCall.arguments().isEmpty()
                ? null : sinkCall.arguments().get(0);
        TacOperand.TacVar argVar = (arg instanceof TacOperand.TacVar tv)
                ? tv : null;

        // The control: the built-in taint rule drops the path, so the
        // refinement really does fire on this path.
        TaintChecker built = new TaintChecker();
        assertFalse(built.reverseValidatePath(
                        path(built, argVar, fn, sinkCall), fn),
                "the built-in taint rule drops a path without a source");

        Checker misra = taintRule();
        assertFalse(misra.reverseValidatePath(
                        path(misra, argVar, fn, sinkCall), fn),
                "the MISRA undefined-behaviour rule must take part in "
                        + "the taint refinement, not skip it");
    }

    /** A path whose sink is the call, tracked on the argument. */
    private static SuspiciousPath path(Checker checker,
                                       TacOperand.TacVar arg,
                                       TacFunction fn,
                                       TacInstruction.Call sinkCall) {
        List<PathLocation> locations = List.of(new PathLocation(
                fn, sinkCall, arg, PathLocation.Kind.SINK, "sink"));
        return new SuspiciousPath(checker, SINK, SOURCE, "taint", arg,
                List.of(), null, null, locations);
    }
}
