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
package io.github.maijunsec.fathom.dfa.checkers.juliet;

import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * R5.E.1: Driver that runs the {@code NullPtrDereferenceChecker} +
 * {@code OutOfBoundsChecker} against the Juliet Test Suite v1.3
 * CWE476 directory.
 *
 * <p>Pre-R5.E this driver was standalone (~517 lines) with its own
 * {@code countFile} that did exact-match attribution, bypassing the
 * R5.D cross-product fix in {@link AbstractJulietTestRunner#expandFamilyNames}.
 * Migration to the base class inherits that fix and should lift
 * CWE-476 Recall from 0.9% to 10-30% purely via attribution.</p>
 *
 * <p>For each test file:</p>
 * <ul>
 *   <li>TP: {@code CWE476_..._NN_bad()} has ≥1 finding</li>
 *   <li>FP: {@code CWE476_..._NN_good*()} has ≥1 finding</li>
 *   <li>FN: {@code bad()} has 0 findings</li>
 *   <li>TN: {@code good*()} have 0 findings</li>
 * </ul>
 */
class JulietTestRunner extends AbstractJulietTestRunner {

    /** Root of the Juliet CWE476 directory. Used by the diagnostic
     *  {@code @Test} methods below (dumpIrForBinaryIf etc.) — the
     *  main {@code runJulietCwe()} inherited from the base class
     *  computes its own path via {@link #julietRoot()}. */
    private static final Path JULIET_ROOT = Path.of(
            "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
            "C", "testcases", "CWE476_NULL_Pointer_Dereference");

    /** Header directory so TacDemo's parser can find std_testcase.h. */
    private static final Path JULIET_SUPPORT = Path.of(
            "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
            "C", "testcasesupport");

    @Override
    protected String cweSlug() {
        return "CWE476_NULL_Pointer_Dereference";
    }

    @Override
    protected Pattern funcNameRegex() {
        // Kept for API compatibility — AbstractJulietTestRunner's
        // runOne/runFamily use a hardcoded `(CWE\d+_\w+?)_(\d+)...`
        // regex that handles CWE476 names correctly (verified for
        // `CWE476_NULL_Pointer_Dereference__int_22b_badSink` etc.).
        return Pattern.compile(
                "(CWE476_NULL_Pointer_Dereference__[A-Za-z0-9_]+?)_(bad|good\\w*)\\(");
    }

    @Override
    protected CheckerRegistry registry() {
        return DefaultCheckerRegistry.all();
    }

    @Override
    protected List<String> includePaths() {
        return List.of(JULIET_SUPPORT.toString());
    }

    // ──────────────────────── diagnostic @Test methods ────────────────────────
    //
    // These pre-date R5.E and are kept verbatim because they aid
    // debugging specific FN cases the team is still chasing.

    @Test
    void dumpIrForBinaryIf() throws IOException {
        // Diagnostic: show the IR for the binary_if_01 case
        // to debug why the null deref is not detected.
        Path root = JULIET_ROOT;
        for (String variant : new String[]{"01", "16", "17", "18"}) {
            Path file = root.resolve(
                    "CWE476_NULL_Pointer_Dereference__binary_if_" + variant + ".c");
            if (!Files.isRegularFile(file)) continue;
            String src = Files.readString(file);
            var prog = new TacBuilder().build(TacDemo.parse(src));
            System.out.println("---- binary_if_" + variant + " ----");
            for (TacFunction fn : prog.functions()) {
                System.out.println("=== " + fn.name() + " ===");
                for (var blk : fn.blocks()) {
                    System.out.println("BLOCK " + blk.label()
                            + " preds=" + blk.predecessors()
                            + " succs=" + blk.successors());
                    for (TacInstruction ins : blk.instructions()) {
                        System.out.println("  "
                                + ins.getClass().getSimpleName() + ": " + ins);
                    }
                }
            }
        }
    }

    @Test
    void dumpIrForChar21() throws IOException {
        // Diagnostic for the remaining single-TU / cross-TU
        // null_deref families whose FN root cause is a static
        // global (`badStatic` in CWE-21) gating a sink's
        // if-branch. We need to see whether the dereference
        // lives inside the then-block or in the entry block.
        Path root = JULIET_ROOT;
        for (String variant : new String[]{"21", "41", "22"}) {
            Path file = root.resolve(
                    "CWE476_NULL_Pointer_Dereference__char_" + variant + ".c");
            if (!Files.isRegularFile(file)) continue;
            String src = Files.readString(file);
            var prog = new TacBuilder().build(TacDemo.parse(src));
            System.out.println("---- char_" + variant + " ----");
            for (TacFunction fn : prog.functions()) {
                System.out.println("=== " + fn.name() + " ===");
                for (var blk : fn.blocks()) {
                    System.out.println("BLOCK " + blk.label()
                            + " preds=" + blk.predecessors()
                            + " succs=" + blk.successors());
                    for (TacInstruction ins : blk.instructions()) {
                        System.out.println("  "
                                + ins.getClass().getSimpleName() + ": " + ins);
                    }
                }
            }
        }
    }

    @Test
    void dumpIrForOutstandingFn() throws IOException {
        // Diagnostic for the remaining Juliet FN that are
        // not solved by the cross-file / cross-function work:
        // - null_check_after_deref_17/18 (goto)
        // - struct_17/18 (while/for)
        // - struct_44/45 (control flow)
        // - long_44/45 (control flow)
        Path root = JULIET_ROOT;
        String[] variants = new String[]{
                "null_check_after_deref_17", "null_check_after_deref_18",
                "struct_17", "struct_18",
                "struct_44", "struct_45",
                "long_44", "long_45"
        };
        for (String v : variants) {
            for (String ext : new String[]{".c", ".cpp"}) {
                Path file = root.resolve(
                        "CWE476_NULL_Pointer_Dereference__" + v + ext);
                if (!Files.isRegularFile(file)) continue;
                String src = Files.readString(file);
                var prog = new TacBuilder().build(TacDemo.parse(src));
                System.out.println("---- " + v + " ----");
                for (TacFunction fn : prog.functions()) {
                    System.out.println("=== " + fn.name() + " ===");
                    for (var blk : fn.blocks()) {
                        System.out.println("BLOCK " + blk.label()
                                + " preds=" + blk.predecessors()
                                + " succs=" + blk.successors());
for (TacInstruction ins : blk.instructions()) {
                            System.out.println("  "
                                    + ins.getClass().getSimpleName() + ": " + ins);
                        }
                    }
                }
                break;
            }
        }
    }

}