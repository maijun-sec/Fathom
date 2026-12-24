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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.minicases;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;

/**
 * R314: the shapes the R313 matrix left as gaps.
 *
 * <p>R313 measured the second edition of the capability matrix and wrote
 * down four gaps and two false positives.  This file holds the shapes
 * that close them, and the shapes that keep the closures honest - a
 * change that makes a checker fire is only a gain when the finding lands
 * on the defect and the neighbouring shapes stay silent.</p>
 *
 * <p>Every cell is a pair: the shape that has to produce a finding, and
 * the shape next to it that must not.  The second half is the half that
 * matters, because a checker that fires on everything passes the first
 * half.</p>
 */
public final class R314MatrixCases {

    /**
     * One shape of the round.
     *
     * @param id             the cell's name
     * @param rule           the rule the cell belongs to
     * @param checker        the checker that has to judge the shape
     * @param reportFiles    the translation units of the reporting shape
     * @param reportFunction the function the finding has to sit on, or
     *                       null when the function does not matter
     * @param quietFiles     the translation units of the quiet shape
     * @param reportCount    how many findings the reporting shape has
     * @param quietCount     how many findings the quiet shape has
     * @param reportVerdict  the verdict of the reporting shape, or null
     *                       to derive it from the count
     * @param quietVerdict   the verdict of the quiet shape, or null to
     *                       derive it from the count
     */
    private record Cell(String id, String rule, Class<? extends Checker> checker,
                        String[] reportFiles, String reportFunction,
                        String[] quietFiles,
                        int reportCount, int quietCount,
                        MiniCase.Verdict reportVerdict, MiniCase.Verdict quietVerdict) { }

    private R314MatrixCases() { }

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // =====================================================
        // CWE-119: the length of a copy is a size_t
        // =====================================================

        // A negative length is not a negative number of bytes.  C
        // converts it to the unsigned type the parameter has, and the
        // result is a huge one - so the copy asks for nearly the whole
        // address space and runs off the end of the buffer.
        //
        // The TAC does not carry the parameter's type, so the
        // conversion is invisible in the IR; the checker has to know
        // that the length of a copy is a count.
        out.add(cell("c119-r314-negative-length", "CWE-119",
                OutOfBoundsChecker.class,
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r314_neg_len(void) {\n"
                + "  char payload[16];\n"
                + "  int length = -2;\n"
                + "  memcpy(payload, \"0123456789abcdef\", length);\n"
                + "}\n"),
                "r314_neg_len",
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r314_neg_len(void) {\n"
                + "  char payload[16];\n"
                + "  int length = 2;\n"
                + "  memcpy(payload, \"0123456789abcdef\", length);\n"
                + "}\n"),
                1, 0, null, null));

        // The same length, two callers: one of them is negative and one
        // is not, so the verdict has to be made per call site.
        out.add(cell("c119-r314-negative-length-domain", "CWE-119",
                OutOfBoundsChecker.class,
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r314_neg_len_bad(void) {\n"
                + "  char payload[16];\n"
                + "  int length = -2;\n"
                + "  memcpy(payload, \"0123456789abcdef\", length);\n"
                + "}\n"
                + "void r314_neg_len_good(void) {\n"
                + "  char payload[16];\n"
                + "  int length = 2;\n"
                + "  memcpy(payload, \"0123456789abcdef\", length);\n"
                + "}\n"),
                "r314_neg_len_bad",
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r314_neg_len_bad(void) {\n"
                + "  char payload[16];\n"
                + "  int length = 2;\n"
                + "  memcpy(payload, \"0123456789abcdef\", length);\n"
                + "}\n"
                + "void r314_neg_len_good(void) {\n"
                + "  char payload[16];\n"
                + "  int length = 2;\n"
                + "  memcpy(payload, \"0123456789abcdef\", length);\n"
                + "}\n"),
                1, 0, null, null));

        // The same chain, but the wrap-around happens at translation
        // time: `0u - 1u` is 4294967295, and the front end has to fold
        // it into that value.  Folded as a signed number it comes out
        // as -1, and a length of -1 is not a length.
        out.add(cell("c119-r314-unsigned-fold-length", "CWE-119",
                OutOfBoundsChecker.class,
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r314_fold_len(void) {\n"
                + "  char payload[16];\n"
                + "  unsigned int length = 0u - 1u;\n"
                + "  memcpy(payload, \"0123456789abcdef\", length);\n"
                + "}\n"),
                "r314_fold_len",
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r314_fold_len(void) {\n"
                + "  char payload[16];\n"
                + "  unsigned int length = 8u;\n"
                + "  memcpy(payload, \"0123456789abcdef\", length);\n"
                + "}\n"),
                1, 0, null, null));

        // =====================================================
        // CWE-415: one object, one release state
        // =====================================================

        // A file-scope object with INTERNAL linkage is one object per
        // translation unit, so the same name in two units is two
        // objects and two releases of them are not a double free.
        // The key that says so is the scope key - the one the taint
        // side uses - and not the name.
        out.add(cell("c415-r314-static-global-not-shared", "CWE-415",
                DoubleFreeChecker.class,
                unit("a.c",
                "extern void free(void *pointer);\n"
                + "extern void *r314_block_a(void);\n"
                + "void r314_df_static_a(void) {\n"
                + "  free(r314_block_a());\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "static void *r314_block_b;\n"
                + "extern void *malloc(unsigned long n);\n"
                + "void r314_df_static_b(void) {\n"
                + "  r314_block_b = malloc(64);\n"
                + "  free(r314_block_b);\n"
                + "}\n"),
                null,
                unit("a.c",
                "extern void free(void *pointer);\n"
                + "extern void *r314_block_a(void);\n"
                + "void r314_df_static_a(void) {\n"
                + "  r314_block_a();\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "static void *r314_block_b;\n"
                + "extern void *malloc(unsigned long n);\n"
                + "void r314_df_static_b(void) {\n"
                + "  r314_block_b = malloc(64);\n"
                + "  free(r314_block_b);\n"
                + "}\n"),
                0, 0, MiniCase.Verdict.AS_EXPECTED, null));

        // The two releases of one object, in two functions of ONE unit:
        // the release state of a file-scope object is program-wide, so
        // this is the same defect as the one across two units.
        out.add(cell("c415-r314-global-two-functions", "CWE-415",
                DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "void *r314_shared_block;\n"
                + "void r314_df_first(void) {\n"
                + "  r314_shared_block = malloc(64);\n"
                + "  free(r314_shared_block);\n"
                + "}\n"
                + "void r314_df_second(void) {\n"
                + "  free(r314_shared_block);\n"
                + "}\n"),
                null,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "void *r314_shared_block;\n"
                + "void r314_df_first(void) {\n"
                + "  r314_shared_block = malloc(64);\n"
                + "  free(r314_shared_block);\n"
                + "}\n"
                + "void r314_df_second(void) {\n"
                + "  r314_shared_block = 0;\n"
                + "}\n"),
                1, 0, null, null));

        // The releases of one object sit in two branches that can never
        // both run - the same shape as the R313 cell, but with the
        // release behind a helper, so the branch lives in the caller's
        // body and the release in the callee's.
        out.add(cell("c415-r314-exclusive-branches-helper", "CWE-415",
                DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "extern int r314_flag(void);\n"
                + "void r314_df_exclusive_helper(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  if (r314_flag()) {\n"
                + "    free(block);\n"
                + "  } else {\n"
                + "    free(block);\n"
                + "  }\n"
                + "}\n"),
                null,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "extern int r314_flag(void);\n"
                + "void r314_df_exclusive_helper(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  if (r314_flag()) {\n"
                + "    free(block);\n"
                + "  }\n"
                + "}\n"),
                0, 0, MiniCase.Verdict.AS_EXPECTED, null));

        // The helper releases through the caller's pointer and the
        // caller releases the same object again: the release reaches
        // one level below the parameter, so the summary has to know
        // that the caller handed over the ADDRESS of its own variable.
        out.add(cell("c415-r314-points-to-helper", "CWE-415",
                DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "extern void r314_release(void **holder);\n"
                + "void r314_df_points_to_helper(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  r314_release(&block);\n"
                + "  free(block);\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "void r314_release(void **holder) {\n"
                + "  free(*holder);\n"
                + "}\n"),
                "r314_df_points_to_helper",
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "extern void r314_release(void **holder);\n"
                + "void r314_df_points_to_helper(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  r314_release(&block);\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "void r314_release(void **holder) {\n"
                + "  free(*holder);\n"
                + "}\n"),
                1, 0, null, null));

        return out;
    }

    /** The measured cases of the round. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    c.rule(), c.checker())
                    .expect(c.reportCount())
                    .verdict(c.reportVerdict() == null
                            ? derivedVerdict(c.reportCount(), true) : c.reportVerdict());
            if (c.reportFunction() != null) {
                report.function(c.reportFunction());
            }
            for (String[] f : filesOf(c.reportFiles())) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(c.quietCount())
                    .verdict(c.quietVerdict() == null
                            ? derivedVerdict(c.quietCount(), false) : c.quietVerdict());
            for (String[] f : filesOf(c.quietFiles())) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }

    /**
     * Every cell, with the count it would have to have set to zero.
     *
     * <p>The measurement probe runs these and prints what the engine
     * actually produces, so the numbers in {@link #all()} are measured
     * rather than guessed.</p>
     */
    public static List<MiniCase> probeCases() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    c.rule(), c.checker())
                    .expect(0);
            for (String[] f : filesOf(c.reportFiles())) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(0);
            for (String[] f : filesOf(c.quietFiles())) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }

    /**
     * The verdict a count implies when the cell does not say.
     */
    private static MiniCase.Verdict derivedVerdict(int count, boolean reporting) {
        if (reporting) {
            return count == 0 ? MiniCase.Verdict.KNOWN_GAP : MiniCase.Verdict.AS_EXPECTED;
        }
        return count > 0 ? MiniCase.Verdict.KNOWN_FALSE_POSITIVE : MiniCase.Verdict.AS_EXPECTED;
    }

    /** One cell of the round. */
    private static Cell cell(String id, String rule, Class<? extends Checker> checker,
                             String[] reportFiles, String reportFunction,
                             String[] quietFiles,
                             int reportCount, int quietCount,
                             MiniCase.Verdict reportVerdict, MiniCase.Verdict quietVerdict) {
        return new Cell(id, rule, checker, reportFiles, reportFunction, quietFiles,
                reportCount, quietCount, reportVerdict, quietVerdict);
    }

    /**
     * The files of a case: the name and the source of each, in pairs.
     */
    private static String[] unit(String... parts) {
        return parts;
    }

    /** Splits the flat list into the name/source pairs the builder takes. */
    private static String[][] filesOf(String[] flat) {
        String[][] out = new String[flat.length / 2][];
        for (int i = 0; i < out.length; i++) {
            out[i] = new String[] {flat[2 * i], flat[2 * i + 1]};
        }
        return out;
    }
}
