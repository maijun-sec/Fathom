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
package io.github.maijunsec.fathom.dfa.minicases;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeChecker;

/**
 * R374: a member call names the METHOD, so the call graph reaches every
 * override that shares the name - but only one of them runs.
 *
 * <p>The shape is the Juliet CWE-415 flow 81 one: the caller frees the
 * block, and then hands it to a virtual method called through a
 * reference.  The double free is real when the override that runs also
 * frees the block, and there is none when it does not:</p>
 *
 * <pre>
 *   void badSink(char *data) const { free(data); }   // the release
 *   void bad() {
 *     char *data = (char *)malloc(100);
 *     free(data);                                   // the first release
 *     const Base &object = Bad();                   // the receiver's class
 *     object.action(data);                          // the second release
 *   }
 * </pre>
 *
 * <p>Before this round the call graph reached every override that
 * shares the method's name, so the engine read "this call releases the
 * argument" off the bad override - and then judged the GOOD side's
 * caller against it.  The good side's caller frees the block once and
 * its override frees nothing, and the engine called that a double
 * free, because the override it consulted was the other class's.</p>
 *
 * <p>The fix asks the receiver's class which override the call reaches
 * ({@code MemberDispatch.definitionsOf}).  When the class picks exactly
 * one override, that override is the one the call reaches; when it
 * picks several - the receiver may hold an object of several classes -
 * or none, the call keeps reaching every override, because the
 * analysis cannot tell which one runs.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c415-r374-virtual-method-reference} - the receiver is a
 *       reference to a temporary, so its class is the constructor's
 *       class;</li>
 *   <li>{@code c415-r374-virtual-method-pointer} - the receiver is a
 *       pointer, so its class is the allocation's type;</li>
 *   <li>{@code c415-r374-virtual-method-class-uncertain} - the receiver
 *       may hold an object of either class, so the call reaches both
 *       overrides and the round must not turn that into silence.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the one fact that decides the verdict changed - the override
 * that runs frees nothing.</p>
 */
public final class R374MatrixCases {

    private R374MatrixCases() { }

    /**
     * The cells of the round.
     *
     * @param id             the cell's name
     * @param reportFiles    the translation units of the reporting shape
     * @param reportCount    how many findings the reporting shape has
     * @param reportFunction the function a finding has to sit on
     * @param quietFiles     the translation units of the quiet shape
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String[][] reportFiles, int reportCount,
                        String reportFunction,
                        String[][] quietFiles, int quietCount) { }

    /** The declarations every unit shares. */
    private static final String DECL =
            "extern void free(void *p);\n"
            + "extern void *malloc(unsigned long size);\n";

    /** The base class and the three classes that derive from it. */
    private static final String CLASSES =
            "class r374_base {\n"
            + "public:\n"
            + "  virtual void action(char *data) const = 0;\n"
            + "};\n"
            + "class r374_bad : public r374_base {\n"
            + "public:\n"
            + "  void action(char *data) const;\n"
            + "};\n"
            + "class r374_goodg2b : public r374_base {\n"
            + "public:\n"
            + "  void action(char *data) const;\n"
            + "};\n"
            + "class r374_goodb2g : public r374_base {\n"
            + "public:\n"
            + "  void action(char *data) const;\n"
            + "};\n";

    /**
     * The override of a class.
     *
     * @param cls   the class the override belongs to
     * @param frees whether the override releases its parameter
     */
    private static String override(String cls, boolean frees) {
        return "void " + cls + "::action(char *data) const {\n"
                + (frees ? "  free(data);\n" : "  ;\n")
                + "}\n";
    }

    /**
     * The caller: it frees the block, and then hands it to the override.
     *
     * @param cls         the class of the receiver
     * @param callerFrees whether the caller releases the block itself
     * @param viaPointer  whether the receiver is a pointer
     */
    private static String caller(String cls, boolean callerFrees,
                                  boolean viaPointer) {
        String release = callerFrees ? "  free(data);\n" : "";
        String receiver = viaPointer
                ? "  r374_base *object = new " + cls + "();\n"
                : "  const r374_base &object = " + cls + "();\n";
        return "void " + cls + "_caller() {\n"
                + "  char *data = (char *)malloc(100);\n"
                + release
                + receiver
                + "  object->action(data);\n"
                + "}\n";
    }

    /**
     * The caller whose receiver may hold an object of either class.
     *
     * @param first  the class of the first branch
     * @param second the class of the second branch
     */
    private static String uncertainCaller(String first, String second) {
        return "void r374_uncertain_caller(int which) {\n"
                + "  char *data = (char *)malloc(100);\n"
                + "  free(data);\n"
                + "  r374_base *object = 0;\n"
                + "  if (which) {\n"
                + "    object = new " + first + "();\n"
                + "  } else {\n"
                + "    object = new " + second + "();\n"
                + "  }\n"
                + "  object->action(data);\n"
                + "}\n";
    }

    /**
     * The three units of a shape: the bad side, the good side that frees
     * in its override, and the good side that frees in its caller.
     *
     * <p>The bad side frees in the caller AND in the override, so the
     * block is released twice.  The good side frees in exactly one of
     * the two, so the block is released once - and which of the two it
     * is decides whether the override that runs releases the
     * argument.</p>
     *
     * @param badFrees     whether the bad override releases
     * @param goodg2bFrees whether the good override releases
     * @param goodb2gFrees whether the calm override releases
     */
    private static String[][] units(boolean badFrees, boolean goodg2bFrees,
                                    boolean goodb2gFrees) {
        return new String[][] {
            { "r374bad.cpp", DECL + CLASSES
                + override("r374_bad", badFrees)
                + caller("r374_bad", true, false) },
            { "r374goodg2b.cpp", DECL + CLASSES
                + override("r374_goodg2b", goodg2bFrees)
                + caller("r374_goodg2b", false, false) },
            { "r374goodb2g.cpp", DECL + CLASSES
                + override("r374_goodb2g", goodb2gFrees)
                + caller("r374_goodb2g", true, false) },
        };
    }

    /** The same three units, but the receiver is a pointer. */
    private static String[][] pointerUnits(boolean badFrees, boolean goodg2bFrees,
                                           boolean goodb2gFrees) {
        return new String[][] {
            { "r374bad.cpp", DECL + CLASSES
                + override("r374_bad", badFrees)
                + caller("r374_bad", true, true) },
            { "r374goodg2b.cpp", DECL + CLASSES
                + override("r374_goodg2b", goodg2bFrees)
                + caller("r374_goodg2b", false, true) },
            { "r374goodb2g.cpp", DECL + CLASSES
                + override("r374_goodb2g", goodb2gFrees)
                + caller("r374_goodb2g", true, true) },
        };
    }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the receiver is a reference to a temporary ─────────────
        // The receiver's class is the constructor's class, so the call
        // reaches exactly one override.  The bad side frees twice; the
        // good sides free once each.
        out.add(new Cell("c415-r374-virtual-method-reference",
                units(true, true, false), 1, "r374_bad_caller",
                units(false, false, false), 0));

        // ── the receiver is a pointer ─────────────────────────────
        // The receiver's class is the allocation's type.
        out.add(new Cell("c415-r374-virtual-method-pointer",
                pointerUnits(true, true, false), 1, "r374_bad_caller",
                pointerUnits(false, false, false), 0));

        // ── the receiver's class is not certain ───────────────────
        // Two classes, so the call reaches both overrides - and the
        // round must not turn that into silence: the bad override is
        // one of them.
        out.add(new Cell("c415-r374-virtual-method-class-uncertain",
                new String[][] {
                    { "r374bad.cpp", DECL + CLASSES
                        + override("r374_bad", true)
                        + override("r374_goodg2b", true)
                        + uncertainCaller("r374_bad", "r374_goodg2b") },
                    { "r374goodb2g.cpp", DECL + CLASSES
                        + override("r374_goodb2g", false)
                        + uncertainCaller("r374_goodb2g", "r374_goodb2g") },
                }, 1, "r374_uncertain_caller",
                new String[][] {
                    { "r374calm.cpp", DECL + CLASSES
                        + override("r374_bad", false)
                        + override("r374_goodg2b", false)
                        + uncertainCaller("r374_bad", "r374_goodg2b") },
                }, 0));

        return out;
    }

    /**
     * The cells of the round, as mini cases.
     */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    "CWE-415", DoubleFreeChecker.class)
                    .expect(c.reportCount())
                    .message("FreeSink reached Freed")
                    .function(c.reportFunction());
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    "CWE-415", DoubleFreeChecker.class)
                    .expect(c.quietCount());
            for (String[] f : c.quietFiles()) {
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
                    "CWE-415", DoubleFreeChecker.class)
                    .expect(0);
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    "CWE-415", DoubleFreeChecker.class)
                    .expect(0);
            for (String[] f : c.quietFiles()) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }
}
