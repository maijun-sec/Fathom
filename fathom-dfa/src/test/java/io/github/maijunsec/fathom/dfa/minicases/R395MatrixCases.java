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

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPtrDereferenceChecker;

/**
 * R395: the capability matrix, eighty-first edition - the element of a
 * container the callee reads with a CALL.
 *
 * <p>R394 made the value inside a handed-over object visible: the caller
 * puts a null into a PLACE of the object, the callee reads that PLACE out
 * of its parameter, and the two halves have to name the same place.  That
 * works for an array and for a struct, because the callee reads them with
 * a load or with a member read.</p>
 *
 * <p>A standard-library container is a third thing.  Its elements live on
 * the heap, so the TAC shows no load at all: {@code v.back()} of a
 * {@code std::list} is a call through a member, and {@code v[2]} of a
 * {@code std::vector} is a pointer arithmetic step.  The callee's summary
 * knew the load and the member read and nothing else, so for the list the
 * summary was EMPTY - the callee's read of the container was invisible,
 * the caller had nothing to say, and the whole Juliet flow 73 was
 * silent.</p>
 *
 * <pre>
 *   void bad(void)         { char *d = 0;  list&lt;char *&gt; v;
 *                            v.push_back(d);  badSink(v); }
 *   void badSink(list&lt;char *&gt; v) { char *q = v.back();  use(q[0]); }
 * </pre>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r395-list-back} - the shape above: the caller puts a
 *       null into the list and the callee reads the last element.</li>
 *   <li>{@code c476-r395-list-last} - the element has to be the SAME one:
 *       the reporting half puts the null in LAST, the quiet half puts it
 *       first, so the value that reaches the sink is the one the final
 *       append carried.</li>
 *   <li>{@code c476-r395-vector-element} - the CONTROL: the same family
 *       read the other way - {@code v[2]}, which is a load.  That shape
 *       worked before the round, and the cell pins that the round does not
 *       change it.</li>
 * </ul>
 *
 * <p>Every reporting half carries TWO callers: one that puts the null into
 * the container and one that puts a good pointer there.  The count of the
 * reporting half therefore pins the good caller as well - a report on it
 * would make the count two.</p>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code with
 * one thing changed - the callee checks the value before it dereferences
 * it, or the null sits in another element.</p>
 */
public final class R395MatrixCases {

    /**
     * One shape of the round.
     *
     * @param id             the cell's name
     * @param reportFiles    the translation units of the reporting shape
     * @param reportCount    how many findings the reporting shape has
     * @param reportFunction the function the finding has to sit on
     * @param quietFiles     the translation units of the quiet shape
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String[][] reportFiles, int reportCount,
                        String reportFunction,
                        String[][] quietFiles, int quietCount) { }

    private R395MatrixCases() { }

    /** The function the cross-function cells' finding has to sit on. */
    private static final String FN = "r395_list_sink";

    /** The function the control cell's finding has to sit on. */
    private static final String VEC_FN = "r395_vector_sink";

    /** The declarations every list case shares. */
    private static final String LIST_HEAD =
            "extern void useChar(char c);\n"
            + "#include <list>\n"
            + "using namespace std;\n";

    /** The declarations every vector case shares. */
    private static final String VECTOR_HEAD =
            "extern void useChar(char c);\n"
            + "#include <vector>\n"
            + "using namespace std;\n";

    /**
     * A caller that puts values into a container and hands it over.
     *
     * @param head   the declarations the file shares
     * @param callee the name of the function it calls
     * @param name   the name of the caller
     * @param type   the container's type
     * @param values the values it puts in, in order
     */
    private static String caller(String head, String type, String callee,
                                 String name, String... values) {
        StringBuilder sb = new StringBuilder(head);
        sb.append("void ").append(callee).append("(").append(type)
          .append(" v);\n");
        sb.append("void ").append(name).append("(void)\n");
        sb.append("{\n");
        sb.append("    ").append(type).append(" v;\n");
        for (int i = 0; i < values.length; i++) {
            sb.append("    char *data").append(i).append(" = ")
              .append(values[i]).append(";\n");
            sb.append("    v.push_back(data").append(i).append(");\n");
        }
        sb.append("    ").append(callee).append("(v);\n");
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * The callee of the list shape: it reads the LAST element out of its
     * parameter with {@code back()}.
     *
     * @param name    the name of the callee
     * @param guarded whether the callee checks the value first
     */
    private static String listSink(String name, boolean guarded) {
        StringBuilder sb = new StringBuilder(LIST_HEAD);
        sb.append("void ").append(name).append("(list<char *> v)\n");
        sb.append("{\n");
        sb.append("    char *q = v.back();\n");
        if (guarded) {
            sb.append("    if (q != 0)\n");
            sb.append("    {\n");
            sb.append("        useChar(q[0]);\n");
            sb.append("    }\n");
        } else {
            sb.append("    useChar(q[0]);\n");
        }
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * The callee of the control shape: it reads one element out of its
     * parameter with a subscript, which the TAC lowers to a load.
     *
     * @param name    the name of the callee
     * @param index   the element the callee reads
     * @param guarded whether the callee checks the value first
     */
    private static String vectorSink(String name, int index, boolean guarded) {
        StringBuilder sb = new StringBuilder(VECTOR_HEAD);
        sb.append("void ").append(name).append("(vector<char *> v)\n");
        sb.append("{\n");
        sb.append("    char *q = v[").append(index).append("];\n");
        if (guarded) {
            sb.append("    if (q != 0)\n");
            sb.append("    {\n");
            sb.append("        useChar(q[0]);\n");
            sb.append("    }\n");
        } else {
            sb.append("    useChar(q[0]);\n");
        }
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape the round is about: the callee reads the last
        // element of a list with a CALL.
        out.add(new Cell("c476-r395-list-back",
                new String[][] {
                    { "r395_list_bad.cpp",
                            caller(LIST_HEAD, "list<char *>", FN, "r395_bad",
                                    "0") },
                    { "r395_list_ok.cpp",
                            caller(LIST_HEAD, "list<char *>", FN, "r395_ok",
                                    "\"Good\"") },
                    { "r395_list_sink.cpp", listSink(FN, false) },
                }, 1, FN,
                new String[][] {
                    { "r395_list_bad.cpp",
                            caller(LIST_HEAD, "list<char *>", FN, "r395_bad",
                                    "0") },
                    { "r395_list_ok.cpp",
                            caller(LIST_HEAD, "list<char *>", FN, "r395_ok",
                                    "\"Good\"") },
                    { "r395_list_sink.cpp", listSink(FN, true) },
                }, 0));

        // ── the element has to be the SAME one: the null sits in the
        // LAST element of the reporting half and in the FIRST one of the
        // quiet half, and `back()` reads the last.
        out.add(new Cell("c476-r395-list-last",
                new String[][] {
                    { "r395_list_last.cpp",
                            caller(LIST_HEAD, "list<char *>", FN, "r395_bad",
                                    "\"Good\"", "0") },
                    { "r395_list_sink.cpp", listSink(FN, false) },
                }, 1, FN,
                new String[][] {
                    { "r395_list_last.cpp",
                            caller(LIST_HEAD, "list<char *>", FN, "r395_bad",
                                    "0", "\"Good\"") },
                    { "r395_list_sink.cpp", listSink(FN, false) },
                }, 0));

        // ── the CONTROL: the same family read the other way - a
        // subscript, which the TAC lowers to a load.
        out.add(new Cell("c476-r395-vector-element",
                new String[][] {
                    { "r395_vector_bad.cpp",
                            caller(VECTOR_HEAD, "vector<char *>", VEC_FN,
                                    "r395_vec_bad", "\"Good\"", "\"Good\"",
                                    "0") },
                    { "r395_vector_sink.cpp", vectorSink(VEC_FN, 2, false) },
                }, 1, VEC_FN,
                new String[][] {
                    { "r395_vector_bad.cpp",
                            caller(VECTOR_HEAD, "vector<char *>", VEC_FN,
                                    "r395_vec_bad", "\"Good\"", "\"Good\"",
                                    "0") },
                    { "r395_vector_sink.cpp", vectorSink(VEC_FN, 2, true) },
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
                    "CWE-476", NullPtrDereferenceChecker.class)
                    .expect(c.reportCount())
                    .function(c.reportFunction());
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    "CWE-476", NullPtrDereferenceChecker.class)
                    .expect(c.quietCount());
            for (String[] f : c.quietFiles()) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }
}
