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

import io.github.maijunsec.fathom.dfa.checkers.memory.FreeNonHeapChecker;

/**
 * R299: a member call reaches one override, not every method of that name.
 *
 * <p>A C++ member call names the <em>method</em>, not the class it runs
 * on.  Two classes that derive from the same base define the same method
 * name, so a view that matches a call site by the method's name alone
 * hands the caller's pointer to <em>both</em> overrides - and the good
 * class's method is then judged against the bad class's pointer.</p>
 *
 * <p>The receiver says which object the call is made on, and the program
 * says which class that object is: a temporary bound to a reference is
 * built by a constructor call, and a constructor is named after its
 * class.  So the call reaches exactly the override of that class.</p>
 *
 * <p>Each class lives in its own translation unit, the way the Juliet
 * families are laid out: the IR keys a function by its leaf name unless
 * the translator recorded the class it is defined in, and two methods of
 * the same name in one unit would be one function.</p>
 *
 * <p>What these cases pin down:</p>
 *
 * <ul>
 *   <li><b>cross-procedure</b> - the allocation and the release sit in
 *       different functions, and the third case puts the class in
 *       another translation unit as well;</li>
 *   <li><b>domain sensitivity</b> - two callers of the same method, one
 *       that hands over a stack buffer and one that hands over a heap
 *       pointer: each reaches its own override, and the good caller's
 *       override is not judged against the bad caller's buffer;</li>
 *   <li><b>points-to</b> - the receiver is a pointer to an object the
 *       program allocated, and the class of that object is what the call
 *       follows.</li>
 * </ul>
 */
public final class R299MemberDispatchCases {

    private R299MemberDispatchCases() {}

    /** The fragment every finding of these cases carries. */
    private static final String MSG = "free() called on";

    /** The base class and the two classes that derive from it. */
    private static final String DECLARATIONS =
            "class r299_base {\n"
            + "public:\n"
            + "  virtual void action(char *data) const = 0;\n"
            + "};\n"
            + "class r299_bad : public r299_base {\n"
            + "public:\n"
            + "  void action(char *data) const;\n"
            + "};\n"
            + "class r299_good : public r299_base {\n"
            + "public:\n"
            + "  void action(char *data) const;\n"
            + "};\n";

    /** The bad class's override, in its own translation unit. */
    private static final String BAD_UNIT =
            "extern void free(void *p);\n"
            + DECLARATIONS
            + "void r299_bad::action(char *data) const { free(data); }\n";

    /** The good class's override, in its own translation unit. */
    private static final String GOOD_UNIT =
            "extern void free(void *p);\n"
            + "extern void *malloc(unsigned long size);\n"
            + DECLARATIONS
            + "void r299_good::action(char *data) const { free(data); }\n";

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // -- A: two callers of the same method, one with a stack buffer
        //    and one with a heap pointer.  The bad caller's override is
        //    the one the stack buffer reaches; the good caller's
        //    override must not be judged against it.
        out.add(MiniCase.builder(
                        "c762-r299-member-dispatch-two-callers-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .memberCallName()
                .expect(1)
                .message(MSG)
                .file("r299bad.cpp",
                        BAD_UNIT
                        + "void r299_badPath() {\n"
                        + "  char buffer[100];\n"
                        + "  char *data = buffer;\n"
                        + "  const r299_base &object = r299_bad();\n"
                        + "  object.action(data);\n"
                        + "}\n")
                .file("r299good.cpp",
                        GOOD_UNIT
                        + "void r299_goodPath() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  const r299_base &object = r299_good();\n"
                        + "  object.action(data);\n"
                        + "}\n")
                .build());

        // -- B: the receiver is a POINTER to an object the program
        //    allocated.  The class of that object is what the call
        //    follows.
        out.add(MiniCase.builder(
                        "c762-r299-member-dispatch-pointer-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .memberCallName()
                .expect(1)
                .message(MSG)
                .file("r299bad.cpp",
                        BAD_UNIT
                        + "void r299_badPath() {\n"
                        + "  r299_bad *object = new r299_bad();\n"
                        + "  char buffer[100];\n"
                        + "  char *data = buffer;\n"
                        + "  object->action(data);\n"
                        + "}\n")
                .file("r299good.cpp",
                        GOOD_UNIT
                        + "void r299_goodPath() {\n"
                        + "  r299_good *object = new r299_good();\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  object->action(data);\n"
                        + "}\n")
                .build());

        // -- C: the class that releases the pointer lives in another
        //    translation unit than the caller.
        out.add(MiniCase.builder(
                        "c762-r299-member-dispatch-cross-file-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .memberCallName()
                .expect(1)
                .message(MSG)
                .file("r299caller.cpp",
                        "extern void free(void *p);\n"
                        + DECLARATIONS
                        + "void r299_badPath() {\n"
                        + "  char buffer[100];\n"
                        + "  char *data = buffer;\n"
                        + "  const r299_base &object = r299_bad();\n"
                        + "  object.action(data);\n"
                        + "}\n")
                .file("r299bad.cpp", BAD_UNIT)
                .file("r299good.cpp",
                        GOOD_UNIT
                        + "void r299_goodPath() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  const r299_base &object = r299_good();\n"
                        + "  object.action(data);\n"
                        + "}\n")
                .build());

        // -- D: the receiver is a PARAMETER, so the program does not say
        //    which class the object is.  The call then reaches every
        //    override the static type allows - the finding must not be
        //    lost because the class is unknown.
        out.add(MiniCase.builder(
                        "c762-r299-member-dispatch-unknown-receiver-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .memberCallName()
                .expect(1)
                .message(MSG)
                .file("r299.cpp",
                        "extern void free(void *p);\n"
                        + "class r299_base {\n"
                        + "public:\n"
                        + "  virtual void action(char *data) const = 0;\n"
                        + "};\n"
                        + "class r299_bad : public r299_base {\n"
                        + "public:\n"
                        + "  void action(char *data) const;\n"
                        + "};\n"
                        + "void r299_bad::action(char *data) const { free(data); }\n"
                        + "void r299_caller(r299_base &object) {\n"
                        + "  char buffer[100];\n"
                        + "  char *data = buffer;\n"
                        + "  object.action(data);\n"
                        + "}\n")
                .build());

        // -- E: the good caller alone.  Nothing is wrong with a heap
        //    pointer that is released, so the case stays silent.
        out.add(MiniCase.builder(
                        "c762-r299-member-dispatch-good-path-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .memberCallName()
                .expect(0)
                .file("r299good.cpp",
                        GOOD_UNIT
                        + "void r299_goodPath() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  const r299_base &object = r299_good();\n"
                        + "  object.action(data);\n"
                        + "}\n")
                .build());

        // -- F: the derived class does not define the method - it
        //    inherits it.  The call reaches the definition in the base
        //    class, and the finding must not be lost.
        out.add(MiniCase.builder(
                        "c762-r299-member-dispatch-inherited-method-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .memberCallName()
                .expect(1)
                .message(MSG)
                .file("r299.cpp",
                        "extern void free(void *p);\n"
                        + "class r299_base {\n"
                        + "public:\n"
                        + "  virtual void action(char *data) const { free(data); }\n"
                        + "};\n"
                        + "class r299_bad : public r299_base {\n"
                        + "public:\n"
                        + "};\n"
                        + "void r299_badPath() {\n"
                        + "  char buffer[100];\n"
                        + "  char *data = buffer;\n"
                        + "  const r299_base &object = r299_bad();\n"
                        + "  object.action(data);\n"
                        + "}\n")
                .build());

        return out;
    }
}
