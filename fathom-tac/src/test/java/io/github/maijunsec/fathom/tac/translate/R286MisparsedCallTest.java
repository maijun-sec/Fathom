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
package io.github.maijunsec.fathom.tac.translate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R286: a call the C++ grammar read as a declaration.
 *
 * <p>In C++ a statement like {@code printf(data);} is ambiguous: if
 * {@code printf} names a type it declares an unnamed variable of that
 * type, if it names a function it calls it - and the standard resolves
 * the ambiguity in favour of the declaration, the "most vexing parse".
 * The parser does the same whenever it cannot see that the name is a
 * function, and then the statement arrives here as a declaration whose
 * "type" is the callee's name and whose declarator is the argument
 * list. The call is simply gone.</p>
 *
 * <p>That is how the Juliet CWE-134 "83" flow variant loses its sink:
 * the destructor of the class sinks the format string with a
 * single-argument {@code printf}, and the single argument is what makes
 * the parser read the statement as a declaration.</p>
 *
 * <p>What is pinned here:</p>
 * <ul>
 *   <li>the call comes back - the sink is in the IR again;</li>
 *   <li>a real declaration of a type stays a declaration - the recovery
 *       never turns a declaration into a call;</li>
 *   <li>a name that resolves to nothing cannot be a type, so the statement
 *       is read as a call - and a program that says that is not valid C++
 *       in the first place;</li>
 *   <li>a statement with no arguments is not doubled - the parser already
 *       read it as a call, and the recovery adds nothing.</li>
 * </ul>
 */
class R286MisparsedCallTest {

    /**
     * The shape the corpus uses: the class is declared in a header the
     * parser never sees (the runner has no include paths), so the
     * out-of-line member definition is what the parser mis-reads.
     */
    private static final String UNKNOWN_CLASS_HEAD =
            "#include \"cls.h\"\n"
            + "namespace N {\n"
            + "C::C(char * d) { data = d; }\n"
            + "C::~C() { printf(data); }\n"
            + "}\n";

    /** The same statement where the class IS visible - nothing to recover. */
    private static final String KNOWN_CLASS =
            "namespace N {\n"
            + "class C {\n"
            + "public:\n"
            + "    C(char * d);\n"
            + "    ~C();\n"
            + "private:\n"
            + "    char * data;\n"
            + "};\n"
            + "C::C(char * d) { data = d; }\n"
            + "C::~C() { printf(data); }\n"
            + "}\n";

    @Test
    @DisplayName("a call the grammar read as a declaration comes back")
    void misparsedCallIsRecovered() {
        TacProgram prog = build(UNKNOWN_CLASS_HEAD);
        List<TacInstruction.Call> calls = callsNamed(prog, "printf");
        assertEquals(1, calls.size(),
                "the recovered printf call should be in the IR; calls: "
                        + names(prog));
        assertEquals(1, calls.get(0).arguments().size(),
                "the recovered call carries the one argument it had");
    }

    @Test
    @DisplayName("the recovered call passes the argument the statement named")
    void recoveredCallKeepsItsArgument() {
        TacProgram prog = build(UNKNOWN_CLASS_HEAD);
        List<TacInstruction.Call> calls = callsNamed(prog, "printf");
        assertEquals(1, calls.size());
        TacOperand arg = calls.get(0).arguments().get(0);
        assertTrue(arg instanceof TacOperand.TacVar,
                "the argument should be a variable");
        assertEquals("data", ((TacOperand.TacVar) arg).name(),
                "the argument is the field the destructor reads");
    }

    @Test
    @DisplayName("a declaration of a type stays a declaration")
    void declarationOfATypeStaysADeclaration() {
        // `MyType (x);` really declares a variable of type MyType: the
        // name resolves to a type, so nothing is recovered.
        TacProgram prog = build(
                "namespace N {\n"
                + "class MyType { public: int v; };\n"
                + "void f() { MyType (x); }\n"
                + "}\n");
        assertTrue(callsNamed(prog, "MyType").isEmpty(),
                "a declaration must not become a call; calls: " + names(prog));
    }

    @Test
    @DisplayName("a statement with no arguments is not doubled by the recovery")
    void argumentLessStatementIsNotDoubled() {
        // In C++ `f();` declares a function - but only where `f` names a
        // type.  Where it does not, the parser reads a call, and the
        // recovery must not add a second one.
        TacProgram prog = build(
                "namespace N {\n"
                + "C::~C() { g(); }\n"
                + "}\n");
        assertEquals(1, callsNamed(prog, "g").size(),
                "the call should appear exactly once; calls: " + names(prog));
    }

    @Test
    @DisplayName("a name that resolves to nothing is read as a call")
    void unresolvedNameIsReadAsACall() {
        // `MyType (x);` declares a variable of type MyType only when
        // MyType names a type.  A name that resolves to nothing cannot
        // be one, so the statement was a call - and the program is not
        // valid C++ in the first place.
        TacProgram prog = build(
                "namespace N {\n"
                + "C::~C() { MyType (x); }\n"
                + "}\n");
        assertEquals(1, callsNamed(prog, "MyType").size(),
                "the unresolved name is read as a call; calls: " + names(prog));
    }

    @Test
    @DisplayName("a call with two arguments is not touched")
    void twoArgumentCallIsUntouched() {
        // The parser reads this one as a call on its own, so the
        // recovery has nothing to do - and it must not add a second call.
        TacProgram prog = build(
                "namespace N {\n"
                + "C::~C() { fprintf(stdout, data); }\n"
                + "}\n");
        assertEquals(1, callsNamed(prog, "fprintf").size(),
                "the two-argument call should appear exactly once; calls: "
                        + names(prog));
    }

    @Test
    @DisplayName("the class field key of the destructor is unchanged")
    void classFieldKeySurvives() {
        TacProgram prog = build(UNKNOWN_CLASS_HEAD);
        TacFunction dtor = null;
        for (TacFunction fn : prog.functions()) {
            if (fn.name().startsWith("~")) dtor = fn;
        }
        assertTrue(dtor != null, "the destructor should be in the IR");
        assertFalse(dtor.classFieldKeys().isEmpty(),
                "the destructor still knows the field it sinks");
    }

    // ------------------------------------------------------------ helpers

    private static TacProgram build(String source) {
        return new TacBuilder().build(TacDemo.parse(source));
    }

    /** Every call in the program whose callee carries {@code name}. */
    private static List<TacInstruction.Call> callsNamed(TacProgram prog, String name) {
        List<TacInstruction.Call> out = new ArrayList<>();
        for (TacFunction fn : prog.functions()) {
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (!(ins instanceof TacInstruction.Call call)) continue;
                    TacOperand callee = call.function();
                    String leaf = null;
                    if (callee instanceof TacOperand.TacConst c) {
                        leaf = String.valueOf(c.value());
                    } else if (callee instanceof TacOperand.TacVar v) {
                        leaf = v.name();
                    }
                    if (name.equals(leaf)) out.add(call);
                }
            }
        }
        return out;
    }

    /** A readable list of every callee in the program - for failure messages. */
    private static List<String> names(TacProgram prog) {
        List<String> out = new ArrayList<>();
        for (TacFunction fn : prog.functions()) {
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (!(ins instanceof TacInstruction.Call call)) continue;
                    TacOperand callee = call.function();
                    if (callee instanceof TacOperand.TacConst c) {
                        out.add(String.valueOf(c.value()));
                    } else if (callee instanceof TacOperand.TacVar v) {
                        out.add(v.name());
                    }
                }
            }
        }
        return out;
    }
}
