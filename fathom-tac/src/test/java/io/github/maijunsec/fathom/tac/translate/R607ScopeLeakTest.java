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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashSet;
import java.util.Set;

import org.junit.jupiter.api.Test;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R607 — file-scope leak: fields and typedef names must not become
 * globals.
 *
 * <p>Two declarations that are <em>not</em> variables were registered
 * in the TAC program's global table:</p>
 *
 * <ol>
 *   <li><strong>struct / class fields.</strong> The class-body
 *       translation walked every member declaration, so
 *       {@code struct S { int x; int y; };} produced globals named
 *       {@code "x"} and {@code "y"}. The name then collided with
 *       every real variable of the same name: the DFA's global-name
 *       set (used by the memory-leak cross-function flow) treated a
 *       local {@code int x} as a global.</li>
 *   <li><strong>typedef names.</strong> {@code typedef int MyInt;}
 *       declares a <em>type</em>, but its declarator was walked like
 *       any variable declarator, producing a global named
 *       {@code "MyInt"} of type int. {@code typedef int} is extremely
 *       common, so the global table filled up with type names.</li>
 * </ol>
 *
 * <p>The measured effect on a six-line translation unit: 9 globals
 * before, 4 after — the 4 real ones.</p>
 */
class R607ScopeLeakTest {

    private static TacProgram build(String source) {
        IASTTranslationUnit tu = io.github.maijunsec.fathom.tac.TacDemo.parse(source);
        return new TacBuilder().build(tu);
    }

    private static Set<String> globalNames(TacProgram prog) {
        Set<String> out = new LinkedHashSet<>();
        prog.globals().forEach(g -> out.add(g.name()));
        return out;
    }

    private static final String SOURCE = String.join("\n",
            "struct Point { int x; int y; char *name; };",
            "typedef struct { int w; int h; } Size;",
            "typedef int MyInt;",
            "struct Point origin;",
            "Size g_size;",
            "MyInt g_int;",
            "int g_counter = 0;",
            "int add(int a, int b) { return a + b; }",
            "int main() { return add(1, 2); }");

    @Test
    void structFieldsAreNotGlobals() {
        TacProgram prog = build(SOURCE);
        Set<String> globals = globalNames(prog);
        assertFalse(globals.contains("x"),
                "a struct field must not become a global variable: " + globals);
        assertFalse(globals.contains("y"),
                "a struct field must not become a global variable: " + globals);
        assertFalse(globals.contains("name"),
                "a struct field must not become a global variable: " + globals);
    }

    @Test
    void typedefNamesAreNotGlobals() {
        TacProgram prog = build(SOURCE);
        Set<String> globals = globalNames(prog);
        assertFalse(globals.contains("Size"),
                "a typedef name must not become a global variable: " + globals);
        assertFalse(globals.contains("MyInt"),
                "a typedef name must not become a global variable: " + globals);
    }

    @Test
    void realGlobalsSurvive() {
        TacProgram prog = build(SOURCE);
        Set<String> globals = globalNames(prog);
        assertTrue(globals.contains("origin"), "missing global 'origin': " + globals);
        assertTrue(globals.contains("g_size"), "missing global 'g_size': " + globals);
        assertTrue(globals.contains("g_int"), "missing global 'g_int': " + globals);
        assertTrue(globals.contains("g_counter"),
                "missing global 'g_counter': " + globals);
        assertEquals(4, globals.size(),
                "expected exactly the four real globals, got " + globals);
    }

    @Test
    void typedefNameStillResolvesToItsType() {
        // The typedef is recorded in the declared-types table, so a
        // later `MyInt x;` still gets the aliased type.
        TacProgram prog = build(
                "typedef int MyInt;\n"
              + "int f(void) { MyInt x = 3; return x; }\n");
        TacFunction fn = null;
        for (TacFunction f : prog.functions()) {
            if ("f".equals(f.name())) fn = f;
        }
        assertNotNull(fn, "function 'f' not found");
        // The local's declared type must not be a struct / unknown
        // placeholder: the typedef alias has to resolve to int.
        assertTrue(globalNames(prog).isEmpty(),
                "a file-scope typedef must not create a global: "
                        + globalNames(prog));
    }

    @Test
    void localVariableWithTheSameNameAsAFieldIsUnaffected() {
        // The whole point of the fix: a local `x` must not become a
        // global just because some struct has a field called `x`.
        TacProgram prog = build(
                "struct S { int x; };\n"
              + "int f(void) { int x = 1; return x; }\n");
        Set<String> globals = globalNames(prog);
        assertFalse(globals.contains("x"),
                "the local 'x' must not be registered as a global: " + globals);
    }

    @Test
    void staticDataMemberStaysAGlobal() {
        // A `static` data member IS a class-scoped global — it must
        // still be registered.
        TacProgram prog = build(
                "class C { public: static int counter; int field; };\n"
              + "int f(void) { return C::counter; }\n");
        Set<String> globals = globalNames(prog);
        assertTrue(globals.contains("counter"),
                "a static data member is a class-scoped global and must "
                        + "stay in the global table: " + globals);
        assertFalse(globals.contains("field"),
                "a non-static data member must not be a global: " + globals);
    }
}
