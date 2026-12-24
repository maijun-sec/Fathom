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
package io.github.maijunsec.fathom.tac;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * Lightweight test helper: wraps a snippet in a function so the parser
 * accepts it, then builds the TAC IR.
 */
public final class TacTestSupport {

    private TacTestSupport() {}

    /** Parse a C/C++ snippet and lower it to TAC. */
    public static TacProgram build(String snippet) {
        IASTTranslationUnit tu = TacDemo.parse("void __test() {\n  "
                + snippet.replace("\n", "\n  ") + "\n}\n");
        return new TacBuilder().build(tu);
    }

    /** Parse an entire C/C++ program (possibly with multiple functions). */
    public static TacProgram buildProgram(String program) {
        IASTTranslationUnit tu = TacDemo.parse(program);
        return new TacBuilder().build(tu);
    }

    /** Build a TAC program and return the first function. */
    public static TacFunction buildFunction(String snippet) {
        TacProgram prog = build(snippet);
        return prog.functions().isEmpty() ? null : prog.functions().get(0);
    }
}