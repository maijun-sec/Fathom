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
package io.github.maijunsec.fathom.tac.ir;

import java.util.Locale;

/**
 * The source language a TAC program was built from.
 *
 * <h3>Why C and C++ are two languages here</h3>
 *
 * <p>C++ is a superset of C <em>in the grammar</em>, but a program that
 * compiles as C++ is not a C program, and the difference is not academic.
 * The same construct means different things in the two languages, and a
 * checker that does not know which one it is looking at produces findings
 * that are wrong in one of them:</p>
 *
 * <table>
 *   <caption>The same text, two languages</caption>
 *   <tr><th>construct</th><th>in C</th><th>in C++</th></tr>
 *   <tr><td>{@code T * p;}</td>
 *       <td>a pointer to {@code T}</td>
 *       <td>a <b>pointer</b> to {@code T} as well &mdash; but in a
 *           declaration {@code int *p;} names {@code p}, while
 *           {@code int * p();} declares a <b>function</b> returning
 *           {@code int*}</td></tr>
 *   <tr><td>{@code struct S { int x; };}</td>
 *       <td>a plain aggregate</td>
 *       <td>the same aggregate, but a <b>class</b> may also carry
 *           member functions, a vtable, base classes and access
 *           control</td></tr>
 *   <tr><td>{@code malloc(p)}</td>
 *       <td>the only way to get memory</td>
 *       <td>also valid, but the language offers {@code new}, which
 *           calls a constructor &mdash; and the constructor's body is
 *           code the analysis has to see</td></tr>
 *   <tr><td>{@code throw;}</td>
 *       <td>not a keyword</td>
 *       <td>unwinds the stack; the catch handler is reachable code</td></tr>
 *   <tr><td>{@code (int)x;}</td>
 *       <td>a cast</td>
 *       <td>a cast <em>or</em> a functional-style conversion, and the
 *           two may resolve to an <b>overload</b></td></tr>
 * </table>
 *
 * <p>So the language is not a label on the program; it decides how the
 * program is read.  The IR records it, and everything downstream that
 * has to tell the two apart (the checkers, the call graph, the
 * type mapper) asks the IR.</p>
 *
 * <h3>Where the answer comes from</h3>
 *
 * <p>Three sources decide, and they are consulted in this order:</p>
 * <ol>
 *   <li>the <b>forced language</b> &mdash; the compiler was told
 *       explicitly ({@code -x c++}, MSVC's {@code /TP}).  This wins
 *       over everything else, because it is the compiler's own
 *       statement about the translation unit.</li>
 *   <li>the <b>driver</b> &mdash; {@code clang} compiles C,
 *       {@code clang++} compiles C++.  The driver decides the ABI, so
 *       it is the compiler's own statement too.</li>
 *   <li>the <b>file name</b> &mdash; the last resort.</li>
 * </ol>
 */
public enum SourceLanguage {

    /** The C language. */
    C("c"),

    /** The C++ language. */
    CPP("c++");

    private final String id;

    SourceLanguage(String id) {
        this.id = id;
    }

    /** The short identifier used in the AST and in the wire format. */
    public String id() {
        return id;
    }

    /** True for C++. */
    public boolean isCpp() {
        return this == CPP;
    }

    /** True for C. */
    public boolean isC() {
        return this == C;
    }

    /**
     * The language of a source file, from its name.
     *
     * <p>The extension decides, because that is what the compiler uses
     * when nothing else says otherwise.  The list is the set the
     * compilers themselves recognise; {@code .C} is the uppercase
     * spelling that means C++ on a case-sensitive filesystem, which is
     * why it is listed separately from {@code .c}.</p>
     */
    public static SourceLanguage fromFileName(String file) {
        if (file == null) {
            return C;
        }
        String name = file.toLowerCase(Locale.ROOT);
        // The uppercase ".C" means C++ on a case-sensitive filesystem,
        // so the lowercase comparison has to be done on a copy while
        // the original spelling is what the check is made against.
        if (file.endsWith(".C") || file.endsWith(".cpp") || file.endsWith(".cc")
                || file.endsWith(".cxx") || file.endsWith(".c++")
                || file.endsWith(".cp") || file.endsWith(".cppm")
                || file.endsWith(".ixx") || file.endsWith(".mm")) {
            return CPP;
        }
        if (name.endsWith(".c") || name.endsWith(".h")) {
            return C;
        }
        return C;
    }

    /**
     * The language a compiler driver compiles.
     *
     * <p>{@code clang++} (and every name that starts with it) compiles
     * C++; {@code clang} compiles C.  The C++ driver is a different
     * program: it links the C++ runtime, so it changes the ABI of
     * what it produces &mdash; which is why the distinction has to
     * survive the translation from the build's compiler to clang's
     * driver.</p>
     *
     * <p>MSVC's {@code cl} compiles C by default and C++ when it is
     * told to, so it answers {@link #C} here and the forced-language
     * option overrides it.</p>
     *
     * @param driver the driver name or path; {@code null} yields
     *               {@code null}
     * @return the language, or {@code null} when the driver does not
     *         decide &mdash; {@code clang-cl} compiles both, and an
     *         unknown driver says nothing
     */
    public static SourceLanguage fromDriver(String driver) {
        if (driver == null || driver.isBlank()) {
            return null;
        }
        String base = driver;
        int slash = Math.max(base.lastIndexOf('/'), base.lastIndexOf('\\'));
        if (slash >= 0) {
            base = base.substring(slash + 1);
        }
        if (base.endsWith(".exe")) {
            base = base.substring(0, base.length() - 4);
        }
        String lower = base.toLowerCase(Locale.ROOT);
        // "clang-cl" compiles C and C++ alike, so it decides nothing.
        // It has to be recognised before the "clang" test, because its
        // name starts with "clang".
        if (lower.equals("clang-cl")) {
            return null;
        }
        if (lower.equals("clang++") || lower.startsWith("clang++-")
                || lower.equals("g++") || lower.startsWith("g++-")
                || lower.equals("c++")) {
            return CPP;
        }
        if (lower.equals("clang") || lower.startsWith("clang-")
                || lower.equals("gcc") || lower.startsWith("gcc-")
                || lower.equals("cc") || lower.equals("c")
                || lower.equals("cl") || lower.equals("cl.exe")) {
            return C;
        }
        return null;
    }

    /**
     * The language a forced-language option names ({@code -x c},
     * {@code -x c++}, {@code c-header}, ...).
     *
     * @param xValue the value of a {@code -x} option, without the
     *               option itself
     */
    public static SourceLanguage fromForcedLanguage(String xValue) {
        if (xValue == null) {
            return C;
        }
        String v = xValue.trim().toLowerCase(Locale.ROOT);
        if (v.equals("c++") || v.equals("c++-header") || v.equals("cpp")
                || v.equals("cxx") || v.equals("objective-c++")) {
            return CPP;
        }
        return C;
    }

    /**
     * The language named by the wire-format identifier.
     *
     * @param id {@code "c"} or {@code "c++"}
     */
    public static SourceLanguage fromId(String id) {
        if (id != null && id.trim().equalsIgnoreCase("c++")) {
            return CPP;
        }
        return C;
    }
}
