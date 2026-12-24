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

import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Diagnostic: try to parse one Juliet C++ testcase and dump
 * the exception. Used to extend CPP_HEADER.
 */
class JulietCppParseDiagTest {

    private static final Path JULIET_ROOT = Path.of(
            "D:\\work\\tools\\testcase",
            "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
            "C", "testcases");

    @Test
    void diagnoseCwe134() throws Exception {
        Path p = JULIET_ROOT.resolve(
                "CWE134_Uncontrolled_Format_String/s01/CWE134_Uncontrolled_Format_String__char_connect_socket_fprintf_01.c");
        String src = Files.readString(p);
        String wrapped = JulietSupport.withHeader(src, p.getFileName().toString());
        var prog = new TacBuilder().build(TacDemo.parse(wrapped));
        for (var fn : prog.functions()) {
            if (fn.name().contains("_bad")) {
                System.err.println("=== " + fn.name() + " (" + fn.blockCount() + " blocks) ===");
                int bi = 0;
                for (var b : fn.blocks()) {
                    System.err.println("--- block " + bi++ + " (" + b.label() + ") ---");
                    for (var ins : b.instructions()) {
                        System.err.println("  " + ins);
                    }
                }
            }
        }
    }
}
