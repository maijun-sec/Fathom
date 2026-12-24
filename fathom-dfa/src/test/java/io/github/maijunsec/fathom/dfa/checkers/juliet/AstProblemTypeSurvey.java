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

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.preprocess.MacroAugmentedParser;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/** R112: survey the Juliet corpus for AST problem
 *  types. Mirrors what the Juliet test runner sees
 *  (uses JulietSupport.withHeader for the
 *  std_testcase.h stub). The top-N kinds drive the
 *  R113+ AST-fix work (analogous to how R110 saw the
 *  SCNd64 pattern was the cause of the 309-TP gap). */
public class AstProblemTypeSurvey {

    private static final Path JULIET_ROOT = Path.of(
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master");

    private static final Pattern UNHANDLED_RE =
            Pattern.compile("unhandled statement: (\\S+)");

    @Test
    void survey() throws Exception {
        Map<String, int[]> byKind = new TreeMap<>();
        Map<String, int[]> byUnhandledStmt = new TreeMap<>();
        int[] total = {0};
        int[] filesWithProblems = {0};
        try (Stream<Path> files = Files.walk(JULIET_ROOT.resolve("C/testcases"))) {
            files.filter(p -> p.toString().endsWith(".c")
                        && (p.toString().contains("CWE190_")
                            || p.toString().contains("CWE191_")
                            || p.toString().contains("CWE369_")))
                 .limit(200)  // R112: quick sample
                 .forEach(p -> {
                try {
                    String src = Files.readString(p);
                    String srcForParse = JulietSupport.withHeader(
                            src, p.getFileName().toString());
                    var builder = MacroAugmentedParser.builder()
                            .withBuiltinDefaults()
                            .withObjectLikeFromSource(srcForParse)
                            .withFunctionLikeFromSource(srcForParse);
                    var tu = builder.build().parse(srcForParse);
                    TacProgram prog = new TacBuilder().build(tu);
                    int myProblems = 0;
                    for (var probs : prog.allFunctionProblems().values()) {
                        for (var prob : probs) {
                            String kind = prob.kind();
                            String msg = prob.message() == null ? "" : prob.message();
                            String key = kind + " | " + msg;
                            byKind.computeIfAbsent(key, k -> new int[1])[0]++;
                            total[0]++;
                            myProblems++;
                        }
                    }
                    for (var fn : prog.functions()) {
                        for (var block : fn.blocks()) {
                            for (var ins : block.instructions()) {
                                if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Comment c) {
                                    Matcher m = UNHANDLED_RE.matcher(c.text());
                                    if (m.find()) {
                                        String cls = m.group(1);
                                        byUnhandledStmt.computeIfAbsent(
                                                cls, k -> new int[1])[0]++;
                                    }
                                }
                            }
                        }
                    }
                    if (myProblems > 0) {
                        filesWithProblems[0]++;
                        System.out.println("PROBLEM_FILE: " + p + " ("
                                + myProblems + " problems)");
                    }
                } catch (Throwable t) {
                    // skip parse errors
                }
            });
        }
        System.out.println("===== AST Problem Survey (CWE-190/191/369) =====");
        System.out.println("Files with problems: " + filesWithProblems[0]);
        System.out.println("Total problems: " + total[0]);
        byKind.entrySet().stream()
              .sorted((a, b) -> Integer.compare(b.getValue()[0], a.getValue()[0]))
              .forEach(e -> System.out.printf("  %6d  %s%n",
                      e.getValue()[0], e.getKey()));
        System.out.println("===== Unhandled-statement distribution =====");
        byUnhandledStmt.entrySet().stream()
              .sorted((a, b) -> Integer.compare(b.getValue()[0], a.getValue()[0]))
              .forEach(e -> System.out.printf("  %6d  %s%n",
                      e.getValue()[0], e.getKey()));
    }
}
