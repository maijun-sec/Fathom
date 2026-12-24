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
package io.github.maijunsec.fathom.style.checks;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.style.RuleTestSupport;
import io.github.maijunsec.fathom.style.StyleChecker;

/**
 * End-to-end tests for the seven AST-only "flow" rules
 * that were moved from {@code MisraCpp2023FlowRuleSet}
 * to {@code MisraCpp2023StyleRuleSet}.
 *
 * <p>Each test loads the matching test case file from
 * {@code fathom-rules/docs/misra-cpp-2023/testcases/},
 * runs the semantic checker on the parsed translation
 * unit, and asserts the expected number of findings.</p>
 *
 * <p>The seven rules tested here:</p>
 *
 * <ul>
 *   <li>0.1.1  — {@link UnnecessaryLocalWriteChecker}</li>
 *   <li>4.6.1  — {@link DataRaceChecker}</li>
 *   <li>8.2.10 — {@link NoRecursionChecker}</li>
 *   <li>9.6.5  — {@link MissingReturnChecker}</li>
 *   <li>25.5.3 — {@link CtimePointerReuseChecker}</li>
 *   <li>28.6.3 — {@link MovedFromStateChecker}</li>
 *   <li>30.0.2 — {@link FstreamPositioningChecker}</li>
 * </ul>
 */
class NewAstRulesTest {

    private static final Path TESTCASES_DIR = Paths.get(
            "D:", "work", "workspace", "idea", "engine", "Fathom",
            "fathom-rules", "docs", "misra-cpp-2023", "testcases");

    private static String readTestCase(String name) {
        Path p = TESTCASES_DIR.resolve(name);
        try {
            return Files.readString(p);
        } catch (IOException e) {
            throw new RuntimeException("failed to read " + p, e);
        }
    }

    private static List<Finding> run(StyleChecker c, String src) {
        // The AST rules run on the module's own parser, which does not expand
        // the macros of the source: the test measures the same thing the
        // corpus run measures.
        IASTTranslationUnit tu = RuleTestSupport.parse(src);
        FindingReporter rep = new FindingReporter();
        c.check(tu, rep);
        return rep.findings();
    }

    // ───────────────────── 0.1.1  UnnecessaryLocalWriteChecker ─────────────────────

    @Test
    @DisplayName("0.1.1 flags value overwritten before any use")
    void unnecessaryLocalWrite_flags() {
        String src = readTestCase("0.1.1.cpp");
        List<Finding> f = run(new UnnecessaryLocalWriteChecker(), src);
        // The test case has:
        //   f() — 1 non-compliant
        //   g() — 2 non-compliant
        //   h() — 0 non-compliant
        // The "use(y);" global function is a single external
        // declaration, not a function definition. The checker
        // only walks function bodies, so use() itself is not
        // counted.
        assertEquals(3, f.size(),
                "expected 3 findings (1 in f, 2 in g), got "
                        + f.size() + " :: " + messages(f));
    }

    @Test
    @DisplayName("0.1.1 silent on compliant program")
    void unnecessaryLocalWrite_silent() {
        String src = """
                void use(int);
                void good(int a) {
                    int z = a;
                    use(z);
                    z = a + 1;
                    use(z);
                }
                """;
        assertTrue(run(new UnnecessaryLocalWriteChecker(), src).isEmpty());
    }

    // ───────────────────── 4.6.1  DataRaceChecker ─────────────────────

    @Test
    @DisplayName("4.6.1 flags non-synchronised access to a shared variable")
    void dataRace_flags() {
        String src = readTestCase("4.6.1.cpp");
        List<Finding> f = run(new DataRaceChecker(), src);
        // The test case has 2 non-compliant functions
        // (increment_race, increment_race2) and 2 compliant
        // (increment_safe, increment_locked). The rule reports one
        // finding per write that is not synchronised:
        //   - increment_race: ++shared_counter
        //   - increment_race2: shared_counter = v
        // increment_safe only reads the variable, and increment_locked
        // writes it while it holds the lock, so neither is reported.
        assertEquals(2, f.size(),
                "expected 2 findings, got " + f.size()
                        + " :: " + messages(f));
    }

    @Test
    @DisplayName("4.6.1 silent when access is inside lock()/unlock()")
    void dataRace_silentOnLock() {
        String src = """
                extern void lock();
                extern void unlock();
                int shared_counter;
                void good(void) {
                    lock();
                    ++shared_counter;
                    unlock();
                }
                """;
        assertTrue(run(new DataRaceChecker(), src).isEmpty());
    }

    // ───────────────────── 8.2.10  NoRecursionChecker ─────────────────────

    @Test
    @DisplayName("8.2.10 flags direct and indirect recursion")
    void noRecursion_flags() {
        String src = readTestCase("8.2.10.cpp");
        List<Finding> f = run(new NoRecursionChecker(), src);
        // fact_bad (direct), b/a (mutual indirect). The
        // forward declaration `int32_t a(int32_t);` is
        // not a definition, so a() defined later IS
        // counted, b() defined later IS counted, and
        // fact_good is fine.
        assertTrue(f.size() >= 2,
                "expected at least 2 findings (fact_bad + a/b "
                        + "cycle), got " + f.size() + " :: "
                        + messages(f));
    }

    @Test
    @DisplayName("8.2.10 silent on iterative function")
    void noRecursion_silent() {
        String src = """
                #include <cstdint>
                int32_t fact_good(int32_t n) {
                    int32_t r = 1;
                    for (int32_t i = 2; i <= n; ++i) r *= i;
                    return r;
                }
                """;
        assertTrue(run(new NoRecursionChecker(), src).isEmpty());
    }

    // ───────────────────── 9.6.5  MissingReturnChecker ─────────────────────

    @Test
    @DisplayName("9.6.5 flags function missing return on some path")
    void missingReturn_flags() {
        String src = readTestCase("9.6.5.cpp");
        List<Finding> f = run(new MissingReturnChecker(), src);
        // abs_bad has only an if-branch, no else. abs_good
        // has both branches and returns on both.
        assertEquals(1, f.size(),
                "expected 1 finding (abs_bad), got " + f.size()
                        + " :: " + messages(f));
    }

    @Test
    @DisplayName("9.6.5 silent when all paths return")
    void missingReturn_silent() {
        String src = """
                #include <cstdint>
                int32_t abs_good(int32_t x) {
                    if (x < 0) return -x;
                    return x;
                }
                """;
        assertTrue(run(new MissingReturnChecker(), src).isEmpty());
    }

    @Test
    @DisplayName("9.6.5 silent for void function")
    void missingReturn_voidSilent() {
        String src = """
                void noop(int x) {
                    if (x < 0) {
                        return;
                    }
                }
                """;
        assertTrue(run(new MissingReturnChecker(), src).isEmpty());
    }

    // ───────────────────── 25.5.3  CtimePointerReuseChecker ─────────────────────

    @Test
    @DisplayName("25.5.3 flags use of static-buffer pointer after a subsequent call")
    void ctimePointerReuse_flags() {
        String src = readTestCase("25.5.3.cpp");
        List<Finding> f = run(new CtimePointerReuseChecker(), src);
        // The test case reads p1 after the second ctime
        // call invalidates it. There's exactly one such
        // read site: `(void)p1;`.
        assertEquals(1, f.size(),
                "expected 1 finding, got " + f.size() + " :: "
                        + messages(f));
    }

    @Test
    @DisplayName("25.5.3 silent when no subsequent call invalidates the pointer")
    void ctimePointerReuse_silent() {
        String src = """
                #include <ctime>
                #include <cstdint>
                void good() {
                    std::time_t t = std::time(nullptr);
                    char* p1 = std::ctime(&t);
                    (void)p1;
                }
                """;
        assertTrue(run(new CtimePointerReuseChecker(), src).isEmpty());
    }

    // ───────────────────── 28.6.3  MovedFromStateChecker ─────────────────────

    @Test
    @DisplayName("28.6.3 flags use of object after std::move")
    void movedFromState_flags() {
        String src = readTestCase("28.6.3.cpp");
        List<Finding> f = run(new MovedFromStateChecker(), src);
        // bad() casts the length of s as an rvalue to force
        // std::move (the test author hand-codes the move
        // via static_cast<int32_t&&>). The subsequent
        // `(void)s;` is the only use of s after the move.
        assertEquals(1, f.size(),
                "expected 1 finding (use after move), got "
                        + f.size() + " :: " + messages(f));
    }

    @Test
    @DisplayName("28.6.3 silent when std::move is not used")
    void movedFromState_silent() {
        String src = """
                #include <string>
                int good() {
                    std::string s = "hello";
                    int n = s.length() > 0 ? 1 : 0;
                    (void)s;
                    return n;
                }
                """;
        assertTrue(run(new MovedFromStateChecker(), src).isEmpty());
    }

    // ───────────────────── 30.0.2  FstreamPositioningChecker ─────────────────────

    @Test
    @DisplayName("30.0.2 flags read after write without positioning")
    void fstreamPositioning_flags() {
        String src = readTestCase("30.0.2.cpp");
        List<Finding> f = run(new FstreamPositioningChecker(), src);
        // bad() writes then reads without seekg. good()
        // has a seekg between the two. We expect exactly
        // 1 finding (the read in bad()).
        assertEquals(1, f.size(),
                "expected 1 finding (read after write without "
                        + "seekg), got " + f.size() + " :: "
                        + messages(f));
    }

    @Test
    @DisplayName("30.0.2 silent when seekg separates read and write")
    void fstreamPositioning_silent() {
        String src = """
                #include <fstream>
                #include <string>
                void good() {
                    std::fstream f{"hello.txt"};
                    f << "Hello\\n";
                    f.seekg(0);
                    std::string s;
                    std::getline(f, s);
                }
                """;
        assertTrue(run(new FstreamPositioningChecker(), src).isEmpty());
    }

    // ───────────────────── sanity ─────────────────────

    @Test
    @DisplayName("all 7 new checkers are constructable and have a rule id")
    void allSevenConstructable() {
        StyleChecker[] all = new StyleChecker[] {
                new UnnecessaryLocalWriteChecker(),
                new DataRaceChecker(),
                new NoRecursionChecker(),
                new MissingReturnChecker(),
                new CtimePointerReuseChecker(),
                new MovedFromStateChecker(),
                new FstreamPositioningChecker(),
        };
        for (StyleChecker c : all) {
            assertNotNull(c.ruleId());
            assertNotNull(c.ruleName());
            assertTrue(c.ruleId().matches("[a-z][a-z0-9-]+"),
                    "semantic id should be kebab-case: "
                            + c.ruleId());
        }
    }

    // ───────────────────── helpers ─────────────────────

    private static String messages(List<Finding> f) {
        StringBuilder sb = new StringBuilder();
        for (Finding x : f) {
            sb.append("[").append(x.ruleId()).append(": ")
                    .append(x.message()).append("] ");
        }
        return sb.toString().trim();
    }
}
