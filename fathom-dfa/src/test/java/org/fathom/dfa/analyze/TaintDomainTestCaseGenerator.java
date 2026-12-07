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
package org.fathom.dfa.analyze;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * R89-6: supplementary test-case generator for cross-domain
 * and cross-TU taint scenarios.
 *
 * <p>The Juliet corpus covers a fixed set of source / sink
 * combinations the CWE authors picked, but the user's
 * feedback explicitly asked for additional coverage:
 * "如果当前的用例不够，可以主动生成一部分域敏感+跨TU的用例
 * 进行补充支持" (if the current cases are not enough,
 * actively generate some domain-sensitive + cross-TU
 * cases for supplementary support).</p>
 *
 * <p>The generator produces small, self-contained C source
 * snippets that exercise specific cross-domain and
 * cross-TU flows. Each generated case has:</p>
 * <ul>
 *   <li>a stable id ({@code R89-6-DS-01}, {@code R89-6-DM-01},
 *       {@code R89-6-DX-01}, etc.);</li>
 *   <li>a {@link DomainFlow} enum value describing the
 *       source-side domain, the sink-side domain, and
 *       whether the case is single-TU or cross-TU;</li>
 *   <li>the {@code bad()} / {@code goodG2B()} function
 *       bodies the engine analyses, with a Juliet-style
 *       {@code good()} entry point that just calls
 *       {@code goodG2B()};</li>
 *   <li>a {@code #include} prologue that declares the
 *       standard library functions used, so the
 *       generated C parses without any external
 *       headers (the Juliet test runner uses its own
 *       {@code std_testcase.h} prelude; the generator
 *       inlines a minimal stub).</li>
 * </ul>
 *
 * <p>The generator does NOT produce Juliet-compatible
 * {@code main()} harness code. The cases are
 * intentionally minimal so a unit test can dump them to
 * disk (or feed them directly to the TAC builder) and
 * check the engine's behaviour. The
 * {@code TaintDomainTestCaseGeneratorTest} class wires
 * the generator to the engine and asserts the
 * expected taint-domain assignments.</p>
 */
public final class TaintDomainTestCaseGenerator {

    /**
     * R89-6: a single taint-domain test case. The
     * {@code sourceCode} field is the C source text the
     * caller hands to the TAC builder; the
     * {@code sourceCodeA} / {@code sourceCodeB} fields
     * are populated for cross-TU cases (the engine
     * analyses both TUs in one run).
     */
    public static final class Case {
        public final String id;
        public final DomainFlow flow;
        public final String sourceCode;
        public final String sourceCodeA;
        public final String sourceCodeB;

        Case(String id, DomainFlow flow, String sourceCode) {
            this.id = id;
            this.flow = flow;
            this.sourceCode = sourceCode;
            this.sourceCodeA = null;
            this.sourceCodeB = null;
        }

        Case(String id, DomainFlow flow,
             String sourceCodeA, String sourceCodeB) {
            this.id = id;
            this.flow = flow;
            this.sourceCode = null;
            this.sourceCodeA = sourceCodeA;
            this.sourceCodeB = sourceCodeB;
        }

        @Override public String toString() {
            return id + " (" + flow + ")";
        }
    }

    /**
     * R89-6: the taxonomy of test cases the generator
     * produces. The first letter is the source domain
     * (S=string, N=numeric, P=pointer, U=unknown), the
     * second is the sink domain, and the suffix is
     * whether the case is single-TU or cross-TU.
     * {@code DS_*} = domain same (source and sink
     * share a domain), {@code DM_*} = domain mismatch
     * (the source domain and sink domain differ — the
     * interesting case for the strict mode), and
     * {@code DX_*} = domain cross-TU (the source lives
     * in one TU and the sink in another, with the call
     * chain crossing the TU boundary).
     */
    public enum DomainFlow {
        /** Source = string, sink = string. Baseline TP. */
        DS_STRING_STRING,
        /** Source = numeric, sink = numeric. Baseline TP. */
        DS_NUMERIC_NUMERIC,
        /** Source = string, sink = numeric. The user can
         *  decide: a string-derived number is suspicious
         *  (CWE-134 print of attacker-controlled digit
         *  string) but technically valid. The strict
         *  mode can keep this as TP by default. */
        DM_STRING_NUMERIC,
        /** Source = numeric, sink = string. The classic
         *  cross-domain FP: a numeric taint source
         *  (strtol of env var) flowing to system() is
         *  not a command injection. The strict mode
         *  suppresses this finding. */
        DM_NUMERIC_STRING,
        /** Cross-TU string source (TU A) to string sink
         *  (TU B). Baseline TP. The cross-TU lookup
         *  must resolve the call from bad() in B to
         *  the source() definition in A. */
        DX_STRING_STRING,
        /** Cross-TU numeric source (TU A) to string
         *  sink (TU B). Strict-mode FP. The source
         *  lives in a separate TU and the call chain
         *  crosses the boundary. */
        DX_NUMERIC_STRING
    }

    private final String prologue;

    /**
     * Build a generator with a default prologue (declares
     * {@code recv}, {@code system}, {@code strtol}, etc.
     * as plain C functions so the generated C parses
     * without a network / POSIX header).
     */
    public TaintDomainTestCaseGenerator() {
        this(DEFAULT_PROLOGUE);
    }

    /**
     * Build a generator with a custom prologue. The
     * prologue is prepended to every generated case so
     * the resulting source is self-contained.
     */
    public TaintDomainTestCaseGenerator(String prologue) {
        this.prologue = prologue;
    }

    /**
     * Generate every case the generator knows how to
     * build. The order is stable so unit tests can
     * assert on the {@link Case#id} sequence.
     */
    public List<Case> generateAll() {
        return List.of(
                sameDomainStringToString(),
                sameDomainNumericToNumeric(),
                crossDomainStringToNumeric(),
                crossDomainNumericToString(),
                crossTUStringToString(),
                crossTUNumericToString()
        );
    }

    /**
     * Same-domain baseline case: {@code recv()} puts a
     * string into a buffer, the buffer is then passed
     * to {@code system()}. Source domain = STRING, sink
     * domain = STRING, expected engine behaviour: TP.
     */
    public Case sameDomainStringToString() {
        String src = prologue
                + "static void bad() {\n"
                + "    char data[100] = {0};\n"
                + "    recv(0, data, sizeof(data), 0);\n"
                + "    system(data);\n"
                + "}\n"
                + "static void goodG2B() {\n"
                + "    char data[100] = \"constant\";\n"
                + "    system(data);\n"
                + "}\n"
                + "void good() { goodG2B(); }\n";
        return new Case("R89-6-DS-SS-01",
                DomainFlow.DS_STRING_STRING, src);
    }

    /**
     * Same-domain baseline case: {@code strtol()} turns
     * a string env-var read into a numeric value, the
     * value is then passed to {@code printf("%d", ...)}.
     * Source domain = NUMERIC, sink domain = NUMERIC,
     * expected engine behaviour: TP (the format string
     * is a literal, so CWE-134 doesn't fire — this case
     * pins the "no FP when the format is literal" path).
     */
    public Case sameDomainNumericToNumeric() {
        String src = prologue
                + "static void bad() {\n"
                + "    char buf[100] = {0};\n"
                + "    recv(0, buf, sizeof(buf), 0);\n"
                + "    int n = strtol(buf, 0, 10);\n"
                + "    printf(\"%d\\n\", n);\n"
                + "}\n"
                + "static void goodG2B() {\n"
                + "    int n = 42;\n"
                + "    printf(\"%d\\n\", n);\n"
                + "}\n"
                + "void good() { goodG2B(); }\n";
        return new Case("R89-6-DS-NN-01",
                DomainFlow.DS_NUMERIC_NUMERIC, src);
    }

    /**
     * Cross-domain case: a string source (recv) flows
     * through a numeric conversion (strtol) into a
     * numeric sink (printf %d). The TaintChecker with
     * strict mode can keep the finding (the converted
     * value is still attacker-controlled), but the
     * domain is MIXED at the printf call site, which
     * the strict mode can flag as "cross-domain
     * merge — investigate".
     */
    public Case crossDomainStringToNumeric() {
        String src = prologue
                + "static void bad() {\n"
                + "    char buf[100] = {0};\n"
                + "    recv(0, buf, sizeof(buf), 0);\n"
                + "    int n = strtol(buf, 0, 10);\n"
                + "    printf(\"%d\\n\", n);\n"
                + "}\n"
                + "static void goodG2B() {\n"
                + "    int n = 42;\n"
                + "    printf(\"%d\\n\", n);\n"
                + "}\n"
                + "void good() { goodG2B(); }\n";
        // Same body as DS-NN-01: the cross-domain merge
        // happens at the printf call site when the
        // strict mode reads the taint domain of `n`.
        return new Case("R89-6-DM-SN-01",
                DomainFlow.DM_STRING_NUMERIC, src);
    }

    /**
     * Cross-domain case: a numeric source (strtol of an
     * env var) flows through a numeric-to-string
     * conversion (snprintf %d) into a string sink
     * (system). The TaintChecker with strict mode
     * should suppress the finding at the system() call
     * site because the taint is numeric, not a command
     * string. The R88A-1 default check (no strict mode)
     * fires a TP; the strict mode turns it into a no-op.
     */
    public Case crossDomainNumericToString() {
        String src = prologue
                + "static void bad() {\n"
                + "    char buf[100] = {0};\n"
                + "    char cmd[100] = {0};\n"
                + "    int n = strtol(getenv(\"INPUT\"), 0, 10);\n"
                + "    snprintf(cmd, sizeof(cmd), \"%d\", n);\n"
                + "    system(cmd);\n"
                + "}\n"
                + "static void goodG2B() {\n"
                + "    char cmd[100] = \"ls\";\n"
                + "    system(cmd);\n"
                + "}\n"
                + "void good() { goodG2B(); }\n";
        return new Case("R89-6-DM-NS-01",
                DomainFlow.DM_NUMERIC_STRING, src);
    }

    /**
     * Cross-TU same-domain case: a string source lives
     * in TU A (a utility file that reads from a socket
     * and returns the buffer), a string sink lives in TU
     * B (the bad() function that calls system()). The
     * cross-TU call graph must connect bad()'s call to
     * the source() definition across the TU boundary.
     */
    public Case crossTUStringToString() {
        String a = prologue
                + "char* source() {\n"
                + "    static char buf[100];\n"
                + "    recv(0, buf, sizeof(buf), 0);\n"
                + "    return buf;\n"
                + "}\n";
        String b = prologue
                + "extern char* source();\n"
                + "void bad() {\n"
                + "    system(source());\n"
                + "}\n"
                + "static void goodG2B() {\n"
                + "    system(\"constant\");\n"
                + "}\n"
                + "void good() { goodG2B(); }\n";
        return new Case("R89-6-DX-SS-01",
                DomainFlow.DX_STRING_STRING, a, b);
    }

    /**
     * Cross-TU cross-domain case: a numeric source lives
     * in TU A (env var -> strtol), the value crosses the
     * TU boundary, and the sink in TU B (snprintf +
     * system) expects a string. The strict mode should
     * suppress the system() finding; the R88A-1 default
     * fires a TP. Pairs with the R89-5 mangled-name
     * lookup: the cross-TU call must still resolve
     * correctly even though the source's return type is
     * numeric and the sink's parameter type is
     * {@code char *}.
     */
    public Case crossTUNumericToString() {
        String a = prologue
                + "int source() {\n"
                + "    return strtol(getenv(\"INPUT\"), 0, 10);\n"
                + "}\n";
        String b = prologue
                + "extern int source();\n"
                + "static void format_and_exec(int n) {\n"
                + "    char cmd[100];\n"
                + "    snprintf(cmd, sizeof(cmd), \"%d\", n);\n"
                + "    system(cmd);\n"
                + "}\n"
                + "void bad() {\n"
                + "    format_and_exec(source());\n"
                + "}\n"
                + "static void goodG2B() {\n"
                + "    system(\"constant\");\n"
                + "}\n"
                + "void good() { goodG2B(); }\n";
        return new Case("R89-6-DX-NS-01",
                DomainFlow.DX_NUMERIC_STRING, a, b);
    }

    /**
     * Map from case id to case, for tests / reporting.
     */
    public Map<String, Case> generateMap() {
        Map<String, Case> m = new LinkedHashMap<>();
        for (Case c : generateAll()) {
            m.put(c.id, c);
        }
        return m;
    }

    /**
     * Default prologue. Declares the standard library
     * functions the generator uses as plain C
     * prototypes so the generated source is
     * self-contained (no network / POSIX / stdio
     * headers required). The prototypes match the
     * shapes the TAC builder lowers; {@code recv} is
     * declared with 4 parameters matching the BSD
     * sockets API, {@code strtol} with 3, etc.
     */
    public static final String DEFAULT_PROLOGUE =
            "extern int recv(int, void*, unsigned long, int);\n"
          + "extern int system(const char*);\n"
          + "extern int printf(const char*, ...);\n"
          + "extern int snprintf(char*, unsigned long, const char*, ...);\n"
          + "extern long strtol(const char*, char**, int);\n"
          + "extern char* getenv(const char*);\n";
}
