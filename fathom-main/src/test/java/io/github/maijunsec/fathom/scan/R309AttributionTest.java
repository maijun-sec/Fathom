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
package io.github.maijunsec.fathom.scan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * R309: a finding is filed under the rule that owns the detector that
 * found it.
 *
 * <h2>The gap</h2>
 *
 * <p>Two rules can cover one weakness - the detailed null-pointer rule
 * and the narrow whitelist rule both cover CWE-476 - and until this
 * round the report filed a finding under whichever of them the
 * weakness name happened to pick. The detailed detector's findings
 * were therefore filed under the <em>narrow</em> rule, and the detailed
 * rule never saw a finding at all.</p>
 *
 * <p>The same thing happens the other way round: one detector can
 * report under several ids. The production overflow checker reports
 * {@code IntegerOverflowOverflow} and {@code IntegerOverflowUnderflow}
 * - neither names the detector, neither names a rule, and neither
 * resolved to anything.</p>
 *
 * <p>And a user could not have a rule of their own over a built-in
 * detector at all: the scan built one registry entry per rule, so a
 * second rule over the same class was a duplicate checker id, and the
 * scan died.</p>
 *
 * <h2>What is pinned here</h2>
 *
 * <ol>
 *   <li><b>S1</b> - two rules over one weakness: each finding is
 *       filed under the rule that owns the detector that produced
 *       it.</li>
 *   <li><b>S2</b> - one detector, two finding-level ids: both
 *       resolve to the rule that owns the detector.</li>
 *   <li><b>S3</b> - a user-declared rule that claims a detector: the
 *       findings land on the user's rule, the built-in rule does not
 *       report them a second time, and the scan does not die.</li>
 *   <li><b>S4</b> - a standard's rule stands in for the built-in rule
 *       it replaces (a pin: it held before this round too).</li>
 * </ol>
 *
 * <p>The gate uses only the command line, so it compiles against the
 * runner before this change - where the first three fail.</p>
 */
class R309AttributionTest {

    // ─────────────────── the cases ───────────────────

    /**
     * S1: a null pointer that is dereferenced behind a guard that does
     * not hold, and a null pointer that travels into a helper.
     */
    private static final String SIBLINGS = ""
            + "#include <stdlib.h>\n"
            + "typedef struct { int id; int len; } Record;\n"
            + "extern void logLine(const char *msg);\n"
            + "extern Record *lookup(int key);\n"
            + "static int classify(Record *r) {\n"
            + "    if (r->len > 0) {\n"
            + "        return 1;\n"
            + "    }\n"
            + "    return 0;\n"
            + "}\n"
            + "void bad_direct(int key) {\n"
            + "    Record *r = NULL;\n"
            + "    if ((r != NULL) & (r->id == 5)) {\n"
            + "        logLine(\"id == 5\");\n"
            + "    }\n"
            + "}\n"
            + "void bad_via_helper(int key) {\n"
            + "    Record *r = lookup(key);\n"
            + "    int n = classify(r);\n"
            + "    logLine(n == 1 ? \"long\" : \"short\");\n"
            + "}\n"
            + "void good_guarded(int key) {\n"
            + "    Record *r = lookup(key);\n"
            + "    if (r != NULL) {\n"
            + "        int n = classify(r);\n"
            + "        logLine(n == 1 ? \"long\" : \"short\");\n"
            + "    }\n"
            + "}\n";

    /**
     * S1b: a buffer that is read after it was released, and a release
     * one hop away in a helper.
     */
    private static final String USE_AFTER_FREE = ""
            + "#include <stdlib.h>\n"
            + "extern void *malloc(unsigned long n);\n"
            + "extern void free(void *p);\n"
            + "extern void logLine(const char *msg);\n"
            + "void bad_use_after_free(void) {\n"
            + "    char *p = (char *)malloc(16);\n"
            + "    free(p);\n"
            + "    char c = *p;\n"
            + "    logLine(c == 0 ? \"zero\" : \"other\");\n"
            + "}\n"
            + "void bad_wrapper(void) {\n"
            + "    char *p = (char *)malloc(16);\n"
            + "    release(p);\n"
            + "}\n"
            + "static void release(char *p) {\n"
            + "    free(p);\n"
            + "}\n"
            + "void good_copy_then_free(void) {\n"
            + "    char *p = (char *)malloc(16);\n"
            + "    char first = p[0];\n"
            + "    free(p);\n"
            + "    logLine(first == 0 ? \"zero\" : \"other\");\n"
            + "}\n";

    /**
     * S2: one detector, two finding-level ids - an overflow and an
     * underflow, the two shapes the production checker names apart.
     */
    private static final String OVERFLOW = ""
            + "#include <stdlib.h>\n"
            + "extern void printIntLine(int v);\n"
            + "extern int readInt(void);\n"
            + "void overflow_case(void) {\n"
            + "    int a = 2147483647;\n"
            + "    int b = a + 1;\n"
            + "    printIntLine(b);\n"
            + "}\n"
            + "void underflow_case(void) {\n"
            + "    int a = -2147483648;\n"
            + "    int b = a - 1;\n"
            + "    printIntLine(b);\n"
            + "}\n"
            + "void overflow_from_input(void) {\n"
            + "    int a = readInt();\n"
            + "    int b = a + 1;\n"
            + "    printIntLine(b);\n"
            + "}\n"
            + "void good_case(void) {\n"
            + "    int a = 5;\n"
            + "    int b = a + 1;\n"
            + "    printIntLine(b);\n"
            + "}\n";

    /** S3: a user-declared rule that claims the production detector. */
    private static final String PROJECT_RULE =
            "rules:\n"
            + "  - id: \"7f3a1c58-9d24-4b60-8e71-2c5a0b6d9e13\"\n"
            + "    name: \"PROJECT_INTEGER_OVERFLOW\"\n"
            + "    class: \"io.github.maijunsec.fathom.dfa.checkers.integer"
            + ".IntegerOverflowProductionChecker\"\n"
            + "    description: \"The project's own integer overflow rule.\"\n"
            + "    severity: \"MEDIUM\"\n"
            + "    cwe: [\"cwe-190\", \"cwe-191\"]\n"
            + "    enabled: true\n"
            + "    checker_id: \"IntegerOverflowProduction\"\n";

    /** S4: a tainted flow and a use after free. */
    private static final String MISRA = ""
            + "#include <stdlib.h>\n"
            + "extern int system(char *command);\n"
            + "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern void *malloc(unsigned long n);\n"
            + "extern void free(void *p);\n"
            + "extern void logLine(const char *msg);\n"
            + "void tainted_flow(void) {\n"
            + "    char buf[64];\n"
            + "    read(0, buf, 64);\n"
            + "    system(buf);\n"
            + "}\n"
            + "void released_then_read(void) {\n"
            + "    char *p = (char *)malloc(10);\n"
            + "    free(p);\n"
            + "    char c = *p;\n"
            + "    logLine(c == 0 ? \"zero\" : \"other\");\n"
            + "}\n";

    // ─────────────────── S1: two rules over one weakness ───────────────────

    @Test
    void theDetailedNullDerefRuleOwnsTheDetailedFinding(@TempDir Path tmp)
            throws Exception {
        Map<String, List<String>> byRule = scan(tmp, "case.c", SIBLINGS);
        List<String> detailed = byRule.get("NULL_POINTER_DEREFERENCE");
        assertTrue(detailed != null && !detailed.isEmpty(),
                "R309: the detailed null-pointer detector must report, and "
                        + "its finding must be filed under the detailed "
                        + "rule; the report has: " + byRule);
        for (String message : detailed) {
            assertTrue(message.contains("reached"),
                    "R309: the detailed rule owns the path finding, got: "
                            + message);
        }
    }

    @Test
    void theNarrowNullDerefRuleKeepsItsOwnFinding(@TempDir Path tmp)
            throws Exception {
        Map<String, List<String>> byRule = scan(tmp, "case.c", SIBLINGS);
        List<String> narrow = byRule.get("NULL_POINTER_DEREFERENCE_NARROW");
        assertTrue(narrow != null && !narrow.isEmpty(),
                "R309: the narrow null-pointer detector must report under "
                        + "its own rule; the report has: " + byRule);
    }

    @Test
    void theDetailedUseAfterFreeRuleOwnsTheDetailedFinding(@TempDir Path tmp)
            throws Exception {
        Map<String, List<String>> byRule = scan(tmp, "case.c", USE_AFTER_FREE);
        List<String> detailed = byRule.get("USE_AFTER_FREE");
        assertTrue(detailed != null && !detailed.isEmpty(),
                "R309: the detailed use-after-free detector must report "
                        + "under its own rule; the report has: " + byRule);
    }

    // ─────────────────── S2: one detector, two ids ───────────────────

    @Test
    void bothFindingLevelIdsResolveToTheRuleThatOwnsTheDetector(
            @TempDir Path tmp) throws Exception {
        Map<String, List<String>> byRule = scan(tmp, "case.c", OVERFLOW);
        List<String> production = byRule.get("INTEGER_OVERFLOW_PRODUCTION");
        assertTrue(production != null && production.size() >= 2,
                "R309: the production detector reports an overflow and an "
                        + "underflow, and both must resolve to the rule "
                        + "that owns it; the report has: " + byRule);
        boolean overflow = false;
        boolean underflow = false;
        for (String message : production) {
            if (message.contains("overflow") && !message.contains("underflow")) {
                overflow = true;
            }
            if (message.contains("underflow")) underflow = true;
        }
        assertTrue(overflow && underflow,
                "R309: both finding-level ids must reach the rule; got: "
                        + production);
    }

    @Test
    void noFindingCarriesARawDetectorId(@TempDir Path tmp) throws Exception {
        Path report = tmp.resolve("report.ndjson");
        scan(tmp, "case.c", OVERFLOW, report);
        for (String line : Files.readAllLines(report, StandardCharsets.UTF_8)) {
            if (line.isBlank() || !line.contains("\"ruleId\"")) continue;
            JsonObject o = JsonParser.parseString(line).getAsJsonObject();
            String ruleId = o.get("ruleId").getAsString();
            assertTrue(ruleId.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                            + "[0-9a-f]{4}-[0-9a-f]{12}"),
                    "R309: a finding must carry the UUID of the rule that "
                            + "found it; got: " + ruleId + " ("
                            + o.get("ruleName").getAsString() + ")");
        }
    }

    // ─────────────────── S3: a user-declared rule ───────────────────

    @Test
    void aUserRuleCanClaimADetector(@TempDir Path tmp) throws Exception {
        Path config = tmp.resolve("fathom.yaml");
        Files.writeString(config, PROJECT_RULE, StandardCharsets.UTF_8);
        Map<String, List<String>> byRule =
                scan(tmp, "case.c", OVERFLOW, tmp.resolve("report.ndjson"),
                        "--config", config.toString());
        List<String> mine = byRule.get("PROJECT_INTEGER_OVERFLOW");
        assertTrue(mine != null && mine.size() >= 2,
                "R309: the rule the user declared must own the findings of "
                        + "the detector it claims; the report has: " + byRule);
        List<String> builtin = byRule.get("INTEGER_OVERFLOW_PRODUCTION");
        assertTrue(builtin == null || builtin.isEmpty(),
                "R309: the built-in rule must not report the same defect "
                        + "beside the user's rule; the report has: " + byRule);
    }

    // ─────────────────── S4: the standard replaces the built-in ───────

    @Test
    void theStandardStillReplacesTheBuiltInRule(@TempDir Path tmp)
            throws Exception {
        Map<String, List<String>> byRule = scan(tmp, "case.c", MISRA,
                tmp.resolve("report.ndjson"),
                "--standard", "misra-cpp-2023");
        assertTrue(byRule.containsKey("MISRACPP_4_1_3"),
                "R309: the standard's rule must report the tainted flow; "
                        + "the report has: " + byRule);
        assertTrue(byRule.containsKey("MISRACPP_6_8_1"),
                "R309: the standard's rule must report the use after free; "
                        + "the report has: " + byRule);
        assertFalse(byRule.containsKey("TAINT"),
                "R309: the built-in rule must not report beside the "
                        + "standard's rule; the report has: " + byRule);
        assertFalse(byRule.containsKey("USE_AFTER_FREE"),
                "R309: the built-in rule must not report beside the "
                        + "standard's rule; the report has: " + byRule);
    }

    // ─────────────────── helpers ───────────────────

    /**
     * Scan a source and group the findings by the rule they are filed
     * under.
     */
    private static Map<String, List<String>> scan(Path tmp, String name,
                                                   String source)
            throws Exception {
        return scan(tmp, name, source, tmp.resolve("report.ndjson"));
    }

    /** Scan a source with extra command-line arguments. */
    private static Map<String, List<String>> scan(Path tmp, String name,
                                                   String source,
                                                   Path report,
                                                   String... extra)
            throws Exception {
        Path src = tmp.resolve(name);
        Files.writeString(src, source, StandardCharsets.UTF_8);
        List<String> args = new java.util.ArrayList<>();
        // The configuration comes first: the runner reads the YAML
        // file, and the file's own settings replace the ones parsed
        // before it.
        for (String a : extra) args.add(a);
        args.add("-i");
        args.add(src.toString());
        args.add("--frontend");
        args.add("cdt");
        args.add("-o");
        args.add(report.toString());
        args.add("--no-cache");
        args.add("-q");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = ScanMain.run(args.toArray(new String[0]),
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        assertEquals(0, code, "expected exit 0; stderr: "
                + err.toString(StandardCharsets.UTF_8));
        Map<String, List<String>> byRule = new LinkedHashMap<>();
        for (String line : Files.readAllLines(report, StandardCharsets.UTF_8)) {
            if (line.isBlank() || !line.contains("\"ruleName\"")) continue;
            JsonObject o = JsonParser.parseString(line).getAsJsonObject();
            String rule = o.get("ruleName").getAsString();
            JsonObject loc = o.getAsJsonObject("location");
            String message = loc == null ? "" : loc.get("message").getAsString();
            byRule.computeIfAbsent(rule, k -> new ArrayList<>()).add(message);
        }
        return byRule;
    }
}
