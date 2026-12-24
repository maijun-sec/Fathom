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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * R308: every finding carries the UUID of the rule that found it.
 *
 * <p>The UUID is the contract: a baseline file keys on it, a
 * suppression file keys on it, a dashboard routes on it. A finding
 * that carries a raw checker id - "NullPointerDereferenceNarrow" - or
 * the kind's backstop id - "fathom:PATH" - belongs to no rule, and
 * nothing downstream can do with it.</p>
 *
 * <p>The gate uses the CLI only, so it compiles against the runner
 * before this change - where it fails, because most findings carry no
 * rule id there.</p>
 */
class R308RuleAttributionTest {

    /** A null dereference, an unchecked return, a leak and an overflow. */
    private static final String SOURCE = ""
            + "#include <stdlib.h>\n"
            + "extern int get(void);\n"
            + "void null_case(void) {\n"
            + "    int *p = (int *)0;\n"
            + "    *p = 1;\n"
            + "}\n"
            + "void unchecked_case(void) {\n"
            + "    get();\n"
            + "}\n"
            + "void leak_case(void) {\n"
            + "    char *p = (char *)malloc(10);\n"
            + "    (void)p;\n"
            + "}\n"
            + "void overflow_case(void) {\n"
            + "    int x = 2147483647;\n"
            + "    x = x + 1;\n"
            + "    (void)x;\n"
            + "}\n";

    /**
     * R309: the one rule id that is not a UUID used to be the two
     * finding-level ids of the production overflow checker
     * ("IntegerOverflowOverflow" / "IntegerOverflowUnderflow"), which
     * name neither the checker nor the rule behind it. A finding now
     * carries the detector that produced it, and the runner maps that
     * detector to the rule that owns it - so the leftover is gone and
     * the gate needs no exemption any more.
     */
    private static final List<String> KNOWN_LEFTOVER = List.of();

    @Test
    void everyFindingCarriesTheRulesUuid(@TempDir Path tmp) throws Exception {
        List<JsonObject> issues = issues(tmp);
        assertTrue(!issues.isEmpty(),
                "R308: the case must produce findings, or the gate proves "
                        + "nothing");
        List<String> raw = new ArrayList<>();
        for (JsonObject issue : issues) {
            String ruleId = issue.get("ruleId").getAsString();
            if (ruleId.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                    + "[0-9a-f]{4}-[0-9a-f]{12}")) {
                continue;
            }
            if (KNOWN_LEFTOVER.contains(ruleId)) continue;
            raw.add(ruleId + " (" + issue.get("ruleName").getAsString() + ")");
        }
        assertTrue(raw.isEmpty(),
                "R308: every finding must carry the UUID of the rule that "
                        + "found it; these carry something else: " + raw);
    }

    @Test
    void noFindingCarriesTheKindsBackstopId(@TempDir Path tmp) throws Exception {
        List<JsonObject> issues = issues(tmp);
        List<String> backstop = new ArrayList<>();
        for (JsonObject issue : issues) {
            String ruleId = issue.get("ruleId").getAsString();
            if (ruleId.startsWith("fathom:")) backstop.add(ruleId);
        }
        assertTrue(backstop.isEmpty(),
                "R308: the kind's backstop id names no rule, so a finding "
                        + "that carries it belongs to no rule: " + backstop);
    }

    @Test
    void theFindingsNameTheRuleTheyBelongTo(@TempDir Path tmp) throws Exception {
        List<JsonObject> issues = issues(tmp);
        List<String> names = new ArrayList<>();
        for (JsonObject issue : issues) {
            names.add(issue.get("ruleName").getAsString());
        }
        // R309: the null dereference belongs to the rule that owns the
        // detector that found it - the detailed null-pointer rule.
        // Before this round it was filed under the narrow rule, because
        // the finding carried a weakness name and the runner picked the
        // rule that was "about" that weakness.
        assertTrue(names.contains("NULL_POINTER_DEREFERENCE"),
                "R308: the null dereference belongs to the null pointer "
                        + "rule that found it, got: " + names);
        assertTrue(names.contains("UNCHECKED_RETURN"),
                "R308: the unchecked return belongs to the unchecked return "
                        + "rule, got: " + names);
        assertTrue(names.contains("MEMORY_LEAK"),
                "R308: the leak belongs to the memory leak rule, not to the "
                        + "narrow one, got: " + names);
    }

    /** The scan's issues. */
    private static List<JsonObject> issues(Path tmp) throws Exception {
        Path src = tmp.resolve("case.c");
        Files.writeString(src, SOURCE, StandardCharsets.UTF_8);
        Path report = tmp.resolve("report.ndjson");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = ScanMain.run(
                new String[]{"-i", src.toString(), "--frontend", "cdt",
                        "-o", report.toString(), "--no-cache", "-q"},
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        assertEquals(0, code, "expected exit 0; stderr: "
                + err.toString(StandardCharsets.UTF_8));
        List<JsonObject> issues = new ArrayList<>();
        for (String line : Files.readAllLines(report, StandardCharsets.UTF_8)) {
            if (line.isBlank()) continue;
            JsonObject o = JsonParser.parseString(line).getAsJsonObject();
            if (o.has("ruleId")) issues.add(o);
        }
        return issues;
    }
}
