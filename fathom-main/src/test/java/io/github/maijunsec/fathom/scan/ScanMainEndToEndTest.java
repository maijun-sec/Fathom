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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;
import org.junit.jupiter.api.io.TempDir;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * R114 end-to-end CLI test against a real Juliet CWE-190 file.
 * Validates the entire pipeline (parse → TAC → DFA → emit) on
 * the same source that the Juliet test runner analyzes.
 *
 * <p>The test is gated on {@code JULIET_ROOT} being present
 * (same path the Juliet test runner uses). On machines
 * without Juliet, the test is skipped, so it doesn't
 * break the build for other developers.</p>
 */
@EnabledIf("julietAvailable")
class ScanMainEndToEndTest {

    /** Same path as {@code AbstractJulietTestRunner.julietRoot()}. */
    static final Path JULIET_ROOT = Path.of(
            "D:\\work\\tools\\testcase",
            "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
            "C", "testcases", "CWE190_Integer_Overflow", "s03");

    /** testcasesupport contains the shared Juliet header. */
    static final Path JULIET_SUPPORT = Path.of(
            "D:\\work\\tools\\testcase",
            "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
            "C", "testcasesupport");

    static boolean julietAvailable() {
        return Files.isDirectory(JULIET_ROOT)
                && Files.isDirectory(JULIET_SUPPORT);
    }

    @Test
    void cliFindsIntegerOverflowOnJuliet01Family(@TempDir Path tmp)
            throws IOException {
        // Stage the Juliet 01-family file into a fresh
        // tempdir so we don't have to depend on the file
        // staying in the repo at a specific relative path.
        Path src = tmp.resolve("test.c");
        Files.copy(JULIET_ROOT.resolve(
                "CWE190_Integer_Overflow__int_fscanf_add_01.c"), src);

        // Run the CLI: parse → TAC → DFA → NDJSON emit.
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        Path report = tmp.resolve("report.ndjson");
        int code = ScanMain.run(
                new String[]{
                    "-i", src.toString(),
                    "--include", JULIET_SUPPORT.toString(),
                    "-o", report.toString(),
                    "--no-cache",
                    "-q"
                },
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        assertEquals(0, code,
                "expected exit 0; stderr: "
                        + err.toString(StandardCharsets.UTF_8));

        // Parse the NDJSON: 1 rules preamble + N findings
        // + 1 summary line.
        String content = Files.readString(report, StandardCharsets.UTF_8);
        String[] lines = content.split("\n");
        assertTrue(lines.length >= 3,
                "expected >= 3 NDJSON lines, got: " + lines.length);

        // The trailing summary must be valid.
        JsonObject summary = JsonParser.parseString(
                lines[lines.length - 1]).getAsJsonObject();
        assertEquals("summary", summary.get("type").getAsString());
        int totalFindings = summary.get("findings").getAsInt();
        assertTrue(totalFindings > 0,
                "expected at least one finding, got: " + totalFindings);

        // Walk every finding, count CWE-190 (integer overflow)
        // and CWE-252 (unchecked return). At least one CWE-190
        // finding should have a flow entry (R113 path emission).
        int intOverflowCount = 0;
        int intOverflowWithFlow = 0;
        for (int i = 1; i < lines.length - 1; i++) {
            JsonObject finding = JsonParser.parseString(
                    lines[i]).getAsJsonObject();
            if (finding.get("ruleName") == null) continue;
            String name = finding.get("ruleName").getAsString();
            if (name.equals("INTEGER_OVERFLOW")
                    || name.contains("INTEGER_OVERFLOW")) {
                intOverflowCount++;
                if (finding.has("flows")) {
                    intOverflowWithFlow++;
                }
            }
        }
        assertTrue(intOverflowCount > 0,
                "expected at least one INTEGER_OVERFLOW finding, got: "
                        + totalFindings + " findings total");
        assertTrue(intOverflowWithFlow > 0,
                "expected at least one INTEGER_OVERFLOW with flows, got "
                        + intOverflowWithFlow + " of " + intOverflowCount);
    }

    @Test
    void aggregateJsonContainsRulesAndIssues() throws Exception {
        Path src = java.nio.file.Files.createTempFile("scan-test-", ".c");
        Files.writeString(src, """
                #include <stdio.h>
                int main(void) {
                    int *p = (int *)0;  /* null deref */
                    return *p;
                }
                """);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        Path report = java.nio.file.Files.createTempFile("scan-agg-", ".json");
        int code = ScanMain.run(
                new String[]{
                    "-i", src.toString(),
                    "-o", report.toString(),
                    "--no-cache",
                    "-q",
                    "--aggregate-json"
                },
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        assertEquals(0, code);

        String content = Files.readString(report, StandardCharsets.UTF_8);
        JsonObject root = JsonParser.parseString(content).getAsJsonObject();
        assertTrue(root.has("rules"));
        assertTrue(root.has("issues"));
        JsonArray issues = root.getAsJsonArray("issues");
        assertFalse(issues.isEmpty(), "expected at least one issue");
        // The first issue must have a UUID ruleId, not "unknown".
        JsonObject first = issues.get(0).getAsJsonObject();
        String rid = first.get("ruleId").getAsString();
        assertTrue(rid.contains("-"),
                "expected UUID ruleId, got: " + rid);
        assertNotNull(first.get("location"));
    }
}
