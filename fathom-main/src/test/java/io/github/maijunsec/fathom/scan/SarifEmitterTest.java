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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.util.List;

import io.github.maijunsec.fathom.reporter.format.DataFlow;
import io.github.maijunsec.fathom.reporter.format.IssueType;
import io.github.maijunsec.fathom.reporter.format.Location;
import io.github.maijunsec.fathom.reporter.format.ReportIssue;
import io.github.maijunsec.fathom.reporter.format.Severity;
import io.github.maijunsec.fathom.reporter.format.TextRange;
import io.github.maijunsec.fathom.scan.output.SarifEmitter;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * R122: SARIF 2.1.0 emitter tests. The emitter must produce
 * a syntactically valid SARIF document, with the canonical
 * schema fields, and the right rule/result mapping.
 */
class SarifEmitterTest {

    @Test
    void sarifDocumentHasRequiredTopLevelFields() throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (SarifEmitter emitter = new SarifEmitter(buf, true)) {
            emitter.registerRule("rule-uuid-1", "DOUBLE_FREE", "Double free (CWE-415).",
                    Severity.HIGH, IssueType.VULNERABILITY, List.of("cwe-415", "memory"));
            emitter.emit(new ReportIssue(
                    "rule-uuid-1", "Memory pointed to by 'p' is freed twice.",
                    Severity.HIGH, IssueType.VULNERABILITY,
                    Location.sink("free(p)", "test.c", TextRange.point(42, 5)),
                    List.of()));
        }
        JsonObject root = JsonParser.parseString(buf.toString("UTF-8")).getAsJsonObject();
        assertEquals("2.1.0", root.get("version").getAsString());
        assertTrue(root.has("$schema"));
        assertTrue(root.has("runs"));
        JsonArray runs = root.getAsJsonArray("runs");
        assertEquals(1, runs.size());
    }

    @Test
    void sarifToolDriverHasNameAndRules() throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (SarifEmitter emitter = new SarifEmitter(buf, true)) {
            emitter.registerRule("rule-uuid-2", "USE_AFTER_FREE", "Use after free (CWE-416).",
                    Severity.HIGH, IssueType.VULNERABILITY,
                    List.of("cwe-416"));
            emitter.emit(new ReportIssue(
                    "rule-uuid-2", "Use after free.", Severity.HIGH,
                    IssueType.VULNERABILITY,
                    Location.sink("use", "x.c", TextRange.point(1, 1)),
                    List.of()));
        }
        JsonObject root = JsonParser.parseString(buf.toString("UTF-8")).getAsJsonObject();
        JsonObject run = root.getAsJsonArray("runs").get(0).getAsJsonObject();
        JsonObject driver = run.getAsJsonObject("tool").getAsJsonObject("driver");
        assertEquals("fathom", driver.get("name").getAsString());
        assertTrue(driver.has("version"));
        assertTrue(driver.has("informationUri"));
        JsonArray rules = driver.getAsJsonArray("rules");
        assertEquals(1, rules.size());
        JsonObject rule = rules.get(0).getAsJsonObject();
        assertEquals("USE_AFTER_FREE", rule.get("id").getAsString());
        assertTrue(rule.has("properties"));
        JsonObject props = rule.getAsJsonObject("properties");
        assertTrue(props.has("fathom-uuid"));
        assertTrue(props.has("security-severity"));
        // CWE tag triggers the helpUri field pointing to MITRE.
        assertTrue(props.has("helpUri"),
                "expected helpUri to be present when a CWE tag is registered");
    }

    @Test
    void sarifResultsCarryRuleIdAndLevel() throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (SarifEmitter emitter = new SarifEmitter(buf, true)) {
            emitter.registerRule("rule-uuid-3", "MEMORY_LEAK", "Memory leak (CWE-401).",
                    Severity.MEDIUM, IssueType.VULNERABILITY, List.of("cwe-401"));
            emitter.emit(new ReportIssue(
                    "rule-uuid-3", "leak.", Severity.MEDIUM,
                    IssueType.VULNERABILITY,
                    Location.sink("leak", "y.c", TextRange.point(10, 1)),
                    List.of()));
        }
        JsonObject root = JsonParser.parseString(buf.toString("UTF-8")).getAsJsonObject();
        JsonObject run = root.getAsJsonArray("runs").get(0).getAsJsonObject();
        JsonArray results = run.getAsJsonArray("results");
        assertEquals(1, results.size());
        JsonObject result = results.get(0).getAsJsonObject();
        assertEquals("MEMORY_LEAK", result.get("ruleId").getAsString());
        // ruleIndex 0 because only one rule was registered.
        assertEquals(0, result.get("ruleIndex").getAsInt());
        // MEDIUM severity -> SARIF "warning"
        assertEquals("warning", result.get("level").getAsString());
        assertTrue(result.has("message"));
    }

    @Test
    void sarifLevelMapping() throws Exception {
        // HIGH -> error, MEDIUM -> warning, LOW -> note.
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (SarifEmitter emitter = new SarifEmitter(buf, true)) {
            emitter.registerRule("uuid-h", "R_HIGH", "x", Severity.HIGH,
                    IssueType.VULNERABILITY, List.of());
            emitter.registerRule("uuid-m", "R_MED", "x", Severity.MEDIUM,
                    IssueType.VULNERABILITY, List.of());
            emitter.registerRule("uuid-l", "R_LOW", "x", Severity.LOW,
                    IssueType.VULNERABILITY, List.of());
            emitter.emit(new ReportIssue("uuid-h", "h", Severity.HIGH,
                    IssueType.VULNERABILITY,
                    Location.sink("h", "a.c", TextRange.point(1, 1)), List.of()));
            emitter.emit(new ReportIssue("uuid-m", "m", Severity.MEDIUM,
                    IssueType.VULNERABILITY,
                    Location.sink("m", "a.c", TextRange.point(2, 1)), List.of()));
            emitter.emit(new ReportIssue("uuid-l", "l", Severity.LOW,
                    IssueType.VULNERABILITY,
                    Location.sink("l", "a.c", TextRange.point(3, 1)), List.of()));
        }
        JsonObject root = JsonParser.parseString(buf.toString("UTF-8")).getAsJsonObject();
        JsonArray results = root.getAsJsonArray("runs").get(0).getAsJsonObject()
                .getAsJsonArray("results");
        assertEquals("error",   results.get(0).getAsJsonObject().get("level").getAsString());
        assertEquals("warning", results.get(1).getAsJsonObject().get("level").getAsString());
        assertEquals("note",    results.get(2).getAsJsonObject().get("level").getAsString());
    }

    @Test
    void sarifColumnConversionOneBasedToZeroBased() throws Exception {
        // Fathom uses 1-based inclusive; SARIF uses 0-based
        // half-open. TextRange(42, 42, 5, 12) (columns 5-12
        // inclusive) should become startColumn=4, endColumn=12.
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (SarifEmitter emitter = new SarifEmitter(buf, true)) {
            emitter.registerRule("uuid-c", "RC", "x", Severity.MEDIUM,
                    IssueType.VULNERABILITY, List.of());
            emitter.emit(new ReportIssue("uuid-c", "x", Severity.MEDIUM,
                    IssueType.VULNERABILITY,
                    Location.sink("x", "z.c", new TextRange(42, 42, 5, 12)),
                    List.of()));
        }
        JsonObject root = JsonParser.parseString(buf.toString("UTF-8")).getAsJsonObject();
        JsonObject result = root.getAsJsonArray("runs").get(0).getAsJsonObject()
                .getAsJsonArray("results").get(0).getAsJsonObject();
        JsonObject region = result.getAsJsonArray("locations").get(0).getAsJsonObject()
                .getAsJsonObject("physicalLocation").getAsJsonObject("region");
        assertEquals(42, region.get("startLine").getAsInt());
        assertEquals(42, region.get("endLine").getAsInt());
        assertEquals(4, region.get("startColumn").getAsInt());
        assertEquals(12, region.get("endColumn").getAsInt());
    }

    @Test
    void sarifCodeFlowsRenderThreadFlowLocations() throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (SarifEmitter emitter = new SarifEmitter(buf, true)) {
            emitter.registerRule("uuid-t", "TAINT", "Tainted data flow.",
                    Severity.HIGH, IssueType.VULNERABILITY, List.of("cwe-668"));
            DataFlow flow = DataFlow.of(
                    Location.source("fgets returns untrusted data",
                            "test.c", TextRange.point(40, 5)),
                    Location.passthrough("data passed through",
                            "test.c", TextRange.point(41, 5)),
                    Location.sink("data consumed at sink",
                            "test.c", TextRange.point(42, 9)));
            emitter.emit(new ReportIssue(
                    "uuid-t", "Tainted path.", Severity.HIGH,
                    IssueType.VULNERABILITY,
                    Location.sink("use at line 42", "test.c",
                            TextRange.point(42, 9)),
                    List.of(flow)));
        }
        JsonObject root = JsonParser.parseString(buf.toString("UTF-8")).getAsJsonObject();
        JsonObject result = root.getAsJsonArray("runs").get(0).getAsJsonObject()
                .getAsJsonArray("results").get(0).getAsJsonObject();
        assertTrue(result.has("codeFlows"));
        JsonArray codeFlows = result.getAsJsonArray("codeFlows");
        assertEquals(1, codeFlows.size());
        JsonArray threadFlows = codeFlows.get(0).getAsJsonObject()
                .getAsJsonArray("threadFlows");
        assertEquals(1, threadFlows.size());
        JsonArray tfLocs = threadFlows.get(0).getAsJsonObject()
                .getAsJsonArray("locations");
        assertEquals(3, tfLocs.size());
        // First entry should be the "source" location.
        JsonObject first = tfLocs.get(0).getAsJsonObject();
        assertEquals("source", first.getAsJsonArray("kinds").get(0).getAsString());
        // Last entry should be the "sink" location.
        JsonObject last = tfLocs.get(2).getAsJsonObject();
        assertEquals("sink", last.getAsJsonArray("kinds").get(0).getAsString());
    }

    @Test
    void sarifResolvesLegacyFathomColonRuleId() throws Exception {
        // The R113 contract: ruleId() may be a legacy
        // "fathom:CWE-XXX" string instead of a UUID. SARIF
        // must resolve the ruleIndex from the registry.
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (SarifEmitter emitter = new SarifEmitter(buf, true)) {
            emitter.registerRule("uuid-legacy", "DOUBLE_FREE", "x",
                    Severity.HIGH, IssueType.VULNERABILITY, List.of());
            emitter.emit(new ReportIssue(
                    "fathom:DOUBLE_FREE", "legacy id", Severity.HIGH,
                    IssueType.VULNERABILITY,
                    Location.sink("x", "x.c", TextRange.point(1, 1)),
                    List.of()));
        }
        JsonObject root = JsonParser.parseString(buf.toString("UTF-8")).getAsJsonObject();
        JsonObject result = root.getAsJsonArray("runs").get(0).getAsJsonObject()
                .getAsJsonArray("results").get(0).getAsJsonObject();
        // The "fathom:" prefix is stripped from the SARIF ruleId field.
        assertEquals("DOUBLE_FREE", result.get("ruleId").getAsString());
        assertEquals(0, result.get("ruleIndex").getAsInt());
    }

    @Test
    void sarifAutoIncludeModeWorksWithoutExplicitRegisterRule() throws Exception {
        // Even if the runner never calls registerRule (e.g.
        // legacy test), the emitter must produce a valid
        // document (just with no rules[] and an empty
        // results[]).
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (SarifEmitter emitter = new SarifEmitter(buf, true)) {
            // no registerRule, no emit
        }
        JsonObject root = JsonParser.parseString(buf.toString("UTF-8")).getAsJsonObject();
        assertEquals("2.1.0", root.get("version").getAsString());
        JsonArray runs = root.getAsJsonArray("runs");
        assertEquals(1, runs.size());
        JsonArray rules = runs.get(0).getAsJsonObject().getAsJsonObject("tool")
                .getAsJsonObject("driver").getAsJsonArray("rules");
        assertNotNull(rules);
        assertEquals(0, rules.size());
    }
}
