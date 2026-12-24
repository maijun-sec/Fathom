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
import java.util.List;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.format.DataFlow;
import io.github.maijunsec.fathom.reporter.format.IssueType;
import io.github.maijunsec.fathom.reporter.format.Location;
import io.github.maijunsec.fathom.reporter.format.PathLocation;
import io.github.maijunsec.fathom.reporter.format.ReportIssue;
import io.github.maijunsec.fathom.reporter.format.Severity;
import io.github.maijunsec.fathom.reporter.format.TextRange;
import io.github.maijunsec.fathom.scan.output.NdjsonEmitter;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * R113: verifies the new data-flow path emission. A
 * {@link ReportIssue} with a non-empty {@code flows}
 * array must render as a SARIF-style
 * {@code flows[0].locations[]} entry whose kinds map
 * to {@code "source"} / {@code "passthrough"} /
 * {@code "sink"}.
 *
 * <p>The reporter-side type is {@link Location}; the
 * checker-side type is {@link PathLocation} (carries
 * {@link TacFunction} + {@link TacInstruction} so the
 * engine can resolve line numbers via the
 * {@code TacProgram.sourceMap()}). The conversion
 * happens in {@code ScanRunner.buildFlows}; this test
 * exercises the reporter-side type only.</p>
 */
class NdjsonEmitterFlowTest {

    @Test
    void ndjsonEmitsFlowsWithPathLocations() throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (NdjsonEmitter emitter = new NdjsonEmitter(
                buf, NdjsonEmitter.Mode.NDJSON, false)) {
            emitter.registerRule("rule-uuid-1", "RULE_X", "test rule",
                    Severity.HIGH, IssueType.VULNERABILITY, List.of("CWE-190"));
            DataFlow flow = DataFlow.of(
                    new Location("fgets returns untrusted data",
                            "test.c", TextRange.point(40, 5),
                            Location.Type.SOURCE),
                    new Location("data used in array index",
                            "test.c", TextRange.point(42, 9),
                            Location.Type.SINK));
            ReportIssue issue = new ReportIssue(
                    "rule-uuid-1", "RULE_X", Severity.HIGH,
                    IssueType.VULNERABILITY,
                    Location.sink("overflow candidate",
                            "test.c",
                            TextRange.point(42, 9)),
                    List.of(flow));
            emitter.emit(issue);
        }
        String out = buf.toString("UTF-8");
        String[] lines = out.split("\n");
        // 1 preamble + 1 finding + 1 summary = 3 lines
        assertEquals(3, lines.length, "expected 3 NDJSON lines, got: " + out);
        JsonObject finding = JsonParser.parseString(lines[1]).getAsJsonObject();
        assertEquals("rule-uuid-1", finding.get("ruleId").getAsString());
        assertEquals("RULE_X", finding.get("ruleName").getAsString());
        assertTrue(finding.has("flows"));
        JsonArray flows = finding.getAsJsonArray("flows");
        assertEquals(1, flows.size());
        JsonObject flowObj = flows.get(0).getAsJsonObject();
        assertTrue(flowObj.has("locations"));
        JsonArray locs = flowObj.getAsJsonArray("locations");
        assertEquals(2, locs.size());
        assertEquals("source",
                locs.get(0).getAsJsonObject().get("kind").getAsString());
        assertEquals("sink",
                locs.get(1).getAsJsonObject().get("kind").getAsString());
    }

    @Test
    void ndjsonEmitsEmptyFlowsAsNoKey() throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (NdjsonEmitter emitter = new NdjsonEmitter(
                buf, NdjsonEmitter.Mode.NDJSON, false)) {
            emitter.registerRule("rule-uuid-2", "RULE_Y", "test",
                    Severity.MEDIUM, IssueType.VULNERABILITY, List.of());
            // No flows: pre-R113 style finding, the report
            // shows just the issueLocation, no "flows" key.
            ReportIssue issue = new ReportIssue(
                    "rule-uuid-2", "RULE_Y", Severity.MEDIUM,
                    IssueType.VULNERABILITY,
                    Location.sink("here", "x.c", TextRange.point(1, 1)),
                    List.of());
            emitter.emit(issue);
        }
        String out = buf.toString("UTF-8");
        String[] lines = out.split("\n");
        assertEquals(3, lines.length);
        JsonObject finding = JsonParser.parseString(lines[1]).getAsJsonObject();
        assertFalse(finding.has("flows"));
    }

    @Test
    void aggregateJsonEmitsFlowsInRulesAndIssues() throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (NdjsonEmitter emitter = new NdjsonEmitter(
                buf, NdjsonEmitter.Mode.AGGREGATE_JSON, true)) {
            emitter.registerRule("rule-uuid-3", "RULE_Z", "z",
                    Severity.LOW, IssueType.CODE_SMELL, List.of("CWE-1"));
            DataFlow flow = DataFlow.of(
                    new Location("src", "a.c", TextRange.point(1, 1),
                            Location.Type.SOURCE),
                    new Location("dst", "a.c", TextRange.point(2, 1),
                            Location.Type.SINK));
            ReportIssue issue = new ReportIssue(
                    "rule-uuid-3", "RULE_Z", Severity.LOW,
                    IssueType.CODE_SMELL,
                    Location.sink("x", "a.c", TextRange.point(1, 1)),
                    List.of(flow));
            emitter.emit(issue);
        }
        String out = buf.toString("UTF-8");
        JsonObject root = JsonParser.parseString(out).getAsJsonObject();
        assertTrue(root.has("rules"));
        assertTrue(root.has("issues"));
        JsonArray issues = root.getAsJsonArray("issues");
        assertEquals(1, issues.size());
        JsonObject only = issues.get(0).getAsJsonObject();
        assertTrue(only.has("flows"));
        assertEquals(2,
                only.getAsJsonArray("flows").get(0).getAsJsonObject()
                        .getAsJsonArray("locations").size());
    }

    @Test
    void pathLocationValidateRejectsMissingSourceOrSink() {
        // No source, no sink → invalid
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class, () ->
                        PathLocation.validate(List.of(
                                new PathLocation(null, null, null,
                                        PathLocation.Kind.PASSTHROUGH,
                                        "only passthrough"))));
        // With source AND sink → valid
        org.junit.jupiter.api.Assertions.assertDoesNotThrow(() ->
                PathLocation.validate(List.of(
                        new PathLocation(null, null, null,
                                PathLocation.Kind.SOURCE, "src"),
                        new PathLocation(null, null, null,
                                PathLocation.Kind.SINK, "dst"))));
    }

    @Test
    void findingWithPathLocationsRoundTrips() {
        // Sanity check: the new Finding ctor with path locations
        // carries the data through.
        Finding f = new Finding(
                Finding.Kind.INTEGER_OVERFLOW,
                Finding.Severity.HIGH,
                "overflow",
                null, null, null, null,
                "fathom:IntegerOverflow", List.of(),
                List.of(
                        new PathLocation(null, null, null,
                                PathLocation.Kind.SOURCE, "src"),
                        new PathLocation(null, null, null,
                                PathLocation.Kind.SINK, "dst")));
        assertEquals(2, f.pathLocations().size());
        assertEquals(PathLocation.Kind.SOURCE, f.pathLocations().get(0).kind());
        assertEquals(PathLocation.Kind.SINK, f.pathLocations().get(1).kind());
    }
}
