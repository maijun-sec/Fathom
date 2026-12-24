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
package io.github.maijunsec.fathom.cdtmain;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.reporter.ReportBuilder;
import io.github.maijunsec.fathom.reporter.RuleRegistry;

import io.github.maijunsec.fathom.reporter.emit.JsonEmitter;
import io.github.maijunsec.fathom.reporter.format.IssueType;
import io.github.maijunsec.fathom.reporter.format.Location;
import io.github.maijunsec.fathom.reporter.format.Report;
import io.github.maijunsec.fathom.reporter.format.ReportIssue;
import io.github.maijunsec.fathom.reporter.format.Severity;
import io.github.maijunsec.fathom.reporter.format.TextRange;

/**
 * End-to-end test: build a minimal C program with a known
 * null-pointer deref, run it through the fathom-dfa analysis
 * pipeline, convert the findings to a custom-format report,
 * emit JSON, and verify the output structure.
 *
 * <p>Uses the new license-clean schema (no engineId /
 * engineVersion / generatedAt, custom 3-level severity,
 * issueLocation field, type-tagged locations).</p>
 */
class EndToEndReportTest {

    /** Classic C: getNull() returns literal NULL, caller derefs. */
    private static final String NULL_DEREF_PROGRAM = """
            int* getNull() { return 0; }
            int main() {
                int* p = getNull();
                return *p;
            }
            """;

    @Test
    void detectsNullDerefAndEmitsCustomJson() {
        // 1. Lower C to TAC.
        io.github.maijunsec.fathom.tac.ir.TacProgram program =
                new TacBuilder().build(TacDemo.parse(NULL_DEREF_PROGRAM));

        // 2. Run the analysis pipeline.
        GlobalTACStore store = new InMemoryGlobalTACStore();
        String tuKey = "test:" + NULL_DEREF_PROGRAM.hashCode();
        store.register(program, tuKey);
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.all(), reporter);
        engine.run();
        List<Finding> findings = reporter.findings();
        assertFalse(findings.isEmpty(),
                "expected at least one NPD finding for the null deref");

        // 3. Convert findings → ReportIssues and build a Report.
        RuleRegistry registry = RuleRegistry.defaults();
        ReportBuilder builder = new ReportBuilder(registry);
        Report report = builder.build(findings);

        // 4. Emit custom JSON.
        String json = new JsonEmitter().toJson(report);
        assertNotNull(json);
        assertFalse(json.isBlank());
        // No engine-level fields.
        assertFalse(json.contains("engineId"));
        assertFalse(json.contains("engineVersion"));
        assertFalse(json.contains("generatedAt"));

        // 5. Validate the JSON structure.
        JsonObject root = JsonParser.parseString(json).getAsJsonObject();
        assertFalse(root.has("engineId"));
        assertFalse(root.has("engineVersion"));
        assertFalse(root.has("generatedAt"));
        assertTrue(root.has("issues"));
        assertTrue(root.has("rules"));

        JsonArray issuesArr = root.getAsJsonArray("issues");
        assertEquals(findings.size(), issuesArr.size());

        // 6. Validate the first issue shape.
        JsonObject firstIssue = issuesArr.get(0).getAsJsonObject();
        assertFalse(firstIssue.has("engineId"));
        assertTrue(firstIssue.get("ruleId").getAsString()
                .startsWith("fathom:"));
        assertNotNull(Severity.valueOf(
                firstIssue.get("severity").getAsString()));
        assertNotNull(IssueType.valueOf(
                firstIssue.get("type").getAsString()));
        assertFalse(firstIssue.has("effortMinutes"));
        assertTrue(firstIssue.has("issueLocation"));
        assertFalse(firstIssue.has("primaryLocation"));
        JsonObject issueLoc = firstIssue.getAsJsonObject("issueLocation");
        assertNotNull(issueLoc.get("message").getAsString());
        String filePath = issueLoc.get("filePath").getAsString();
        assertNotNull(filePath);
        if (!filePath.equals("<unknown>")) {
            assertTrue(filePath.length() > 0);
        }
        JsonObject range = issueLoc.getAsJsonObject("textRange");
        // Pre-R178, the source map only recorded the function header
        // location for synthesized instructions, so the deref on line 4
        // would have been reported as line 1 (getNull's header).
        // R178 made `TacBuilderContext.emit(ins)` auto-record the
        // enclosing AST node's location for every instruction, so the
        // first issue's textRange now points at the *p deref on line 4
        // (the precise, correct site).
        assertEquals(4, range.get("startLine").getAsInt());

        // 7. Validate rules[].
        JsonObject rulesObj = root.getAsJsonObject("rules");
        for (JsonElement el : issuesArr) {
            String id = el.getAsJsonObject().get("ruleId").getAsString();
            assertTrue(rulesObj.has(id),
                    "rules{} missing entry for " + id);
        }
    }

    @Test
    void styleRuleHasCodeSmellType() {
        // A code-smell rule (no Finding.Kind in the default
        // registry maps to this today, so we exercise the
        // factory directly).
        Location loc = Location.primary("naming", "x.c",
                TextRange.point(1, 5));
        ReportIssue ri = ReportIssue.style(
                "fathom:STYLE", "should be camelCase",
                Severity.LOW, loc);
        assertEquals(IssueType.CODE_SMELL, ri.type());
        assertTrue(ri.flows().isEmpty());
    }
}
