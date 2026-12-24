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
package io.github.maijunsec.fathom.reporter.emit;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import java.io.Writer;

import io.github.maijunsec.fathom.reporter.format.DataFlow;
import io.github.maijunsec.fathom.reporter.format.Location;
import io.github.maijunsec.fathom.reporter.format.Report;
import io.github.maijunsec.fathom.reporter.format.ReportIssue;
import io.github.maijunsec.fathom.reporter.format.RuleDefinition;
import io.github.maijunsec.fathom.reporter.format.TextRange;

/**
 * Custom JSON emitter for {@link Report}. The format is
 * deliberately <em>not</em> modelled on an existing tool's
 * report schema (re-implementing one would create a licensing
 * risk). Instead it is a tiny, license-clean schema
 * that downstream tools can consume directly or translate to
 * SARIF.
 *
 * <p>Output form:</p>
 *
 * <pre>
 * {
 *   "issues": [
 *     {
 *       "ruleId": "fathom:CWE-415",
 *       "severity": "HIGH",
 *       "type": "VULNERABILITY",
 *       "issueLocation": {
 *         "type": "sink",
 *         "message": "Double free of pointer 'data'.",
 *         "filePath": "src/example.c",
 *         "textRange": { "startLine": 42, "endLine": 42,
 *                        "startColumn": 5, "endColumn": 10 }
 *       },
 *       "flows": [
 *         { "locations": [ { "type": "source", ... },
 *                          { "type": "function_call", ... },
 *                          { "type": "sink", ... } ] }
 *       ]
 *     }
 *   ],
 *   "rules": {
 *     "fathom:CWE-415": {
 *       "name": "Double Free",
 *       "description": "Memory pointed to by 'p' is freed more than once.",
 *       "severity": "HIGH",
 *       "type": "VULNERABILITY",
 *       "tags": ["cwe", "cwe-415", "memory", "reliability"]
 *     }
 *   }
 * }
 * </pre>
 *
 * <p>The report carries no engine-level metadata (no
 * {@code engineId}, {@code engineVersion},
 * {@code generatedAt}) -- the file is a pure finding list,
 * suited for streaming processing and aggregation. Every
 * location in a flow carries a {@code type} field
 * ({@code "source" / "sink" / "function_call" / "passthrough" / "primary"}),
 * so consumers can render a data-flow trace without hard-coding
 * any particular terminology.</p>
 */
public final class JsonEmitter {

    private final Gson gson;

    public JsonEmitter() {
        // Pretty-print with two-space indent for human-readable
        // diff. Production callers can swap to a compact Gson
        // instance via the constructor that takes one.
        this.gson = new GsonBuilder()
                .setPrettyPrinting()
                .disableHtmlEscaping()
                .serializeNulls()
                .create();
    }

    public JsonEmitter(Gson gson) {
        this.gson = gson;
    }

    /** Render the report to a JSON string. */
    public String toJson(Report report) {
        return gson.toJson(toJsonTree(report));
    }

    /** Render the report to JSON and write to {@code out}. */
    public void write(Report report, Writer out) {
        gson.toJson(toJsonTree(report), out);
    }

    // ─────────────────────────── tree building ───────────────────────────

    private JsonObject toJsonTree(Report report) {
        JsonObject root = new JsonObject();
        // Top-level issues[].
        JsonArray issues = new JsonArray();
        for (ReportIssue issue : report.issues()) {
            issues.add(toJsonTree(issue));
        }
        root.add("issues", issues);
        // rules{} keyed by ruleId.
        JsonObject rules = new JsonObject();
        for (RuleDefinition rd : report.rules()) {
            rules.add(rd.id(), toJsonTree(rd));
        }
        root.add("rules", rules);
        return root;
    }

    private JsonObject toJsonTree(ReportIssue issue) {
        JsonObject o = new JsonObject();
        o.addProperty("ruleId", issue.ruleId());
        o.addProperty("severity", issue.severity().name());
        o.addProperty("type", issue.type().name());
        if (issue.ruleDescription() != null) {
            o.addProperty("ruleDescription", issue.ruleDescription());
        }
        o.add("issueLocation", toJsonTree(issue.issueLocation()));
        JsonArray flows = new JsonArray();
        for (DataFlow f : issue.flows()) {
            flows.add(toJsonTree(f));
        }
        o.add("flows", flows);
        return o;
    }

    private JsonObject toJsonTree(Location loc) {
        JsonObject o = new JsonObject();
        if (loc.type() != null) o.addProperty("type", loc.type());
        if (loc.message() != null) o.addProperty("message", loc.message());
        if (loc.filePath() != null) o.addProperty("filePath", loc.filePath());
        if (loc.textRange() != null) o.add("textRange", toJsonTree(loc.textRange()));
        return o;
    }

    private JsonObject toJsonTree(TextRange r) {
        JsonObject o = new JsonObject();
        o.addProperty("startLine", r.startLine());
        o.addProperty("endLine", r.endLine());
        o.addProperty("startColumn", r.startColumn());
        o.addProperty("endColumn", r.endColumn());
        return o;
    }

    private JsonObject toJsonTree(DataFlow f) {
        JsonObject o = new JsonObject();
        JsonArray locs = new JsonArray();
        for (Location l : f.locations()) {
            locs.add(toJsonTree(l));
        }
        o.add("locations", locs);
        return o;
    }

    private JsonObject toJsonTree(RuleDefinition rd) {
        JsonObject o = new JsonObject();
        o.addProperty("name", rd.name());
        if (rd.description() != null) o.addProperty("description", rd.description());
        o.addProperty("severity", rd.severity().name());
        o.addProperty("type", rd.type().name());
        JsonArray tags = new JsonArray();
        for (String t : rd.tags()) tags.add(t);
        o.add("tags", tags);
        return o;
    }
}
