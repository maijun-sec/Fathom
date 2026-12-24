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
package io.github.maijunsec.fathom.scan.output;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.reporter.ScanCompleteness;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R265: the report has to say what the scan did <em>and did not</em> do.
 *
 * <p>A report with no findings says "this code is clean" unless it
 * carries a completeness record. These tests pin the channel: it is
 * present even when the scan was complete, and it says what was left
 * out when it was not.</p>
 */
class CompletenessChannelTest {

    @Test
    void ndjsonSummaryCarriesTheCompletenessRecord() throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (NdjsonEmitter emitter =
                     new NdjsonEmitter(buf, NdjsonEmitter.Mode.NDJSON, false)) {
            emitter.setCompleteness(ScanCompleteness.allComplete());
        }
        String[] lines = buf.toString(StandardCharsets.UTF_8).trim().split("\n");
        JsonObject summary = JsonParser.parseString(lines[lines.length - 1])
                .getAsJsonObject();
        assertTrue(summary.has("completeness"),
                "the summary carries the completeness record");
        JsonObject c = summary.getAsJsonObject("completeness");
        assertTrue(c.get("complete").getAsBoolean(),
                "a scan that did everything is complete");
        assertEquals(0, c.getAsJsonArray("notes").size(),
                "a complete scan has no notes");
    }

    @Test
    void ndjsonSummarySaysWhatWasLeftOut() throws Exception {
        ScanCompleteness completeness = ScanCompleteness.allComplete();
        completeness.note("files that could not be lowered to TAC", 3);
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (NdjsonEmitter emitter =
                     new NdjsonEmitter(buf, NdjsonEmitter.Mode.NDJSON, false)) {
            emitter.setCompleteness(completeness);
        }
        String[] lines = buf.toString(StandardCharsets.UTF_8).trim().split("\n");
        JsonObject summary = JsonParser.parseString(lines[lines.length - 1])
                .getAsJsonObject();
        JsonObject c = summary.getAsJsonObject("completeness");
        assertFalse(c.get("complete").getAsBoolean(),
                "a scan that left something out is not complete");
        assertEquals(1, c.getAsJsonArray("notes").size(),
                "the note is in the record");
        assertTrue(c.getAsJsonArray("notes").get(0).getAsString().contains("3"),
                "the note says how many: " + c.getAsJsonArray("notes"));
    }

    @Test
    void aggregateJsonCarriesTheCompletenessRecord() throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (NdjsonEmitter emitter =
                     new NdjsonEmitter(buf, NdjsonEmitter.Mode.AGGREGATE_JSON, false)) {
            emitter.setCompleteness(ScanCompleteness.allComplete());
        }
        JsonObject root = JsonParser.parseString(buf.toString(StandardCharsets.UTF_8))
                .getAsJsonObject();
        assertTrue(root.getAsJsonObject("summary").has("completeness"),
                "the aggregate document carries the completeness record");
    }

    @Test
    void sarifRunCarriesTheCompletenessRecord() throws Exception {
        ScanCompleteness completeness = ScanCompleteness.allComplete();
        completeness.note("constructs the analysis could not model: 2");
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (SarifEmitter emitter = new SarifEmitter(buf, false)) {
            emitter.setCompleteness(completeness);
        }
        JsonObject root = JsonParser.parseString(buf.toString(StandardCharsets.UTF_8))
                .getAsJsonObject();
        JsonObject run = root.getAsJsonArray("runs").get(0).getAsJsonObject();
        assertTrue(run.has("properties"),
                "the run carries a property bag");
        JsonObject c = run.getAsJsonObject("properties")
                .getAsJsonObject("completeness");
        assertFalse(c.get("complete").getAsBoolean(),
                "the run says the scan was not complete");
        assertEquals(1, c.getAsJsonArray("notes").size(),
                "the note is in the record");
    }
}
