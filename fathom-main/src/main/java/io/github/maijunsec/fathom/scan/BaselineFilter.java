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

import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * R123 baseline comparator. Reads a SARIF 2.1.0 file (or
 * Fathom's own aggregate-JSON / NDJSON report) and builds a
 * set of "known" finding fingerprints. The runner then drops
 * any newly-emitted finding whose fingerprint is in the set.
 *
 * <p>Fingerprint shape:
 * {@code <ruleId>|<lowercased-filePath>|<startLine>}.
 * Three fields is enough to be stable across runs (rule +
 * location) while still tolerating line drift on lines
 * adjacent to the change &mdash; which is exactly what CI
 * needs.</p>
 *
 * <p>Both input SARIF 2.1.0 and Fathom's own report formats are
 * accepted. The two differ in nesting depth (SARIF uses
 * {@code runs[].results[]}; Fathom's JSON uses
 * {@code issues[]}) but the field names are consistent.</p>
 */
public final class BaselineFilter {

    /** Single-finding fingerprint: rule + file + line. */
    public record Fingerprint(String ruleId, String filePath, int startLine) {

        /** Stable string form, used as HashSet key. */
        public String key() {
            return ruleId + "|" + filePath + "|" + startLine;
        }
    }

    private final Set<String> fingerprints = new HashSet<>();

    private BaselineFilter() {}

    /** Load a baseline from a SARIF or Fathom-JSON file. */
    public static BaselineFilter loadFrom(Path file) throws IOException {
        Objects.requireNonNull(file, "file");
        BaselineFilter bf = new BaselineFilter();
        try (var r = new InputStreamReader(
                Files.newInputStream(file), StandardCharsets.UTF_8)) {
            JsonElement root = JsonParser.parseReader(r);
            if (root == null || root.isJsonNull()) {
                return bf;  // empty baseline
            }
            JsonObject obj = root.getAsJsonObject();
            // R122 SARIF shape: runs[].results[]
            if (obj.has("runs")) {
                JsonArray runs = obj.getAsJsonArray("runs");
                for (JsonElement re : runs) {
                    JsonObject run = re.getAsJsonObject();
                    if (run.has("results")) {
                        JsonArray results = run.getAsJsonArray("results");
                        for (JsonElement rse : results) {
                            Fingerprint fp = fingerprintFromSarifResult(
                                    rse.getAsJsonObject());
                            if (fp != null) bf.fingerprints.add(fp.key());
                        }
                    }
                }
            }
            // Fathom aggregate-JSON / NDJSON preamble shape:
            // { "issues": [...] } (Fathom's NdjsonEmitter). The
            // stream is line-delimited; we already read the whole
            // file, so we walk both shapes:
            if (obj.has("issues")) {
                JsonArray issues = obj.getAsJsonArray("issues");
                for (JsonElement ie : issues) {
                    Fingerprint fp = fingerprintFromFathomIssue(
                            ie.getAsJsonObject());
                    if (fp != null) bf.fingerprints.add(fp.key());
                }
            }
        }
        return bf;
    }

    /** Empty baseline (no suppression). Equivalent to not
     *  passing {@code --baseline} at all. */
    public static BaselineFilter empty() {
        return new BaselineFilter();
    }

    /**
     * Returns true if {@code ruleId, filePath, startLine} is
     * present in the baseline. File path comparison is
     * case-insensitive and normalises {@code /} vs {@code \}
     * so that reports generated on different OSes match.
     */
    public boolean matches(String ruleId, String filePath, int startLine) {
        if (fingerprints.isEmpty()) return false;
        return fingerprints.contains(
                fingerprintKey(stripFathomPrefix(ruleId), filePath, startLine));
    }

    /** Drop-in convenience used by the runner. */
    public boolean shouldSuppress(io.github.maijunsec.fathom.reporter.Finding f) {
        if (f == null) return false;
        var loc = f.location();
        if (loc == null) return false;
        return matches(
                f.ruleId() == null ? "" : stripFathomPrefix(f.ruleId()),
                loc.file() == null ? "" : normalizePath(loc.file()),
                loc.startLine());
    }

    // ────────────────────── internals ──────────────────────

    private static String fingerprintKey(String ruleId, String filePath, int startLine) {
        return (ruleId == null ? "" : ruleId) + "|"
                + (filePath == null ? "" : normalizePath(filePath)) + "|"
                + startLine;
    }

    private static Fingerprint fingerprintFromSarifResult(JsonObject r) {
        if (r == null) return null;
        String ruleId = r.has("ruleId") && !r.get("ruleId").isJsonNull()
                ? r.get("ruleId").getAsString() : "";
        // SARIF ruleId is the UPPER_SNAKE_CASE name; we don't
        // need to expand UUIDs since the new run uses the same
        // contract.
        JsonArray locs = r.has("locations") ? r.getAsJsonArray("locations") : null;
        if (locs == null || locs.isEmpty()) {
            return new Fingerprint(stripFathomPrefix(ruleId), "", 0);
        }
        JsonObject pl = locs.get(0).getAsJsonObject()
                .getAsJsonObject("physicalLocation");
        String path = pl != null && pl.has("artifactLocation")
                ? pl.getAsJsonObject("artifactLocation").get("uri").getAsString()
                : "";
        int line = pl != null && pl.has("region")
                ? pl.getAsJsonObject("region").get("startLine").getAsInt()
                : 0;
        // Normalise the path at construction so all stored
        // fingerprints share one form (lowercase, POSIX-style,
        // file:/// stripped). The query side runs the same
        // normalisation, so the two forms always agree.
        return new Fingerprint(stripFathomPrefix(ruleId),
                normalizePath(path), line);
    }

    private static Fingerprint fingerprintFromFathomIssue(JsonObject r) {
        if (r == null) return null;
        String ruleId = r.has("ruleId") && !r.get("ruleId").isJsonNull()
                ? r.get("ruleId").getAsString() : "";
        JsonObject loc = r.has("location") ? r.getAsJsonObject("location") : null;
        String path = "";
        int line = 0;
        if (loc != null) {
            if (loc.has("filePath") && !loc.get("filePath").isJsonNull()) {
                path = loc.get("filePath").getAsString();
            }
            if (loc.has("range") && !loc.get("range").isJsonNull()) {
                JsonObject range = loc.getAsJsonObject("range");
                if (range.has("startLine") && !range.get("startLine").isJsonNull()) {
                    line = range.get("startLine").getAsInt();
                }
            }
        }
        return new Fingerprint(stripFathomPrefix(ruleId),
                normalizePath(path), line);
    }

    /** Legacy Fathom ruleId form is "fathom:CWE-XXX" or
     *  "fathom:RuleName"; baseline comparison strips the
     *  "fathom:" prefix so R113/R122 outputs match. */
    private static String stripFathomPrefix(String s) {
        if (s == null) return "";
        return s.startsWith("fathom:") ? s.substring("fathom:".length()) : s;
    }

    private static String normalizePath(String p) {
        if (p == null) return "";
        // URI-style "file:///abs/path" prefix (SARIF); strip
        // the scheme to compare against Fathom's plain
        // absolute paths.
        String s = p;
        if (s.startsWith("file:///")) {
            s = s.substring("file:///".length());
            // Windows: "file:///C:/x" -> "C:/x"; POSIX: "file:///x" -> "x"
            if (s.length() >= 2 && s.charAt(0) >= 'A' && s.charAt(0) <= 'Z'
                    && s.charAt(1) == ':') {
                // leave the drive letter intact
            } else if (!s.startsWith("/")) {
                s = "/" + s;
            }
        }
        return s.replace('\\', '/').toLowerCase(Locale.ROOT);
    }
}
