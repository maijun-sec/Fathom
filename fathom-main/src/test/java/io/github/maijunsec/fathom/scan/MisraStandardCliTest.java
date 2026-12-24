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
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * R307: the MISRA C++:2023 data-flow rules, end to end through the
 * scan runner.
 *
 * <p>R306 made the rules configurable; this round makes them
 * <em>reachable</em>. A rule the runner cannot select is a rule nobody
 * can measure, so the gate pins three things:</p>
 * <ol>
 *   <li>the rules are known to the registry - a finding that carries a
 *       MISRA section resolves back to a rule with a stable id;</li>
 *   <li>the rules are off by default, and a scan that does not ask for
 *       them does not advertise them, so the default report is the
 *       report it always was;</li>
 *   <li>a scan that asks for the standard reports the defects under
 *       the MISRA sections, and a scan that asks for one rule runs
 *       that rule.</li>
 * </ol>
 *
 * <p>The gate uses only the CLI and the configuration's own API, so it
 * compiles against the runner before this change - where it fails,
 * because the runner knew neither the rules nor the standard.</p>
 */
class MisraStandardCliTest {

    /** A source with a tainted flow and a use-after-free. */
    private static final String SOURCE = ""
            + "#include <stdlib.h>\n"
            + "#include <unistd.h>\n"
            + "extern int system(char *command);\n"
            + "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern void *malloc(unsigned long n);\n"
            + "extern void free(void *p);\n"
            + "void taint_case(void) {\n"
            + "    char buf[64];\n"
            + "    read(0, buf, 64);\n"
            + "    system(buf);\n"
            + "}\n"
            + "void uaf_case(void) {\n"
            + "    char *p = (char *)malloc(10);\n"
            + "    free(p);\n"
            + "    char c = *p;\n"
            + "    (void)c;\n"
            + "}\n";

    // ─────────────────── the registry ───────────────────

    @Test
    void theMisraRulesAreKnownToTheRegistry() {
        ScanConfig cfg = ScanConfig.builder().input(Path.of(".")).build();
        for (String name : List.of("MISRACPP_0_3_2", "MISRACPP_4_1_3",
                "MISRACPP_6_8_1", "MISRACPP_11_6_2")) {
            assertNotNull(cfg.rules().byName(name).orElse(null),
                    "the rule " + name + " must be known to the registry, or "
                            + "a finding that carries a MISRA section has no "
                            + "rule to resolve to");
        }
    }

    @Test
    void theMisraRulesAreOffByDefault() {
        ScanConfig cfg = ScanConfig.builder().input(Path.of(".")).build();
        io.github.maijunsec.fathom.dfa.rule.RuleDef def =
                cfg.rules().byName("MISRACPP_4_1_3").orElse(null);
        assertNotNull(def, "the MISRA rules must be known to the registry");
        assertFalse(def.enabled(),
                "a MISRA rule must not run in a scan that did not ask for "
                        + "it");
    }

    // ─────────────────── the command line ───────────────────

    @Test
    void anUnknownStandardIsRejected(@TempDir Path tmp) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = ScanMain.run(
                new String[]{"--standard", "no-such-standard",
                        "-i", source(tmp).toString(), "--frontend", "cdt"},
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        assertEquals(1, code, "an unknown standard must be rejected");
        assertTrue(err.toString(StandardCharsets.UTF_8)
                        .contains("unknown standard"),
                "expected the reason on stderr, got: "
                        + err.toString(StandardCharsets.UTF_8));
    }

    @Test
    void theStandardIsAccepted(@TempDir Path tmp) throws Exception {
        Path src = source(tmp);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = ScanMain.run(
                new String[]{"--standard", "misra-cpp-2023",
                        "-i", src.toString(), "--frontend", "cdt",
                        "-o", tmp.resolve("misra.ndjson").toString(),
                        "--no-cache", "-q"},
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        assertEquals(0, code, "expected exit 0; stderr: "
                + err.toString(StandardCharsets.UTF_8));
    }

    @Test
    void aMisraRuleCanBeNamedOnTheCommandLine(@TempDir Path tmp)
            throws Exception {
        Path src = source(tmp);
        Path report = tmp.resolve("one.ndjson");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = ScanMain.run(
                new String[]{"--rule", "MISRACPP_4_1_3",
                        "-i", src.toString(), "--frontend", "cdt",
                        "-o", report.toString(), "--no-cache", "-q"},
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        assertEquals(0, code, "expected exit 0; stderr: "
                + err.toString(StandardCharsets.UTF_8));
        List<String> names = ruleNames(report);
        assertEquals(List.of("MISRACPP_4_1_3"), names,
                "a scan that names one rule runs that rule and reports "
                        + "under it");
    }

    // ─────────────────── the report ───────────────────

    @Test
    void theDefaultScanDoesNotAdvertiseTheMisraRules(@TempDir Path tmp)
            throws Exception {
        Path src = source(tmp);
        Path report = tmp.resolve("default.ndjson");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = ScanMain.run(
                new String[]{"-i", src.toString(), "--frontend", "cdt",
                        "-o", report.toString(), "--no-cache", "-q"},
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        assertEquals(0, code, "expected exit 0; stderr: "
                + err.toString(StandardCharsets.UTF_8));
        for (String name : ruleNames(report)) {
            assertFalse(name.startsWith("MISRACPP_"),
                    "the default scan must not advertise the MISRA rules, "
                            + "but it advertises " + name);
        }
    }

    @Test
    void theStandardReportsTheDefectsUnderTheMisraSections(@TempDir Path tmp)
            throws Exception {
        Path src = source(tmp);
        Path report = tmp.resolve("misra.ndjson");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = ScanMain.run(
                new String[]{"--standard", "misra-cpp-2023",
                        "-i", src.toString(), "--frontend", "cdt",
                        "-o", report.toString(), "--no-cache", "-q"},
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        assertEquals(0, code, "expected exit 0; stderr: "
                + err.toString(StandardCharsets.UTF_8));
        List<String> findingNames = findingRuleNames(report);
        assertTrue(findingNames.contains("MISRACPP_4_1_3"),
                "expected a MISRA undefined-behaviour finding, got: "
                        + findingNames);
        assertTrue(findingNames.contains("MISRACPP_6_8_1"),
                "expected a MISRA object-lifetime finding, got: "
                        + findingNames);
        assertFalse(findingNames.contains("TAINT"),
                "the built-in taint rule must not report beside its MISRA "
                        + "version, got: " + findingNames);
        assertFalse(findingNames.contains("USE_AFTER_FREE"),
                "the built-in use-after-free rule must not report beside "
                        + "its MISRA version, got: " + findingNames);
    }

    // ─────────────────── helpers ───────────────────

    private Path source(Path tmp) throws Exception {
        Path src = tmp.resolve("case.c");
        Files.writeString(src, SOURCE, StandardCharsets.UTF_8);
        return src;
    }

    /** The rules the report advertises. */
    private static List<String> ruleNames(Path report) throws Exception {
        JsonArray rules = header(report).getAsJsonArray("rules");
        List<String> out = new ArrayList<>();
        for (int i = 0; i < rules.size(); i++) {
            out.add(rules.get(i).getAsJsonObject().get("name").getAsString());
        }
        return out;
    }

    /** The rule names the findings carry. */
    private static List<String> findingRuleNames(Path report) throws Exception {
        List<String> out = new ArrayList<>();
        for (String line : Files.readAllLines(report, StandardCharsets.UTF_8)) {
            if (line.isBlank()) continue;
            JsonObject o = JsonParser.parseString(line).getAsJsonObject();
            if (o.has("ruleName")) out.add(o.get("ruleName").getAsString());
        }
        return out;
    }

    /** The report's header line. */
    private static JsonObject header(Path report) throws Exception {
        for (String line : Files.readAllLines(report, StandardCharsets.UTF_8)) {
            if (line.isBlank()) continue;
            JsonObject o = JsonParser.parseString(line).getAsJsonObject();
            if ("header".equals(o.get("type").getAsString())) return o;
        }
        throw new IllegalStateException("no header in " + report);
    }
}
