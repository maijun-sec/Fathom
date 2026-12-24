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
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * R113 CLI smoke tests: verify the help / version flags
 * work, the YAML config loads, and an unknown flag fails
 * predictably.
 *
 * <p>End-to-end scans against a real C file are left to
 * the Juliet CWE-level suite (fathom-dfa); this class
 * only exercises the argument-parsing + early-config
 * surface, which is small and stable.</p>
 */
class ScanMainCliTest {

    @Test
    void helpFlagPrintsUsageAndReturnsZero() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = ScanMain.run(
                new String[]{"--help"},
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        assertEquals(0, code);
        String text = out.toString(StandardCharsets.UTF_8);
        assertTrue(text.contains("Usage:"), "expected usage text, got: " + text);
        assertTrue(text.contains("--rule"), "expected --rule in usage");
        assertTrue(text.contains("--input"), "expected --input in usage");
    }

    @Test
    void versionFlagPrintsVersionAndReturnsZero() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = ScanMain.run(
                new String[]{"--version"},
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        assertEquals(0, code);
        String text = out.toString(StandardCharsets.UTF_8);
        assertTrue(text.contains("fathom-scan"), "expected version banner, got: " + text);
    }

    @Test
    void unknownFlagReturnsOne() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = ScanMain.run(
                new String[]{"--no-such-flag"},
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        assertEquals(1, code);
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("unknown flag"));
    }

    @Test
    void missingInputReturnsOne() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = ScanMain.run(
                new String[]{},
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        assertEquals(1, code);
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("missing input"));
    }

    @Test
    void yamlConfigLoadsAndExposesRules(@TempDir Path tmp) throws Exception {
        Path yaml = tmp.resolve("fathom.yaml");
        Files.writeString(yaml, """
                input: ./src
                languageStandard: c11
                """);
        // The YAML's `rules:` list is for which rules to
        // ENABLE, not which to register. With no rules
        // section, the registry holds all 14 built-ins + 1
        // alias (15 entries).
        ScanConfig.Builder b = ScanConfig.loadFromYaml(yaml);
        ScanConfig cfg = b.build();
        assertNotNull(cfg);
        // The loader should have picked up `input` and
        // `languageStandard` from the YAML.
        assertEquals(Path.of("./src"), cfg.input());
        assertEquals("c11", cfg.languageStandard());
        // All built-in rules are registered; nothing is
        // explicitly enabled, so the runner uses them all.
        assertTrue(cfg.rules().size() >= 14,
                "expected at least 14 built-in rules, got: "
                        + cfg.rules().size());
    }
}
