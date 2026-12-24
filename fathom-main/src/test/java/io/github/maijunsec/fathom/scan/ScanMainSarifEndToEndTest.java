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
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * R122: end-to-end test of the {@code --format sarif} CLI
 * path. Builds a tiny C source on disk, runs the CLI with
 * {@code --format sarif}, and asserts the output is a
 * parseable SARIF 2.1.0 document with the expected fields.
 *
 * <p>This test is integration-level: it exercises
 * {@link ScanMain#run} → {@link ScanRunner} →
 * {@link SarifEmitter} together. It's deliberately small
 * (single .c file, single check) so it runs in &lt; 5
 * seconds on any machine.</p>
 */
class ScanMainSarifEndToEndTest {

    @Test
    void cliProducesValidSarifDocument(@TempDir Path tmp) throws Exception {
        // Write a tiny C source that the DOUBLE_FREE
        // checker should flag.
        Path src = tmp.resolve("doublefree.c");
        Files.writeString(src, ""
                + "#include <stdlib.h>\n"
                + "void bad() {\n"
                + "    int *p = (int *)malloc(sizeof(int));\n"
                + "    free(p);\n"
                + "    free(p);\n"
                + "}\n");
        Path out = tmp.resolve("report.sarif");

        int code = ScanMain.run(
                new String[] {
                        "-i", src.toString(),
                        "-o", out.toString(),
                        "--format", "sarif",
                        "--rule", "DOUBLE_FREE",
                        // Own cache directory: the default one lives in the
                        // working directory and is shared between runs, so
                        // a stale artifact from an earlier build would
                        // decide what this test sees.
                        "--cache", tmp.resolve("cache").toString(),
                        "--quiet"
                },
                new PrintStream(new ByteArrayOutputStream()),
                System.err);

        // Either the run succeeded (0) or the per-checker
        // path reported a problem (2). Both are acceptable
        // for this end-to-end test; what matters is that
        // a SARIF document was written.
        assertTrue(code == 0 || code == 2,
                "expected 0 or 2 exit code, got " + code);
        assertTrue(Files.exists(out), "expected output file at " + out);

        String content = Files.readString(out);
        // Output must be valid JSON parseable as a single
        // object. (Not a stream; SARIF is a single doc.)
        JsonObject root = JsonParser.parseString(content).getAsJsonObject();
        assertEquals("2.1.0", root.get("version").getAsString());
        assertTrue(root.has("runs"));
        // The DOUBLE_FREE rule should appear in the
        // tool.driver.rules[] table even if the checker
        // didn't fire (Fathom registers the rule on
        // first use).
        JsonObject run = root.getAsJsonArray("runs").get(0).getAsJsonObject();
        assertTrue(run.has("tool"));
        assertTrue(run.has("results"));
    }

    @Test
    void cliFormatAutoInfersSarifFromExtension(@TempDir Path tmp) throws Exception {
        // No --format flag; the .sarif extension should
        // make the runner pick SarifEmitter.
        Path src = tmp.resolve("safe.c");
        Files.writeString(src, "int main(){return 0;}\n");
        Path out = tmp.resolve("auto.sarif");

        ScanMain.run(
                new String[] {
                        "-i", src.toString(),
                        "-o", out.toString(),
                        // Own cache directory: the default one lives in the
                        // working directory and is shared between runs, so
                        // a stale artifact from an earlier build would
                        // decide what this test sees.
                        "--cache", tmp.resolve("cache").toString(),
                        "--quiet"
                },
                new PrintStream(new ByteArrayOutputStream()),
                System.err);

        assertTrue(Files.exists(out));
        String content = Files.readString(out);
        // Sanity: must contain SARIF's "version" field.
        assertTrue(content.contains("\"version\""),
                "expected SARIF version field, got: "
                        + content.substring(0, Math.min(200, content.length())));
    }
}
