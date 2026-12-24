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

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * R307 probe: the MISRA standard profile, end to end through the scan
 * runner.
 *
 * <p>Three scans of the same source:</p>
 * <ol>
 *   <li>the default scan - the baseline every other scan is compared
 *       against;</li>
 *   <li>the scan with {@code --standard misra-cpp-2023} - the MISRA
 *       profile, in which the built-in rules the MISRA rules stand for
 *       are replaced;</li>
 *   <li>the scan with {@code --rule MISRACPP_4_1_3} - one MISRA rule
 *       on its own.</li>
 * </ol>
 *
 * <p>It prints the rules the report advertises and the ids of the
 * findings, so that a diff between two sides says what changed.</p>
 */
public final class ProbeR307MisraStandard {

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

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("r307-probe-");
        Path src = dir.resolve("case.c");
        Files.writeString(src, SOURCE, StandardCharsets.UTF_8);

        scan(dir, src, "default", new String[]{});
        scan(dir, src, "standard", new String[]{
                "--standard", "misra-cpp-2023"});
        scan(dir, src, "one-rule", new String[]{
                "--rule", "MISRACPP_4_1_3"});
        scan(dir, src, "unknown-standard", new String[]{
                "--standard", "no-such-standard"});
    }

    private static void scan(Path dir, Path src, String tag, String[] extra)
            throws Exception {
        Path report = dir.resolve(tag + ".ndjson");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        String[] argv = new String[extra.length + 7];
        argv[0] = "-i";
        argv[1] = src.toString();
        argv[2] = "--frontend";
        argv[3] = "cdt";
        argv[4] = "-o";
        argv[5] = report.toString();
        argv[6] = "--no-cache";
        System.arraycopy(extra, 0, argv, 7, extra.length);
        int code = ScanMain.run(argv,
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        System.out.println("=== " + tag + " (exit " + code + ") ===");
        String e = err.toString(StandardCharsets.UTF_8);
        for (String line : e.split("\n")) {
            if (line.isBlank()) continue;
            if (line.startsWith("Picked up")) continue;
            System.out.println("stderr: " + line);
        }
        if (!Files.exists(report)) {
            System.out.println("(no report)");
            return;
        }
        String content = Files.readString(report, StandardCharsets.UTF_8);
        for (String line : content.split("\n")) {
            if (line.isBlank()) continue;
            System.out.println(line);
        }
    }
}
