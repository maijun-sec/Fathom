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
package io.github.maijunsec.fathom.cdtparser.project;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

/**
 * Standard CLI entry point of the project-level C/C++ parser.
 *
 * <h2>Usage</h2>
 * <pre>
 *   mvn -pl cdt-parser-demo exec:java \
 *       -Dexec.mainClass=io.github.maijunsec.fathom.cdtparser.project.ProjectParserMain \
 *       -Dexec.args="&lt;input&gt; [options]"
 * </pre>
 *
 * <p>Or after packaging:</p>
 * <pre>
 *   java -cp cdt-parser-demo-1.0.0-SNAPSHOT-standalone.jar \
 *        io.github.maijunsec.fathom.cdtparser.project.ProjectParserMain &lt;input&gt; [options]
 * </pre>
 *
 * <h2>Arguments</h2>
 * <ul>
 *   <li>{@code <input>} &mdash; a folder or a {@code compile_commands.json}
 *       file. When omitted, defaults to {@code user.dir}.</li>
 *   <li>{@code --std=<standard>} &mdash; e.g. {@code c++17}, {@code c++20},
 *       {@code c11}. Default: {@code c++17}.</li>
 *   <li>{@code --no-modeled-system-headers} &mdash; disable the forced
 *       include of modeled system headers (for debugging).</li>
 *   <li>{@code --no-build-config} &mdash; disable CMake / Makefile
 *       extraction. By default, the parser scans every
 *       {@code CMakeLists.txt} and {@code *.cmake} (as well as
 *       {@code Makefile} etc.) under the project root and extracts
 *       {@code include_directories()} / {@code add_definitions()} /
 *       {@code set(CMAKE_CXX_STANDARD ...)} /
 *       {@code target_*_directories()} /
 *       {@code target_*_definitions()} and feeds them into each TU's
 *       scanner info.</li>
 *   <li>{@code --skip=dir1,dir2,...} &mdash; additional directories to
 *       exclude during scanning (case-insensitive exact match).</li>
 *   <li>{@code --parallel} &mdash; parse TUs concurrently.</li>
 *   <li>{@code --define=NAME[=VALUE]} &mdash; add a preprocessor definition.</li>
 *   <li>{@code -I<path>} &mdash; add an extra include path (repeatable).</li>
 * </ul>
 *
 * <p>The output is a call to {@link ProjectSummary#printReport} followed by
 * the process exit code: 0 when at least one TU parsed OK, otherwise 1.</p>
 */
public final class ProjectParserMain {

    private ProjectParserMain() {}

    public static void main(String[] args) {
        CliArgs cli = CliArgs.parse(args);
        ParseOptions.Builder b = new ParseOptions.Builder()
            .languageStandard(cli.languageStandard)
            .useModeledSystemHeaders(!cli.noModeledHeaders)
            .useBuildConfig(!cli.noBuildConfig)
            .parallel(cli.parallel)
            .progressSink((parsed, total, file) -> {
                if ((parsed % 50) == 0 || parsed == total) {
                    System.out.printf("[%d/%d] %s%n", parsed, total, file);
                }
            });
        if (!cli.skipCsv.isEmpty()) b.skip(cli.skipCsv);
        for (var d : cli.defines) b.define(d.name, d.value);
        for (String inc : cli.extraIncludes) b.extraIncludePaths(cli.extraIncludes);

        ParseOptions options = b.build();
        Path input = cli.input != null ? cli.input : Paths.get(System.getProperty("user.dir"));

        try {
            System.out.println("[project-parser] input = " + input);
            System.out.println("[project-parser] mode  = auto-detect (folder vs compile_commands.json)");
            System.out.println("[project-parser] std   = " + options.languageStandard());
            System.out.println("[project-parser] modelled system headers = " + options.useModeledSystemHeaders());
            ProjectSummary summary = CdtProjectParser.parse(input, options);
            summary.printReport(System.out);
            // Exit code: 0 when at least one TU parsed cleanly.
            System.exit(summary.okCount() > 0 ? 0 : 1);
        } catch (Exception ex) {
            System.err.println("[project-parser] FATAL: " + ex.getMessage());
            ex.printStackTrace();
            System.exit(2);
        }
    }

    // ------------------------------------------------------------------
    // Minimal CLI parsing (no external library; the project POM
    // intentionally avoids picocli/args4j).
    // ------------------------------------------------------------------

    private static final class CliArgs {
        Path input;
        String languageStandard = "c++17";
        boolean noModeledHeaders = false;
        boolean noBuildConfig = false;
        boolean parallel = false;
        String skipCsv = "";
        List<NameValue> defines = new java.util.ArrayList<>();
        List<String> extraIncludes = new java.util.ArrayList<>();

        static CliArgs parse(String[] argv) {
            CliArgs out = new CliArgs();
            for (int i = 0; i < argv.length; i++) {
                String a = argv[i];
                if (a == null || a.isEmpty()) continue;
                if (a.startsWith("--std=")) {
                    out.languageStandard = a.substring("--std=".length());
                } else if (a.equals("--no-modeled-system-headers")) {
                    out.noModeledHeaders = true;
                } else if (a.equals("--no-build-config")) {
                    out.noBuildConfig = true;
                } else if (a.equals("--parallel")) {
                    out.parallel = true;
                } else if (a.startsWith("--skip=")) {
                    out.skipCsv = a.substring("--skip=".length());
                } else if (a.startsWith("--define=")) {
                    String body = a.substring("--define=".length());
                    int eq = body.indexOf('=');
                    if (eq < 0) out.defines.add(new NameValue(body, "1"));
                    else out.defines.add(new NameValue(body.substring(0, eq), body.substring(eq + 1)));
                } else if (a.startsWith("-I") && a.length() > 2) {
                    out.extraIncludes.add(a.substring(2));
                } else if (a.equals("-I") && i + 1 < argv.length) {
                    out.extraIncludes.add(argv[++i]);
                } else if (out.input == null) {
                    out.input = Paths.get(a);
                } else {
                    // Unknown extra positional argument: ignored but warned.
                    System.err.println("[project-parser] warning: unknown argument: " + a);
                }
            }
            return out;
        }
    }

    private static final class NameValue {
        final String name, value;
        NameValue(String n, String v) { this.name = n; this.value = v; }
    }
}
