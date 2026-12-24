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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * R310: the AST rule set, reachable through the main scan entry point.
 *
 * <p>Until this round the 350 AST rules ran only through their own entry
 * point, {@code fathom-ast-scan}; the main scan could not reach them, so
 * a finding they produced had no rule to resolve to and the report could
 * not say which guideline it broke. This gate pins the three statements
 * that make the AST track part of a scan:</p>
 *
 * <ol>
 *   <li>a scan that does not ask for the AST track is unchanged - it
 *       neither runs the rules nor advertises them;</li>
 *   <li>a scan that asks for them reports the violations, each under its
 *       own rule, with a stable rule id;</li>
 *   <li>one AST rule can be selected on its own, by the content id the
 *       rule itself uses.</li>
 * </ol>
 *
 * <p>The gate uses only the command line, so it compiles against the
 * runner before this change - where it fails, because the runner knew
 * neither the rules nor the flag.</p>
 */
class R310AstRulesCliTest {

    /**
     * A C++ file that violates a spread of coding-standard rules.
     *
     * <p>The point is breadth, not one rule: the AST track has to reach
     * rules from several categories at once - lexical forms, control
     * flow, expressions and the preprocessor - in one file, in one scan,
     * and file each of them under its own rule.</p>
     */
    private static final String SOURCE = ""
            + "#define LIMIT 10\n"
            + "#define SCALE(x) x * 2\n"
            + "\n"
            + "namespace app {\n"
            + "\n"
            + "int classify(int value) {\n"
            + "    int result = 0;\n"
            + "    switch (value) {\n"
            + "    case 0:\n"
            + "        result = 1;\n"
            + "    case 1:\n"
            + "        result = 2;\n"
            + "        break;\n"
            + "    default:\n"
            + "        break;\n"
            + "    }\n"
            + "    if (result = 3) {\n"
            + "        return result;\n"
            + "    }\n"
            + "    goto done;\n"
            + "done:\n"
            + "    return result;\n"
            + "}\n"
            + "\n"
            + "int compute() {\n"
            + "    int total = 0;\n"
            + "    for (int i = 0; i < LIMIT; i++) {\n"
            + "        total += SCALE(i);\n"
            + "    }\n"
            + "    int octal = 0755;\n"
            + "    int magic = 42;\n"
            + "    int scaled = total * 1024;\n"
            + "    double ratio = total * 1.5;\n"
            + "    int cast = (int)ratio;\n"
            + "    return total + octal + magic + scaled + cast;\n"
            + "}\n"
            + "\n"
            + "}  // namespace app\n";

    // ─────────────────── the default scan is unchanged ───────────────────

    @Test
    void theDefaultScanDoesNotRunTheAstRules(@TempDir Path tmp)
            throws Exception {
        Path report = tmp.resolve("default.ndjson");
        int code = scan(tmp, report, new String[]{});
        assertEquals(0, code, "expected exit 0");
        for (String name : ruleNames(report)) {
            assertFalse(name.startsWith("AST_"),
                    "the default scan must not advertise the AST rules, "
                            + "but it advertises " + name);
        }
        for (String name : findingRuleNames(report)) {
            assertFalse(name.startsWith("AST_"),
                    "the default scan must not report the AST rules, "
                            + "but it reports " + name);
        }
    }

    // ─────────────────── the AST track runs ───────────────────

    @Test
    void theAstRulesRunWhenTheScanAsksForThem(@TempDir Path tmp)
            throws Exception {
        Path report = tmp.resolve("ast.ndjson");
        int code = scan(tmp, report, new String[]{"--ast-rules"});
        assertEquals(0, code, "expected exit 0");
        Set<String> advertised = ruleNames(report);
        assertTrue(advertised.contains("AST_OCTAL_CONSTANT"),
                "the report must advertise the octal-constant rule, got: "
                        + advertised);
        Set<String> reported = findingRuleNames(report);
        for (String rule : List.of("AST_OCTAL_CONSTANT",
                "AST_MAGIC_NUMBER",
                "AST_ASSIGNMENT_IN_CONDITION",
                "AST_GOTO_STATEMENT",
                "AST_C_STYLE_CAST",
                "AST_SWITCH_FALLTHROUGH",
                "AST_MACRO_PARAM_NOT_PARENTHESISED")) {
            assertTrue(reported.contains(rule),
                    "expected a finding under " + rule + ", got: " + reported);
        }
    }

    @Test
    void theAstTrackRunsBesideTheDataFlowTrack(@TempDir Path tmp)
            throws Exception {
        // The assignment in a condition is a defect both tracks see: the
        // AST rule says "the shape is wrong", the data-flow rule says
        // "the value is assigned instead of compared". The AST track
        // replaces nothing.
        Path report = tmp.resolve("both.ndjson");
        assertEquals(0, scan(tmp, report, new String[]{"--ast-rules"}),
                "expected exit 0");
        Set<String> reported = findingRuleNames(report);
        assertTrue(reported.contains("AST_ASSIGNMENT_IN_CONDITION"),
                "expected the AST rule, got: " + reported);
        assertTrue(reported.contains("ASSIGNING_INSTEAD_OF_COMPARING"),
                "expected the data-flow rule beside it, got: " + reported);
    }

    @Test
    void everyAstFindingCarriesAStableRuleId(@TempDir Path tmp)
            throws Exception {
        Path report = tmp.resolve("ast.ndjson");
        assertEquals(0, scan(tmp, report, new String[]{"--ast-rules"}),
                "expected exit 0");
        // The rule id in the report is the rule's UUID - the contract a
        // baseline file and a suppression file key on. A rule id that is
        // still the content-derived string would break both.
        int astFindings = 0;
        for (JsonObject o : findingObjects(report)) {
            String name = o.get("ruleName").getAsString();
            if (!name.startsWith("AST_")) continue;
            astFindings++;
            String ruleId = o.get("ruleId").getAsString();
            assertTrue(ruleId.matches(
                            "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                                    + "[0-9a-f]{4}-[0-9a-f]{12}"),
                    "the AST finding must carry its rule's UUID, got: "
                            + ruleId);
        }
        assertTrue(astFindings > 0,
                "the AST track must have produced findings");
    }

    @Test
    void oneAstRuleCanBeNamedOnItsOwn(@TempDir Path tmp) throws Exception {
        Path report = tmp.resolve("one.ndjson");
        int code = scan(tmp, report, new String[]{"--rule", "octal-constant"});
        assertEquals(0, code, "expected exit 0");
        Set<String> reported = findingRuleNames(report);
        assertTrue(reported.contains("AST_OCTAL_CONSTANT"),
                "expected the octal-constant finding, got: " + reported);
        assertFalse(reported.contains("AST_MAGIC_NUMBER"),
                "a scan that named one AST rule must not run the others, "
                        + "got: " + reported);
        for (String name : ruleNames(report)) {
            assertTrue(name.startsWith("AST_"),
                    "a scan that named one AST rule must advertise only the "
                            + "AST rules, but it advertises " + name);
        }
    }

    @Test
    void theAstRulesAreOffByDefault(@TempDir Path tmp) throws Exception {
        // A scan that names nothing runs the rules that are on. The AST
        // rules are off, so a scan that names one DFA rule must not also
        // report the AST track.
        Path report = tmp.resolve("dfa.ndjson");
        int code = scan(tmp, report,
                new String[]{"--rule", "NULL_POINTER_DEREFERENCE"});
        assertEquals(0, code, "expected exit 0");
        for (String name : findingRuleNames(report)) {
            assertFalse(name.startsWith("AST_"),
                    "the AST rules are off by default, but the scan reports "
                            + name);
        }
    }

    // ─────────────────── helpers ───────────────────

    /** Scan the case file with the given extra arguments. */
    private static int scan(Path tmp, Path report, String[] extra)
            throws Exception {
        Path src = tmp.resolve("case.cpp");
        Files.writeString(src, SOURCE, StandardCharsets.UTF_8);
        List<String> args = new ArrayList<>();
        args.add("-i");
        args.add(src.toString());
        args.add("--frontend");
        args.add("cdt");
        args.add("-o");
        args.add(report.toString());
        args.add("--no-cache");
        args.add("-q");
        for (String a : extra) args.add(a);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        return ScanMain.run(args.toArray(new String[0]),
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
    }

    /** The rules the report advertises. */
    private static Set<String> ruleNames(Path report) throws Exception {
        JsonArray rules = header(report).getAsJsonArray("rules");
        Set<String> out = new LinkedHashSet<>();
        for (int i = 0; i < rules.size(); i++) {
            out.add(rules.get(i).getAsJsonObject().get("name").getAsString());
        }
        return out;
    }

    /** The findings the report carries. */
    private static List<JsonObject> findingObjects(Path report)
            throws Exception {
        List<JsonObject> out = new ArrayList<>();
        for (String line : Files.readAllLines(report, StandardCharsets.UTF_8)) {
            if (line.isBlank()) continue;
            JsonObject o = JsonParser.parseString(line).getAsJsonObject();
            if (o.has("ruleId") && o.has("ruleName")) out.add(o);
        }
        return out;
    }

    /** The rule names the findings carry. */
    private static Set<String> findingRuleNames(Path report) throws Exception {
        Set<String> out = new LinkedHashSet<>();
        for (JsonObject o : findingObjects(report)) {
            out.add(o.get("ruleName").getAsString());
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

    /** The rule names are what a reader routes on. */
    @Test
    void theRuleNamesAreTheOnesTheReportUses(@TempDir Path tmp)
            throws Exception {
        Path report = tmp.resolve("ast.ndjson");
        assertEquals(0, scan(tmp, report, new String[]{"--ast-rules"}),
                "expected exit 0");
        assertNotNull(header(report).getAsJsonArray("rules"),
                "the report must carry its rules");
    }
}
