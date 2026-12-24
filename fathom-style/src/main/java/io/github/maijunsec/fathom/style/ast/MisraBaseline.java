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
package io.github.maijunsec.fathom.style.ast;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.rules.RuleStandardsRegistry;
import io.github.maijunsec.fathom.rules.StandardRef;

/**
 * The AST rule baseline over the MISRA C++:2023 example corpus.
 *
 * <p>The corpus lives in {@code fathom-rules/docs/misra-cpp-2023/testcases}
 * and holds one file per standard section, named after the section
 * ({@code 5.13.3.cpp}). Each file marks its non-compliant instances with a
 * {@code // Non-compliant} comment and its compliant ones with
 * {@code // Compliant}, so the file carries its own expected counts.</p>
 *
 * <p>The baseline has three numbers per rule:</p>
 * <ul>
 *   <li><b>expected</b> - the number of non-compliant <em>instances</em> in the
 *       file. An instance is a non-compliant <em>block</em>: a marker that sits
 *       on a line of its own introduces the block below it, and that block runs
 *       until the next marker. A block does not have to hold code - some
 *       clauses demonstrate an absence, a file without an include guard for
 *       instance, and then the instance is the file itself. The section header
 *       at the top of the file carries the same words without being a marker,
 *       so a plain marker count is one too high;</li>
 *   <li><b>actual</b> - the number of findings the rule produced;</li>
 *   <li><b>onCompliant</b> - the number of findings that landed inside a
 *       compliant block. This is the false-positive axis, and it is the number
 *       that matters even when the counts do not line up exactly.</li>
 * </ul>
 *
 * <p>Which rule covers which section is read from the standards registry, so
 * the measurement uses the same mapping the findings carry. Several rules may
 * cover the same section - the standard is one rule per requirement while the
 * catalogue is one rule per detectable shape - and each of them is measured
 * against that section's file.</p>
 *
 * <p>A rule with no example file has no ground truth here; it is counted as
 * "no example" rather than as a miss.</p>
 */
public final class MisraBaseline {

    /** The example corpus, relative to the repository root. */
    public static final String TESTCASES_RELATIVE =
            "fathom-rules/docs/misra-cpp-2023/testcases";

    /** The standards registry, relative to the repository root. */
    public static final String STANDARDS_RELATIVE =
            "fathom-rules/src/main/resources/ast-standards.properties";

    /** The standard the sections belong to. */
    public static final String STANDARD_ID = "misra-cpp-2023";

    private static final Pattern NON_COMPLIANT =
            Pattern.compile("non-compliant", Pattern.CASE_INSENSITIVE);
    private static final Pattern COMPLIANT =
            Pattern.compile("compliant", Pattern.CASE_INSENSITIVE);

    private MisraBaseline() {}

    /** One rule's measurement. */
    public static final class Row {
        public final String ruleId;
        public final String section;
        public final int expected;
        public int actual;
        public int onCompliant;

        Row(String ruleId, String section, int expected) {
            this.ruleId = ruleId;
            this.section = section;
            this.expected = expected;
        }
    }

    /** The whole measurement. */
    public static final class Result {
        public final List<Row> rows = new ArrayList<>();
        public int exact;
        public int over;
        public int under;
        public int withFalsePositives;
        public int noExample;
    }

    /**
     * The rules that claim each MISRA C++:2023 section.
     *
     * <p>Read from the standards registry, which is the same mapping the
     * findings carry.</p>
     */
    public static Map<String, List<String>> sectionsByRule(
            RuleStandardsRegistry registry) {
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (String ruleId : registry.ruleIds()) {
            for (StandardRef ref : registry.standardsFor(ruleId)) {
                if (!STANDARD_ID.equals(ref.id())) continue;
                out.computeIfAbsent(ref.section(), k -> new ArrayList<>()).add(ruleId);
            }
        }
        return out;
    }

    /**
     * A block of the example file that the markers describe.
     *
     * <p>{@code compliant} tells whether the block is the compliant example
     * or the non-compliant one; {@code lines} holds the lines the block
     * covers, so that a finding can be placed inside it.</p>
     */
    public static final class Region {
        private boolean compliant;
        private final Set<Integer> lines = new LinkedHashSet<>();

        Region(boolean compliant) {
            this.compliant = compliant;
        }

        /** Whether the block is the compliant example of the clause. */
        public boolean compliant() {
            return compliant;
        }

        /** The lines the block covers. */
        public Set<Integer> lines() {
            return lines;
        }
    }

    /**
     * The blocks the markers of an example file describe.
     *
     * <p>The corpus writes an instance in one of two ways. A caption on a
     * line of its own introduces the block below it, and that block runs
     * until the next caption. A marker that shares its line with code
     * annotates that code: inside a captioned block it refines the same
     * construct, so it does not add an instance, and on its own it is an
     * instance of one line.</p>
     *
     * <p>The header of the file is the leading comment block, and it carries
     * the text of the clause - which often contains the word "compliant" -
     * so a marker in the header is prose and not a marker.</p>
     *
     * @param source the example file
     * @return the blocks, in file order
     */
    public static List<Region> regions(String source) {
        String[] lines = source.split("\r\n|\n|\r", -1);
        int header = headerEnd(lines);
        List<Region> regions = new ArrayList<>();
        Region block = null;
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            int at = line.indexOf("//");
            String code = at >= 0 ? line.substring(0, at) : line;
            boolean hasCode = !code.trim().isEmpty();
            boolean nonCompliant = NON_COMPLIANT.matcher(line).find();
            boolean compliant = !nonCompliant && COMPLIANT.matcher(line).find();
            if (!nonCompliant && !compliant) {
                if (block != null) {
                    block.lines.add(i + 1);
                }
                continue;
            }
            if (i < header) continue;
            if (!hasCode) {
                block = new Region(compliant);
                regions.add(block);
                continue;
            }
            if (block != null) {
                block.lines.add(i + 1);
                if (nonCompliant && block.compliant) block.compliant = false;
            } else {
                Region inline = new Region(compliant);
                inline.lines.add(i + 1);
                regions.add(inline);
            }
        }
        return regions;
    }

    /** The end of the leading comment block, which is the header of the file. */
    private static int headerEnd(String[] lines) {
        for (int i = 0; i < lines.length; i++) {
            if (!lines[i].trim().startsWith("//")) return i;
        }
        return lines.length;
    }

    /**
     * The number of non-compliant instances in a source text.
     *
     * <p>An instance is a non-compliant block. A block does not have to hold
     * code: some clauses demonstrate an absence - a file without an include
     * guard, for instance - and the instance is the file itself.</p>
     */
    public static int countExpected(String source) {
        int n = 0;
        for (Region region : regions(source)) {
            if (!region.compliant) n++;
        }
        return n;
    }

    /** The lines of a source text that lie inside a compliant block. */
    public static Set<Integer> compliantLines(String source) {
        Set<Integer> out = new LinkedHashSet<>();
        for (Region region : regions(source)) {
            if (region.compliant) out.addAll(region.lines);
        }
        return out;
    }

    /**
     * Run every rule that claims a section over that section's example file.
     *
     * @param testcases the example corpus directory
     * @param registry  the standards registry
     */
    public static Result run(Path testcases, RuleStandardsRegistry registry)
            throws IOException {
        Result result = new Result();
        Map<String, List<String>> bySection = sectionsByRule(registry);
        Map<String, AstChecker> byRuleId = new LinkedHashMap<>();
        for (AstChecker c : new AstCheckerRegistry().builtins().enabledList()) {
            byRuleId.put(c.ruleId(), c);
        }

        List<Path> files = new ArrayList<>();
        try (java.util.stream.Stream<Path> walk = Files.list(testcases)) {
            walk.filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().endsWith(".cpp"))
                    .forEach(files::add);
        }
        files.sort(Path::compareTo);

        for (Path file : files) {
            String name = file.getFileName().toString();
            String section = name.substring(0, name.length() - 4);
            List<String> ruleIds = bySection.get(section);
            if (ruleIds == null || ruleIds.isEmpty()) {
                result.noExample++;
                continue;
            }
            String source = Files.readString(file, StandardCharsets.UTF_8);
            int expected = countExpected(source);
            Set<Integer> compliant = compliantLines(source);

            IASTTranslationUnit tu;
            try {
                tu = AstParser.parse(source);
            } catch (RuntimeException ex) {
                result.rows.add(new Row(String.join(",", ruleIds), section, expected));
                continue;
            }
            for (String ruleId : ruleIds) {
                AstChecker rule = byRuleId.get(ruleId);
                if (rule == null) {
                    result.noExample++;
                    continue;
                }
                Row row = new Row(ruleId, section, expected);
                // A context per rule: the findings list of a context accumulates,
                // so a shared context would hand every rule the findings of the
                // rules that ran before it and make them look like they fired
                // on their own.
                StyleContext ctx = new StyleContext(tu, file.toString(), source);
                new AstDispatcher().register(rule).run(ctx);
                for (Finding f : ctx.findings()) {
                    row.actual++;
                    if (f.location() != null
                            && compliant.contains(f.location().startLine())) {
                        row.onCompliant++;
                    }
                }
                result.rows.add(row);
                if (row.onCompliant > 0) result.withFalsePositives++;
                if (row.actual == row.expected) result.exact++;
                else if (row.actual > row.expected) result.over++;
                else result.under++;
            }
        }
        return result;
    }

    /** The report: one line per rule, then the totals. */
    public static String report(Result r) {
        StringBuilder sb = new StringBuilder();
        sb.append(String.format("%-40s %-8s %8s %8s %10s%n",
                "rule", "section", "expected", "actual", "onCompliant"));
        for (Row row : r.rows) {
            sb.append(String.format("%-40s %-8s %8d %8d %10d%n",
                    row.ruleId, row.section, row.expected, row.actual, row.onCompliant));
        }
        sb.append("--- totals ---\n");
        sb.append("rules measured: ").append(r.rows.size()).append('\n');
        sb.append("exact match:   ").append(r.exact).append('\n');
        sb.append("over-firing:   ").append(r.over).append('\n');
        sb.append("under-firing:  ").append(r.under).append('\n');
        sb.append("with FP:       ").append(r.withFalsePositives).append('\n');
        sb.append("no example:    ").append(r.noExample).append('\n');
        return sb.toString();
    }

    public static void main(String[] args) throws Exception {
        Path root = Path.of(args.length > 0 ? args[0] : ".");
        Path testcases = root.resolve(TESTCASES_RELATIVE);
        RuleStandardsRegistry registry =
                RuleStandardsRegistry.loadFromResource("/ast-standards.properties");
        Result r = run(testcases, registry);
        System.out.println(report(r));
        if (args.length > 1) {
            Files.writeString(Path.of(args[1]), report(r), StandardCharsets.UTF_8);
        }
    }
}
