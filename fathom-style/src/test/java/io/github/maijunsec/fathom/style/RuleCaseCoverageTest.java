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
package io.github.maijunsec.fathom.style;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.style.ast.AstCheckerRegistry;

/**
 * The gate on the rule cases: every rule needs a positive case and a negative
 * case, and one of each is not enough.
 *
 * <p>A rule with a single positive case and a single negative case can pass
 * for the wrong reason: the positive case proves the rule fires somewhere,
 * and the negative case only proves it stays quiet on one shape. Two of each
 * forces the second case to be a different shape of the same weakness, which
 * is the only way a case says anything about the criterion rather than about
 * one example.</p>
 *
 * <p>The check reads the test sources rather than the compiled classes,
 * because what matters is what a test method <em>asserts</em>, and that is not
 * visible through reflection. It therefore counts, per rule, the assertions
 * of a non-zero number of findings (a positive case) and the assertions of
 * zero (a negative case).</p>
 *
 * <p>Two details decide whether the count means anything:</p>
 * <ul>
 *   <li>a case is bound to the checker its assertion names, so a test that
 *       drives two checkers cannot lend its cases to both of them;</li>
 *   <li>the method bodies are found by brace matching over a copy of the
 *       source in which the literals and the comments are blanked out, so a
 *       method whose signature carries a {@code throws} clause is still one
 *       method - a regular expression over the raw text mis-splits it, and
 *       the snippets under test are full of braces.</li>
 * </ul>
 */
class RuleCaseCoverageTest {

    /** The number of positive cases every rule needs. */
    private static final int REQUIRED_POSITIVE = 2;

    /** The number of negative cases every rule needs. */
    private static final int REQUIRED_NEGATIVE = 2;

    /** A checker a test method constructs. */
    private static final Pattern CHECKER =
            Pattern.compile("new\\s+([A-Z]\\w*Checker)\\s*\\(");

    /**
     * An asserted count, and the checker it names when it names one.
     */
    private static final Pattern ASSERTION = Pattern.compile(
            "assertEquals\\s*\\(\\s*(\\d+)\\s*,\\s*"
                    + "(?:count\\s*\\(\\s*new\\s+([A-Z]\\w*Checker)\\s*\\()?");

    /** The name of a test method. */
    private static final Pattern VOID = Pattern.compile("\\bvoid\\s+(\\w+)\\s*\\(");

    /** One rule and how many cases it has. */
    private record Coverage(String ruleId, List<String> positive,
                             List<String> negative) {

        /** The gap against the target, as a message. */
        String gap() {
            return ruleId + " has " + positive.size() + " positive case(s) "
                    + positive + " and " + negative.size() + " negative case(s) "
                    + negative;
        }
    }

    /** The repository root, found by walking up from the working directory. */
    private static Path repositoryRoot() {
        Path here = Paths.get(System.getProperty("user.dir", ".")).toAbsolutePath();
        for (Path candidate = here; candidate != null; candidate = candidate.getParent()) {
            if (Files.isDirectory(candidate.resolve("fathom-style")
                    .resolve("src").resolve("test").resolve("java"))) {
                return candidate;
            }
        }
        // The fallback the other tests in this module use.
        return Paths.get("D:\\work\\workspace\\idea\\engine\\Fathom");
    }

    /** The catalogue: rule id -> checker class name. */
    private static Map<String, String> catalogue() throws IOException {
        Map<String, String> out = new LinkedHashMap<>();
        try (InputStream in = RuleCaseCoverageTest.class
                .getResourceAsStream(AstCheckerRegistry.CATALOGUE_RESOURCE)) {
            assertNotNull(in, "the rule catalogue resource must be on the classpath");
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (line.isEmpty() || line.startsWith("#")) continue;
                    String[] parts = line.split("\t");
                    if (parts.length >= 2) out.put(parts[0], parts[1]);
                }
            }
        }
        return out;
    }

    /** Every test source of the module. */
    private static List<Path> testSources() throws IOException {
        Path root = repositoryRoot().resolve("fathom-style").resolve("src")
                .resolve("test").resolve("java");
        assertTrue(Files.isDirectory(root),
                "the test sources must be readable at " + root);
        List<Path> out = new ArrayList<>();
        try (java.util.stream.Stream<Path> walk = Files.walk(root)) {
            walk.filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().endsWith(".java"))
                    .forEach(out::add);
        }
        out.sort(Path::compareTo);
        return out;
    }

    /**
     * A copy of the source with the string literals, the character literals and
     * the comments blanked out.
     *
     * <p>The blanks keep the length, so an offset in the copy is an offset in
     * the original.</p>
     */
    private static String blankNoise(String text) {
        char[] out = text.toCharArray();
        int n = out.length;
        int i = 0;
        while (i < n) {
            char c = out[i];
            if (c == '"' || c == '\'') {
                char quote = c;
                int j = i + 1;
                while (j < n) {
                    char d = out[j];
                    if (d == '\\') {
                        j += 2;
                        continue;
                    }
                    if (d == quote) break;
                    if (d == '\n' && quote == '\'') break;
                    j++;
                }
                for (int k = i; k <= Math.min(j, n - 1); k++) {
                    if (out[k] != '\n') out[k] = ' ';
                }
                i = j + 1;
            } else if (c == '/' && i + 1 < n && out[i + 1] == '/') {
                int j = i;
                while (j < n && out[j] != '\n') {
                    out[j] = ' ';
                    j++;
                }
                i = j;
            } else if (c == '/' && i + 1 < n && out[i + 1] == '*') {
                int j = i;
                while (j < n && !(out[j] == '*' && j + 1 < n && out[j + 1] == '/')) {
                    if (out[j] != '\n') out[j] = ' ';
                    j++;
                }
                if (j < n) {
                    out[j] = ' ';
                    if (j + 1 < n) out[j + 1] = ' ';
                }
                i = j + 2;
            } else {
                i++;
            }
        }
        return new String(out);
    }

    /**
     * The body of every {@code @Test} method.
     *
     * @param text the source of a test file
     * @return the method name and its body, in file order
     */
    private static List<String[]> methods(String text) {
        String clean = blankNoise(text);
        List<String[]> out = new ArrayList<>();
        int at = 0;
        while (at < clean.length()) {
            int start = clean.indexOf("@Test", at);
            if (start < 0) break;
            int brace = clean.indexOf('{', start);
            if (brace < 0) break;
            int depth = 0;
            int end = brace;
            while (end < clean.length()) {
                char c = clean.charAt(end);
                if (c == '{') {
                    depth++;
                } else if (c == '}') {
                    depth--;
                    if (depth == 0) break;
                }
                end++;
            }
            Matcher name = VOID.matcher(clean.substring(start + 5, brace));
            out.add(new String[] {
                    name.find() ? name.group(1) : "?",
                    text.substring(start, Math.min(end + 1, text.length())) });
            at = start + 5;
        }
        return out;
    }

    /**
     * The coverage of every rule, read from the test sources.
     *
     * @return the rule id to the cases that cover it
     */
    private static Map<String, Coverage> coverage() throws IOException {
        Map<String, String> checkerOf = catalogue();
        Map<String, List<String>> positive = new LinkedHashMap<>();
        Map<String, List<String>> negative = new LinkedHashMap<>();
        for (String ruleId : checkerOf.keySet()) {
            positive.put(ruleId, new ArrayList<>());
            negative.put(ruleId, new ArrayList<>());
        }

        for (Path source : testSources()) {
            String text = Files.readString(source, StandardCharsets.UTF_8);
            for (String[] method : methods(text)) {
                String name = source.getFileName().toString() + "#" + method[0];
                String body = method[1];

                Set<String> checkers = new LinkedHashSet<>();
                Matcher checker = CHECKER.matcher(body);
                while (checker.find()) {
                    if (checkerOf.containsValue(checker.group(1))) {
                        checkers.add(checker.group(1));
                    }
                }
                if (checkers.isEmpty()) continue;

                // An assertion that names its checker belongs to that checker.
                Matcher bound = ASSERTION.matcher(body);
                while (bound.find()) {
                    String checkerClass = bound.group(2);
                    if (checkerClass == null) continue;
                    String ruleId = ruleOf(checkerOf, checkerClass);
                    if (ruleId == null) continue;
                    add(ruleId, Integer.parseInt(bound.group(1)), name,
                            positive, negative);
                }

                // The remaining assertions belong to the checker of the method,
                // but only when the method has exactly one: a method that
                // drives two checkers does not say which assertion belongs to
                // which, and guessing would let one rule borrow the other's
                // cases.
                if (checkers.size() != 1) continue;
                String ruleId = ruleOf(checkerOf, checkers.iterator().next());
                if (ruleId == null) continue;
                Matcher asserted = ASSERTION.matcher(body);
                while (asserted.find()) {
                    if (asserted.group(2) != null) continue;
                    add(ruleId, Integer.parseInt(asserted.group(1)), name,
                            positive, negative);
                }
            }
        }

        Map<String, Coverage> out = new LinkedHashMap<>();
        for (String ruleId : checkerOf.keySet()) {
            out.put(ruleId, new Coverage(ruleId, positive.get(ruleId),
                    negative.get(ruleId)));
        }
        return out;
    }

    /** The rule id of a checker class, or {@code null}. */
    private static String ruleOf(Map<String, String> checkerOf, String checkerClass) {
        for (Map.Entry<String, String> e : checkerOf.entrySet()) {
            if (e.getValue().equals(checkerClass)) return e.getKey();
        }
        return null;
    }

    /** Record one asserted count as a positive or a negative case. */
    private static void add(String ruleId, int value, String name,
                            Map<String, List<String>> positive,
                            Map<String, List<String>> negative) {
        if (value == 0) {
            negative.get(ruleId).add(name);
        } else {
            positive.get(ruleId).add(name);
        }
    }

    /**
     * Every rule needs at least two positive and two negative cases.
     */
    @Test
    void everyRuleHasEnoughCases() throws IOException {
        Map<String, Coverage> coverage = coverage();
        assertTrue(coverage.size() > 100,
                "the catalogue must list the whole rule set, got " + coverage.size());

        List<String> gaps = new ArrayList<>();
        for (Coverage c : coverage.values()) {
            if (c.positive().size() < REQUIRED_POSITIVE
                    || c.negative().size() < REQUIRED_NEGATIVE) {
                gaps.add(c.gap());
            }
        }
        assertTrue(gaps.isEmpty(),
                "every rule needs " + REQUIRED_POSITIVE + " positive and "
                        + REQUIRED_NEGATIVE + " negative cases:\n  "
                        + String.join("\n  ", gaps));
    }

    /**
     * A rule that no test exercises at all is worse than a rule with too few
     * cases, because nothing reports it.
     */
    @Test
    void everyRuleIsExercisedByATest() throws IOException {
        for (Coverage c : coverage().values()) {
            assertTrue(!c.positive().isEmpty() || !c.negative().isEmpty(),
                    c.ruleId() + " is not exercised by any test");
        }
    }
}
