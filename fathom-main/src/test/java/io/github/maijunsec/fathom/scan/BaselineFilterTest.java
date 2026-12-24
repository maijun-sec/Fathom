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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * R123 baseline-filter tests. Each test writes a SARIF or
 * Fathom-JSON file to disk, loads it through
 * {@link BaselineFilter#loadFrom}, then asserts that the
 * {@code shouldSuppress} predicate matches the expected
 * findings.
 */
class BaselineFilterTest {

    @Test
    void loadsSarifAndMatchesByFingerprint(@TempDir Path tmp) throws Exception {
        Path file = tmp.resolve("baseline.sarif");
        Files.writeString(file, ""
                + "{\n"
                + "  \"version\": \"2.1.0\",\n"
                + "  \"runs\": [{\n"
                + "    \"tool\": { \"driver\": { \"name\": \"fathom\" } },\n"
                + "    \"results\": [\n"
                + "      {\n"
                + "        \"ruleId\": \"DOUBLE_FREE\",\n"
                + "        \"ruleIndex\": 0,\n"
                + "        \"level\": \"error\",\n"
                + "        \"message\": { \"text\": \"double free\" },\n"
                + "        \"locations\": [{\n"
                + "          \"physicalLocation\": {\n"
                + "            \"artifactLocation\": { \"uri\": \"file:///C:/proj/foo.c\" },\n"
                + "            \"region\": { \"startLine\": 42, \"startColumn\": 4,\n"
                + "                           \"endLine\": 42, \"endColumn\": 12 }\n"
                + "          }\n"
                + "        }]\n"
                + "      },\n"
                + "      {\n"
                + "        \"ruleId\": \"USE_AFTER_FREE\",\n"
                + "        \"locations\": [{\n"
                + "          \"physicalLocation\": {\n"
                + "            \"artifactLocation\": { \"uri\": \"file:///C:/proj/bar.c\" },\n"
                + "            \"region\": { \"startLine\": 10, \"endLine\": 10 }\n"
                + "          }\n"
                + "        }]\n"
                + "      }\n"
                + "    ]\n"
                + "  }]\n"
                + "}\n");
        BaselineFilter bf = BaselineFilter.loadFrom(file);
        // Same rule + same file + same line = match.
        assertTrue(bf.matches("DOUBLE_FREE", "C:/proj/foo.c", 42));
        assertTrue(bf.matches("USE_AFTER_FREE", "C:/proj/bar.c", 10));
        // Different line: no match.
        assertFalse(bf.matches("DOUBLE_FREE", "C:/proj/foo.c", 43));
        // Different file: no match.
        assertFalse(bf.matches("DOUBLE_FREE", "C:/proj/baz.c", 42));
        // Different rule: no match.
        assertFalse(bf.matches("NULL_POINTER_DEREFERENCE",
                "C:/proj/foo.c", 42));
    }

    @Test
    void loadsFathomAggregateJson(@TempDir Path tmp) throws Exception {
        // Fathom's own NdjsonEmitter (R113 AGGREGATE_JSON mode)
        // writes a single document with "issues" and "rules".
        // The baseline reader handles both that shape and the
        // SARIF shape (above). Make sure both paths converge
        // on the same predicate.
        Path file = tmp.resolve("baseline.json");
        Files.writeString(file, ""
                + "{\n"
                + "  \"issues\": [\n"
                + "    {\n"
                + "      \"ruleId\": \"fathom:DOUBLE_FREE\",\n"
                + "      \"severity\": \"HIGH\",\n"
                + "      \"location\": {\n"
                + "        \"filePath\": \"C:/proj/foo.c\",\n"
                + "        \"range\": { \"startLine\": 42 }\n"
                + "      }\n"
                + "    }\n"
                + "  ]\n"
                + "}\n");
        BaselineFilter bf = BaselineFilter.loadFrom(file);
        // Fathom ruleId is "fathom:DOUBLE_FREE"; the filter
        // strips the "fathom:" prefix so the call site can
        // pass the canonical name form too.
        assertTrue(bf.matches("DOUBLE_FREE", "C:/proj/foo.c", 42));
        assertTrue(bf.matches("fathom:DOUBLE_FREE", "C:/proj/foo.c", 42),
                "filter should also accept the legacy 'fathom:' prefix form");
    }

    @Test
    void emptyFilterMatchesNothing() {
        BaselineFilter bf = BaselineFilter.empty();
        assertFalse(bf.matches("ANYTHING", "anywhere", 1));
    }

    @Test
    void caseInsensitivePathComparison(@TempDir Path tmp) throws Exception {
        // SARIF uses uri field with file:///; Fathom uses plain
        // absolute paths. The reader normalises both to a
        // lowercase POSIX-style form, so case differences on
        // Windows don't break the match.
        Path file = tmp.resolve("baseline.sarif");
        Files.writeString(file, ""
                + "{ \"version\": \"2.1.0\", \"runs\": [{\n"
                + "  \"results\": [{\n"
                + "    \"ruleId\": \"MEMORY_LEAK\",\n"
                + "    \"locations\": [{\n"
                + "      \"physicalLocation\": {\n"
                + "        \"artifactLocation\": { \"uri\": \"file:///C:/Proj/Foo.C\" },\n"
                + "        \"region\": { \"startLine\": 1 }\n"
                + "      }\n"
                + "    }]\n"
                + "  }]\n"
                + "}]}\n");
        BaselineFilter bf = BaselineFilter.loadFrom(file);
        assertTrue(bf.matches("MEMORY_LEAK", "c:/proj/foo.c", 1));
        assertTrue(bf.matches("MEMORY_LEAK", "C:/Proj/Foo.C", 1));
    }

    @Test
    void loadFromMissingFileThrows() {
        // Documented contract: loadFrom() throws IOException on
        // a missing file. Empty() is the safe default.
        try {
            BaselineFilter.loadFrom(Path.of("does-not-exist-baseline-xyz.sarif"));
            assertFalse(true, "expected IOException");
        } catch (java.io.IOException expected) {
            // pass
        }
    }
}
