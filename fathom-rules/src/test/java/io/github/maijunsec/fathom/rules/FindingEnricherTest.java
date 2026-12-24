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
package io.github.maijunsec.fathom.rules;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * Tests for {@link FindingEnricher}, the post-processing
 * helper that attaches standards to rule findings.
 */
class FindingEnricherTest {

    @Test
    void enrichesFromRegistry() {
        RuleStandardsRegistry reg = RuleStandardsRegistry.parse("""
                standard SqlInjection {
                    references = [cwe-89, cwe-564]
                }
                """);
        List<String> standards = FindingEnricher.enrich(
                "SqlInjection", "CWE-89", List.of(), reg);
        assertTrue(standards.contains("cwe-89"));
        assertTrue(standards.contains("cwe-564"));
        assertEquals(2, standards.size());
    }

    @Test
    void keepsOriginalWhenNothingToAdd() {
        // When the caller's existing list already covers
        // every standard the registry has, the enricher
        // does not duplicate them.
        RuleStandardsRegistry reg = RuleStandardsRegistry.parse("""
                standard X { cwe-100 }
                """);
        List<String> standards = FindingEnricher.enrich(
                "X", "CWE-100", List.of("cwe-100"), reg);
        assertEquals(1, standards.size());
        assertEquals("cwe-100", standards.get(0));
    }

    @Test
    void cweFallbackWhenRegistryEmpty() {
        // Rule with cwe = "CWE-78" but no registry entry
        // should still get a synthesised cwe-78 standard.
        RuleStandardsRegistry reg = RuleStandardsRegistry.empty();
        List<String> standards = FindingEnricher.enrich(
                "MyRule", "CWE-78", List.of(), reg);
        assertTrue(standards.contains("cwe-78"),
                "expected cwe-78 from cwe fallback, got: " + standards);
    }

    @Test
    void noCweAndNoRegistryProducesEmptyList() {
        RuleStandardsRegistry reg = RuleStandardsRegistry.empty();
        List<String> standards = FindingEnricher.enrich(
                "MyRule", null, List.of(), reg);
        assertTrue(standards.isEmpty());
    }

    @Test
    void preservesDeclarationOrder() {
        RuleStandardsRegistry reg = RuleStandardsRegistry.parse("""
                standard R1 { cwe-78 }
                standard R2 { cwe-79 }
                """);
        // Existing list comes first, registry list second.
        List<String> standards = FindingEnricher.enrich(
                "R1", "CWE-78", List.of("misra-cpp-2023:5.13.3"), reg);
        assertEquals(2, standards.size());
        assertEquals("misra-cpp-2023:5.13.3", standards.get(0));
        assertEquals("cwe-78", standards.get(1));
    }
}
