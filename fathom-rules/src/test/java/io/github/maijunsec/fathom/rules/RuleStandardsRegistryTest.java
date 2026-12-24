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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/**
 * Unit tests for the rule-standards mapping parser and
 * reverse-lookup helpers.
 */
class RuleStandardsRegistryTest {

    @Test
    void parsesCweForm() {
        StandardRef r = StandardRef.parse("cwe-78");
        assertNotNull(r);
        assertEquals("cwe", r.id());
        assertEquals("78", r.section());
        assertEquals("cwe-78", r.canonical());
    }

    @Test
    void parsesCweFormWithColon() {
        StandardRef r = StandardRef.parse("CWE:758");
        assertNotNull(r);
        assertEquals("cwe", r.id());
        assertEquals("758", r.section());
    }

    @Test
    void parsesStandardColonSection() {
        StandardRef r = StandardRef.parse("misra-cpp-2023:5.13.3");
        assertNotNull(r);
        assertEquals("misra-cpp-2023", r.id());
        assertEquals("5.13.3", r.section());
        assertEquals("misra-cpp-2023:5.13.3", r.canonical());
    }

    @Test
    void parsesStandardWithoutSection() {
        StandardRef r = StandardRef.parse("custom-foo");
        assertNotNull(r);
        assertEquals("custom-foo", r.id());
        assertEquals("", r.section());
    }

    @Test
    void parsesEmptyRegistry() {
        RuleStandardsRegistry reg = RuleStandardsRegistry.parse("");
        assertEquals(0, reg.size());
        assertTrue(reg.standardsFor("anything").isEmpty());
    }

    @Test
    void parsesSingleBlock() {
        String text = """
                standard MisraCpp_5_13_3 {
                    references = [cwe-758, misra-cpp-2023:5.13.3]
                    category   = "lexical-conventions"
                    title      = "Octal constants shall not be used"
                }
                """;
        RuleStandardsRegistry reg = RuleStandardsRegistry.parse(text);
        assertEquals(1, reg.size());
        List<StandardRef> refs = reg.standardsFor("MisraCpp_5_13_3");
        assertEquals(2, refs.size());
        assertEquals("cwe-758", refs.get(0).canonical());
        assertEquals("misra-cpp-2023:5.13.3", refs.get(1).canonical());
        Map<String, String> md = reg.metadata("MisraCpp_5_13_3");
        assertEquals("lexical-conventions", md.get("category"));
        assertEquals("Octal constants shall not be used", md.get("title"));
    }

    @Test
    void parsesMultipleBlocks() {
        String text = """
                # Header comment
                standard RuleA {
                    cwe-78
                    misra-cpp-2023:21.6.2
                }

                standard RuleB {
                    references = [cwe-758]
                    url = "https://example.com/rule-b"
                }
                """;
        RuleStandardsRegistry reg = RuleStandardsRegistry.parse(text);
        assertEquals(2, reg.size());
        assertEquals(2, reg.standardsFor("RuleA").size());
        assertEquals(1, reg.standardsFor("RuleB").size());
        assertEquals("https://example.com/rule-b",
                reg.metadata("RuleB").get("url"));
    }

    @Test
    void reverseLookup() {
        RuleStandardsRegistry reg = RuleStandardsRegistry.parse("""
                standard R1 { cwe-78 }
                standard R2 { cwe-78, cwe-79 }
                standard R3 { cwe-79 }
                """);
        List<String> cwe78 = reg.rulesForStandard("cwe");
        assertEquals(3, cwe78.size());
        List<String> cwe78Exact = reg.rulesFor(StandardRef.parse("cwe-78"));
        assertEquals(2, cwe78Exact.size());
        assertTrue(cwe78Exact.contains("R1"));
        assertTrue(cwe78Exact.contains("R2"));
    }

    @Test
    void emptyRegistryApi() {
        RuleStandardsRegistry reg = RuleStandardsRegistry.empty();
        assertEquals(0, reg.size());
        assertTrue(reg.standardsFor("foo").isEmpty());
        assertTrue(reg.metadata("foo").isEmpty());
        assertTrue(reg.rulesFor(StandardRef.parse("cwe-78")).isEmpty());
        assertTrue(reg.rulesForStandard("cwe").isEmpty());
    }

    @Test
    void unknownRuleReturnsEmpty() {
        RuleStandardsRegistry reg = RuleStandardsRegistry.parse(
                "standard Known { cwe-78 }");
        assertTrue(reg.standardsFor("Unknown").isEmpty());
        assertFalse(reg.ruleIds().contains("Unknown"));
    }

    @Test
    void preservesDeclarationOrder() {
        RuleStandardsRegistry reg = RuleStandardsRegistry.parse("""
                standard R1 { cwe-78 }
                standard R2 { cwe-78 }
                standard R3 { cwe-78 }
                """);
        List<String> expected = List.of("R1", "R2", "R3");
        assertEquals(expected, reg.rulesForStandard("cwe"));
    }
}
