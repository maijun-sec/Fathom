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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * Verifies the bundled
 * {@code /misra-cpp-2023-standards.properties} mapping file
 * loads and exposes both the CWE and the MISRA-C++:2023
 * section for every rule that has a known CWE.
 */
class MisraCpp2023StandardsTest {

    @Test
    void loadsAllRuleMappings() {
        // Should match the number of rules in the bundled
        // style + flow rule files. Update if more rules
        // are added.
        assertEquals(179, MisraCpp2023Standards.size(),
                "expected 179 rule mappings, got "
                        + MisraCpp2023Standards.size());
    }

    @Test
    void misraRule5133MapsToBothStandards() {
        List<StandardRef> refs = MisraCpp2023Standards.standardsFor(
                "MisraCpp_5_13_3");
        assertNotNull(refs);
        assertEquals(2, refs.size());
        boolean hasCwe = false;
        boolean hasMisra = false;
        for (StandardRef r : refs) {
            if ("cwe".equals(r.id())) hasCwe = true;
            if ("misra-cpp-2023".equals(r.id())) {
                assertEquals("5.13.3", r.section());
                hasMisra = true;
            }
        }
        assertTrue(hasCwe, "expected cwe ref, got: " + refs);
        assertTrue(hasMisra, "expected misra ref, got: " + refs);
    }

    @Test
    void everyRuleHasAtLeastOneCwe() {
        // The auto-generated mapping always includes the
        // cwe. (Future hand-edits may drop it, in which
        // case this test should be loosened.)
        for (String ruleId : MisraCpp2023Standards.ruleIds()) {
            List<StandardRef> refs = MisraCpp2023Standards.standardsFor(ruleId);
            boolean hasCwe = refs.stream().anyMatch(r -> "cwe".equals(r.id()));
            assertTrue(hasCwe,
                    "rule " + ruleId + " is missing its cwe mapping: " + refs);
        }
    }

    @Test
    void reverseLookupByCwe() {
        // CWE-758 (octal constant pitfall) maps to
        // MisraCpp_5_13_3.
        List<String> rules = MisraCpp2023Standards.rulesFor(
                StandardRef.parse("cwe-758"));
        assertNotNull(rules);
        assertTrue(rules.contains("MisraCpp_5_13_3"),
                "expected MisraCpp_5_13_3 in cwe-758, got: " + rules);
    }

    @Test
    void reverseLookupByMisraSection() {
        // Section 5.13.3 maps back to MisraCpp_5_13_3.
        List<String> rules = MisraCpp2023Standards.rulesFor(
                StandardRef.parse("misra-cpp-2023:5.13.3"));
        assertNotNull(rules);
        assertTrue(rules.contains("MisraCpp_5_13_3"),
                "expected MisraCpp_5_13_3 in misra-cpp-2023:5.13.3, got: " + rules);
    }
}
