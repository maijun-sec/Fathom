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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Properties;

import org.junit.jupiter.api.Test;

/**
 * Tests for {@link RuleIdMapper}, the config-driven
 * mapping from content-derived rule ids to standards-derived
 * rule ids.
 */
class RuleIdMapperTest {

    @Test
    void emptyMapperReturnsEmptyLists() {
        RuleIdMapper m = RuleIdMapper.empty();
        assertEquals(0, m.size());
        assertTrue(m.standardsFor("anything").isEmpty());
        assertNull(m.firstStandardFor("anything"));
    }

    @Test
    void parsesSingleMapping() {
        Properties p = new Properties();
        p.setProperty("octal-constant", "MisraCpp_5_13_3");
        RuleIdMapper m = RuleIdMapper.fromProperties(p);
        assertEquals(1, m.size());
        List<String> ids = m.standardsFor("octal-constant");
        assertEquals(1, ids.size());
        assertEquals("MisraCpp_5_13_3", ids.get(0));
        assertEquals("MisraCpp_5_13_3",
                m.firstStandardFor("octal-constant"));
    }

    @Test
    void parsesMultipleMappings() {
        Properties p = new Properties();
        p.setProperty("octal-constant", "MisraCpp_5_13_3, cwe-758");
        RuleIdMapper m = RuleIdMapper.fromProperties(p);
        List<String> ids = m.standardsFor("octal-constant");
        assertEquals(2, ids.size());
        assertEquals("MisraCpp_5_13_3", ids.get(0));
        assertEquals("cwe-758", ids.get(1));
    }

    @Test
    void unknownSemanticIdReturnsEmpty() {
        Properties p = new Properties();
        p.setProperty("octal-constant", "MisraCpp_5_13_3");
        RuleIdMapper m = RuleIdMapper.fromProperties(p);
        assertTrue(m.standardsFor("not-a-rule").isEmpty());
        assertNull(m.firstStandardFor("not-a-rule"));
    }

    @Test
    void firstStandardOrSelfFallsBack() {
        RuleIdMapper m = RuleIdMapper.empty();
        assertEquals("unknown-id", m.firstStandardOrSelf("unknown-id"));
    }

    @Test
    void reverseLookupByStandardId() {
        Properties p = new Properties();
        p.setProperty("octal-constant", "MisraCpp_5_13_3");
        p.setProperty("hex-literal", "MisraCpp_5_13_1");
        RuleIdMapper m = RuleIdMapper.fromProperties(p);
        List<String> semIds =
                m.semanticIdsFor("MisraCpp_5_13_3");
        assertEquals(1, semIds.size());
        assertEquals("octal-constant", semIds.get(0));
    }

    @Test
    void semanticIdsEnumeratesAllKeys() {
        Properties p = new Properties();
        p.setProperty("a", "X-1");
        p.setProperty("b", "X-2");
        p.setProperty("c", "X-3");
        RuleIdMapper m = RuleIdMapper.fromProperties(p);
        assertEquals(3, m.semanticIds().size());
    }

    @Test
    void bundledMisraMappingFileIsLoadable() {
        RuleIdMapper m = RuleIdMapper.loadFromResource(
                "/misra-cpp-2023/misra-cpp-2023-rule-mapping.properties");
        assertNotNull(m);
        assertTrue(m.size() >= 168,
                "expected at least 168 entries, got " + m.size());
        assertEquals("MisraCpp_5_13_3",
                m.firstStandardFor("octal-constant"));
        assertEquals("MisraCpp_11_6_3",
                m.firstStandardFor("nonconst-ref-temporary"));
        // The DFA-only rules are NOT in the mapping file.
        assertTrue(m.standardsFor("unreachable-statement-dfa").isEmpty());
    }
}
