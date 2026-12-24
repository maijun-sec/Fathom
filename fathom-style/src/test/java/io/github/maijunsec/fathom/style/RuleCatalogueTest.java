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
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.style.ast.AstChecker;
import io.github.maijunsec.fathom.style.ast.AstCheckerRegistry;
import io.github.maijunsec.fathom.style.ast.AstRuleSet;
import io.github.maijunsec.fathom.style.ast.RuleSoundness;

/**
 * The catalogue gate: every rule the inventory lists must have an
 * implementation, and every implementation must be in the inventory.
 *
 * <p>Without this gate, a rule can be listed in the inventory and never
 * implemented, and the gap is invisible - which is exactly how the previous
 * generation of rule stubs went unnoticed.</p>
 */
class RuleCatalogueTest {

    private record Row(String ruleId, String className, String category) {}

    private static List<Row> catalogue() throws IOException {
        List<Row> rows = new ArrayList<>();
        try (InputStream in = RuleCatalogueTest.class
                .getResourceAsStream(AstCheckerRegistry.CATALOGUE_RESOURCE)) {
            assertNotNull(in, "the rule catalogue resource must be on the classpath");
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (line.isEmpty() || line.startsWith("#")) continue;
                    String[] parts = line.split("\t");
                    if (parts.length < 3) continue;
                    rows.add(new Row(parts[0], parts[1], parts[2]));
                }
            }
        }
        return rows;
    }

    @Test
    void everyCatalogueRuleHasAnImplementation() throws IOException {
        List<Row> rows = catalogue();
        assertTrue(rows.size() > 100,
                "the catalogue must list the whole rule set, got " + rows.size());

        Map<String, AstChecker> byClass = new LinkedHashMap<>();
        for (AstChecker c : new AstCheckerRegistry().builtins().all()) {
            byClass.put(c.getClass().getSimpleName(), c);
        }

        Set<String> seen = new LinkedHashSet<>();
        for (Row row : rows) {
            AstChecker impl = byClass.get(row.className());
            assertNotNull(impl,
                    "the catalogue lists " + row.ruleId() + " (" + row.className()
                            + ") but there is no such implementation");
            assertEquals(row.ruleId(), impl.ruleId(),
                    "the implementation of " + row.className()
                            + " reports a different rule id than the catalogue");
            assertTrue(seen.add(row.ruleId()),
                    "the catalogue lists " + row.ruleId() + " twice");
        }
    }

    @Test
    void everyImplementationIsInTheCatalogue() throws IOException {
        Set<String> catalogueIds = new LinkedHashSet<>();
        Set<String> catalogueClasses = new LinkedHashSet<>();
        for (Row row : catalogue()) {
            catalogueIds.add(row.ruleId());
            catalogueClasses.add(row.className());
        }
        for (AstChecker c : new AstCheckerRegistry().builtins().all()) {
            assertTrue(catalogueClasses.contains(c.getClass().getSimpleName()),
                    c.getClass().getSimpleName()
                            + " is implemented but not listed in the catalogue");
            assertTrue(catalogueIds.contains(c.ruleId()),
                    "rule id " + c.ruleId() + " is implemented but not in the catalogue");
        }
    }

    @Test
    void everyRuleDeclaresTheNodeTypesItNeeds() throws IOException {
        for (Row row : catalogue()) {
            AstChecker impl = null;
            for (AstChecker c : new AstCheckerRegistry().builtins().all()) {
                if (c.getClass().getSimpleName().equals(row.className())) {
                    impl = c;
                    break;
                }
            }
            assertNotNull(impl, "missing implementation for " + row.className());
            assertTrue(!impl.nodeTypes().isEmpty(),
                    row.className() + " declares no node types, so it can never fire");
        }
    }

    /**
     * Every rule must say how strong its verdict is.
     *
     * <p>A rule that runs on the syntax tree can only decide what the syntax
     * tree says. Whether that is enough for the weakness the rule claims is a
     * property of the rule, not of the reader, so it is recorded per rule and
     * checked here: a rule that is added without a class would be a rule whose
     * findings nobody can interpret.</p>
     */
    @Test
    void everyCatalogueRuleHasASoundnessClass() throws IOException {
        List<Row> rows = catalogue();
        Map<String, RuleSoundness> classes =
                RuleSoundness.loadAll(AstRuleSet.SOUNDNESS_RESOURCE);
        assertEquals(rows.size(), classes.size(),
                "the soundness resource must hold exactly one class per catalogue "
                        + "rule, and must not name a rule the catalogue does not list");

        Set<String> catalogueIds = new LinkedHashSet<>();
        for (Row row : rows) {
            catalogueIds.add(row.ruleId());
        }
        for (String ruleId : classes.keySet()) {
            assertTrue(catalogueIds.contains(ruleId),
                    "the soundness resource names " + ruleId
                            + ", which the catalogue does not list");
        }
        for (Row row : rows) {
            assertNotNull(classes.get(row.ruleId()),
                    row.ruleId() + " has no soundness class, so nobody can tell "
                            + "whether its verdict follows from the syntax tree");
        }
    }
}
