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

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Post-processing helper: given a rule id, returns the list of
 * canonical standards to attach to the emitted finding. Decouples
 * "how the rule fires" (rule code) from "which standards the rule
 * belongs to" (loaded from a properties file by an independent
 * {@link RuleStandardsRegistry}).
 *
 * <h2>Why a separate class?</h2>
 *
 * <p>Rule executors (style AST visitors, DFA checkers) emit findings
 * at the moment a rule fires. Threading the registry deep into the
 * engine is invasive. Instead, rules emit findings carrying only the
 * rule id, and the runner calls
 * {@link #enrich(String, String, List, RuleStandardsRegistry)} before
 * handing the finding off to the reporter. The same
 * {@link RuleStandardsRegistry} can be shared across style and
 * data-flow runs.</p>
 *
 * <p>Usage:</p>
 * <pre>
 *   RuleStandardsRegistry registry = RuleStandardsRegistry
 *           .loadFromResource("/misra-cpp-2023-standards.properties");
 *   List&lt;String&gt; standards = FindingEnricher.enrich(
 *           ruleId, cwe, List.of(), registry);
 *   reporter.report(new Finding(..., ruleId, standards));
 * </pre>
 */
public final class FindingEnricher {

    private FindingEnricher() {}

    /**
     * Returns the list of canonical standards for {@code ruleId}.
     *
     * <p>The returned list is the union of:</p>
     * <ol>
     *   <li>any standards the rule already declared (passed in via
     *       {@code existing} in declaration order);</li>
     *   <li>every standard that {@code registry} maps to
     *       {@code ruleId};</li>
     *   <li>a fallback {@code cwe-N} entry synthesized from the
     *       legacy {@code cwe} field, when both the existing list
     *       and the registry are empty.</li>
     * </ol>
     *
     * <p>The result is unmodifiable. Callers that need to mutate
     * it must take a defensive copy first.</p>
     */
    public static List<String> enrich(String ruleId,
                                      String cwe,
                                      List<String> existing,
                                      RuleStandardsRegistry registry) {
        Set<String> merged = new LinkedHashSet<>();
        if (existing != null) merged.addAll(existing);
        if (registry != null) {
            for (StandardRef r : registry.standardsFor(ruleId)) {
                merged.add(r.canonical());
            }
        }
        if (merged.isEmpty() && cwe != null && !cwe.isBlank()) {
            // Synthesize a cwe-N entry from the legacy
            // `cwe = "CWE-XXX"` field. Kept so existing rule
            // definitions still produce a non-empty list.
            String num = cwe.replace("CWE-", "")
                    .replace("cwe-", "").trim();
            if (!num.isEmpty()) merged.add("cwe-" + num);
        }
        return Collections.unmodifiableList(new ArrayList<>(merged));
    }
}
