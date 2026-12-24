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
package io.github.maijunsec.fathom.cdtmain;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.style.StyleCheckRunner;

/**
 * End-to-end coverage of the fathom-style AST pipeline using
 * self-contained C/C++ snippets. Validates the default
 * checker set (DangerousFunction / ObsoleteFunction /
 * MissingDefaultCase / OmittedBreak / UncheckedMalloc /
 * InfiniteLoop) and the integration with the canonical
 * {@link io.github.maijunsec.fathom.reporter.FindingReporter}.
 *
 * <p>Pipeline:</p>
 * <pre>
 *   C/C++ source  --TacDemo.parse()--&gt; IASTTranslationUnit
 *                 --StyleCheckRunner-&gt; FindingReporter
 * </pre>
 *
 * <p>Style findings are emitted with a non-null
 * {@code ruleId} - the content-derived name of the rule that
 * fired (e.g. {@code "dangerous-function"}) - so the reporter
 * can attribute them to a human-readable rule definition. The
 * standards a rule belongs to (its CWE, its MISRA section)
 * live beside that id, not inside it.</p>
 */
class StyleEndToEndTest {

    // ────────── snippets ──────────

    private static final String USES_GETS = """
            #include <stdio.h>
            int main() {
                char buf[16];
                gets(buf);
                return 0;
            }
            """;

    private static final String USES_STRCPY = """
            #include <string.h>
            int main() {
                char buf[16];
                strcpy(buf, "hello");
                return 0;
            }
            """;

    private static final String CLEAN_NO_DANGEROUS = """
            #include <stdio.h>
            #include <string.h>
            int main() {
                char buf[16];
                snprintf(buf, sizeof(buf), "hello");
                return 0;
            }
            """;

    private static final String MISSING_DEFAULT_CASE = """
            int main(int x) {
                switch (x) {
                    case 1: return 1;
                    case 2: return 2;
                }
                return 0;
            }
            """;

    private static final String INFINITE_WHILE = """
            int main() {
                while (1) {
                }
                return 0;
            }
            """;

    private static final String UNCHECKED_MALLOC = """
            #include <stdlib.h>
            int main() {
                int* p = (int*)malloc(sizeof(int) * 4);
                p[0] = 1;
                return p[0];
            }
            """;

    // ────────── helpers ──────────

    private static List<Finding> runStyle(String source) {
        IASTTranslationUnit tu = io.github.maijunsec.fathom.tac.TacDemo.parse(source);
        FindingReporter reporter = new FindingReporter();
        new StyleCheckRunner().withDefaultCheckers().run(tu, reporter);
        return reporter.findings();
    }

    private static Map<String, Long> ruleIdsByCount(List<Finding> findings) {
        return findings.stream()
                .collect(Collectors.groupingBy(
                        f -> f.ruleId() == null ? "<none>" : f.ruleId(),
                        Collectors.counting()));
    }

    private static boolean hasRule(List<Finding> findings, String ruleId) {
        return findings.stream()
                .map(Finding::ruleId)
                .filter(java.util.Objects::nonNull)
                .anyMatch(rid -> rid.equals(ruleId));
    }

    // ────────── tests ──────────

    @Test void getsIsFlaggedAsDangerous() {
        List<Finding> findings = runStyle(USES_GETS);
        assertTrue(hasRule(findings, "dangerous-function"),
                "expected a dangerous-function finding for gets(), got: "
                        + ruleIdsByCount(findings));
    }

    @Test void strcpyIsFlaggedAsDangerous() {
        List<Finding> findings = runStyle(USES_STRCPY);
        assertTrue(hasRule(findings, "dangerous-function"),
                "expected a dangerous-function finding for strcpy(), got: "
                        + ruleIdsByCount(findings));
    }

    @Test void safeSnprintfProducesNoDangerousFunctionFinding() {
        List<Finding> findings = runStyle(CLEAN_NO_DANGEROUS);
        assertFalse(hasRule(findings, "dangerous-function"),
                "snprintf/printf is safe, should not trigger dangerous-function, got: "
                        + ruleIdsByCount(findings));
    }

    @Test void missingDefaultCaseIsFlagged() {
        List<Finding> findings = runStyle(MISSING_DEFAULT_CASE);
        assertTrue(hasRule(findings, "missing-default-case"),
                "expected a missing-default-case finding, got: "
                        + ruleIdsByCount(findings));
    }

    @Test void infiniteWhileIsFlagged() {
        List<Finding> findings = runStyle(INFINITE_WHILE);
        assertTrue(hasRule(findings, "infinite-loop"),
                "expected an infinite-loop finding for while(1), got: "
                        + ruleIdsByCount(findings));
    }

    @Test void uncheckedMallocIsFlagged() {
        List<Finding> findings = runStyle(UNCHECKED_MALLOC);
        assertTrue(hasRule(findings, "unchecked-malloc"),
                "expected an unchecked-malloc finding, got: "
                        + ruleIdsByCount(findings));
    }

    @Test void styleFindingsCarryRuleId() {
        // Sanity: every style finding has a non-null ruleId,
        // so the reporter can attribute it to a rule
        // definition.
        List<Finding> findings = runStyle(USES_GETS);
        assertFalse(findings.isEmpty());
        for (Finding f : findings) {
            assertNotNull(f.ruleId(),
                    "style finding must carry a ruleId, got: " + f);
        }
    }
}
