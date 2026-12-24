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
package io.github.maijunsec.fathom.dfa.misra;

import io.github.maijunsec.fathom.dfa.checkers.quality.UninitializedReadChecker;
import io.github.maijunsec.fathom.reporter.Finding;

/**
 * The MISRA C++:2023 read-before-write rule.
 *
 * <p>Same detector as the built-in uninitialised-read rule, reported
 * under the section the rule covers. The identity of the rule - its
 * id, its description and its severity - comes from the configuration
 * ({@link MisraFlowRuleConfig}), so this class names no section.</p>
 *
 * <p>The built-in rule reports its findings without a rule id and lets
 * the engine fill one in from the finding kind, which names the CWE.
 * That fallback cannot name a section, so this rule states the id its
 * findings carry.</p>
 *
 * <p>R307: the class has a no-argument constructor, because the scan
 * runner instantiates a rule from its class. A rule that can only be
 * built with arguments cannot be selected from the command line, and a
 * rule that cannot be selected cannot be measured.</p>
 */
public final class MisraObjectValueReadChecker extends UninitializedReadChecker {

    private final String ruleId;
    private final String ruleDescription;
    private final Finding.Severity severity;

    /**
     * Build the rule from the bundled configuration.
     */
    public MisraObjectValueReadChecker() {
        this(MisraRuleIdentity.of(MisraFlowRuleConfig.KEY_READ_BEFORE_WRITE));
    }

    /**
     * Build the rule from an explicit identity.
     *
     * @param identity the rule's identity
     */
    public MisraObjectValueReadChecker(MisraRuleIdentity identity) {
        this(identity.ruleId(),
                identity.description(),
                identity.severity());
    }

    /**
     * @param ruleId          the rule id the findings carry
     * @param ruleDescription the text the findings carry
     * @param severity        the severity of the findings
     */
    public MisraObjectValueReadChecker(String ruleId,
                                        String ruleDescription,
                                        Finding.Severity severity) {
        this.ruleId = ruleId;
        this.ruleDescription = ruleDescription;
        this.severity = severity == null ? Finding.Severity.MEDIUM : severity;
    }

    @Override public String id() { return ruleId; }

    @Override public String description() { return ruleDescription; }

    @Override public Finding.Severity defaultSeverity() { return severity; }

    @Override public String findingRuleId() { return ruleId; }
}
