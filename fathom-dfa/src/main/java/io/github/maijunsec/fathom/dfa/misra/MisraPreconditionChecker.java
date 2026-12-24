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

import io.github.maijunsec.fathom.dfa.rule.TaintRuleChecker;
import io.github.maijunsec.fathom.rules.RuleType;

/**
 * The MISRA C++:2023 precondition rule - the one rule of the set that
 * has no built-in counterpart.
 *
 * <p>It is the taint detector with its own function-name families: the
 * unchecked-input functions are its sources and the memory functions
 * whose preconditions a tainted argument breaks are its sinks. The
 * built-in taint rule does not see those sinks, so the precondition
 * rule finds defects the built-in rule does not - and the two must not
 * run beside each other, or the same defect is reported twice under two
 * names.</p>
 *
 * <p>The class has a no-argument constructor because the scan runner
 * instantiates a rule from its class: a rule that can only be built
 * with arguments cannot be selected from the command line, and a rule
 * that cannot be selected cannot be measured.</p>
 */
public final class MisraPreconditionChecker extends TaintRuleChecker {

    /**
     * Build the rule from the bundled configuration.
     */
    public MisraPreconditionChecker() {
        this(MisraRuleIdentity.of(MisraFlowRuleConfig.KEY_PRECONDITION));
    }

    /**
     * Build the rule from an explicit identity.
     *
     * @param identity the rule's identity
     */
    public MisraPreconditionChecker(MisraRuleIdentity identity) {
        super(identity.ruleId(),
                identity.description(),
                RuleType.GENERIC_TAINT,
                identity.severity(),
                identity.cwe(),
                identity.sources(),
                identity.sinks(),
                identity.sanitizers());
    }
}
