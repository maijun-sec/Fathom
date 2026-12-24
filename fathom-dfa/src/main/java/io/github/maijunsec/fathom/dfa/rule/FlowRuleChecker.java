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
package io.github.maijunsec.fathom.dfa.rule;

import java.util.LinkedHashSet;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.rules.RuleType;

/**
 * Structured dataflow taint checker. A structured counterpart of
 * {@link TaintRuleChecker}: it wires up the source / sink / sanitizer
 * family lookups the same way, but additionally honours the
 * {@code through} / {@code without} / {@code guard} knobs.
 *
 * <h2>through</h2>
 *
 * <p>The dataflow analysis requires the tainted value to pass through
 * <em>at least one</em> function in the {@code through} set. The
 * functions in the through set are themselves taint-propagation
 * nodes (data flows through them). When the set is empty, the rule
 * fires on every source &rarr; sink flow (the default {@code TaintRule}
 * behaviour).</p>
 *
 * <h2>without</h2>
 *
 * <p>If the tainted value passes through <em>any</em> function in the
 * {@code without} set, the finding is suppressed. This is the
 * canonical sanitizer pattern: a path through {@code realpath} is no
 * longer tainted for the {@code PATH_TRAVERSAL} rule.</p>
 *
 * <h2>guard</h2>
 *
 * <p>Optional named guard. The engine recognises the following built-in
 * guard names:</p>
 * <ul>
 *   <li>{@code "length-check"} &mdash; a length check like
 *       {@code if (data < N)} (or {@code data.length()}) precedes the
 *       sink, so the flow is considered safe.</li>
 *   <li>{@code "parameterised"} &mdash; the sink itself is a
 *       parameterised query
 *       ({@code PreparedStatement} / {@code sqlite3_prepare_v2} /
 *       {@code PQexecParams}), so SQL flows are safe by construction.</li>
 *   <li>{@code ""} (empty string) or any other value &mdash; no guard
 *       applied; every flow is reported.</li>
 * </ul>
 */
public class FlowRuleChecker extends TaintChecker {

    private final String ruleId;
    private final String ruleDescription;
    private final RuleType ruleType;
    private final Finding.Severity ruleSeverity;
    private final String cwe;
    private final Set<String> through;
    private final Set<String> without;
    private final String guard;
    private final int maxPathLength;

    public FlowRuleChecker(String ruleId,
                           String ruleDescription,
                           RuleType ruleType,
                           Finding.Severity ruleSeverity,
                           String cwe,
                           Set<String> sources,
                           Set<String> sinks,
                           Set<String> sanitizers,
                           Set<String> through,
                           Set<String> without,
                           String guard,
                           int maxPathLength) {
        this.ruleId = ruleId;
        this.ruleDescription = ruleDescription;
        this.ruleType = ruleType == null ? RuleType.GENERIC_TAINT : ruleType;
        this.ruleSeverity = ruleSeverity == null
                ? Finding.Severity.MEDIUM : ruleSeverity;
        this.cwe = cwe;
        this.through = through == null
                ? Set.of() : Set.copyOf(through);
        this.without = without == null
                ? Set.of() : Set.copyOf(without);
        this.guard = guard == null ? "" : guard;
        this.maxPathLength = maxPathLength;
        Set<String> effSources = effective(sources,
                TaintRuleChecker.defaultFamilyKeys(this.ruleType).sources);
        Set<String> effSinks = effective(sinks,
                TaintRuleChecker.defaultFamilyKeys(this.ruleType).sinks);
        Set<String> mergedSanitizers = new LinkedHashSet<>();
        if (sanitizers != null) mergedSanitizers.addAll(sanitizers);
        if (sanitizers == null || sanitizers.isEmpty()) {
            mergedSanitizers.addAll(SinkFamilyRegistry.defaults().family(
                    TaintRuleChecker.defaultFamilyKeys(this.ruleType).sanitizers));
        }
        String sk = "rule:" + ruleId + ":sources";
        String snk = "rule:" + ruleId + ":sinks";
        String snz = "rule:" + ruleId + ":sanitizers";
        SinkFamilyRegistry.defaults().register(sk, effSources);
        SinkFamilyRegistry.defaults().register(snk, effSinks);
        SinkFamilyRegistry.defaults().register(snz, mergedSanitizers);
        if (!this.through.isEmpty()) {
            SinkFamilyRegistry.defaults().register(
                    "rule:" + ruleId + ":through", this.through);
        }
        if (!this.without.isEmpty()) {
            SinkFamilyRegistry.defaults().register(
                    "rule:" + ruleId + ":without", this.without);
        }
        setFamilyKeys(sk, snk, snz);
    }

    private static Set<String> effective(Set<String> explicit, String familyKey) {
        if (explicit != null && !explicit.isEmpty()) {
            return new LinkedHashSet<>(explicit);
        }
        return new LinkedHashSet<>(
                SinkFamilyRegistry.defaults().family(familyKey));
    }

    @Override public String id() { return ruleId; }
    @Override public String description() { return ruleDescription; }
    @Override public Finding.Severity defaultSeverity() { return ruleSeverity; }
    public RuleType ruleType() { return ruleType; }
    public String cwe() { return cwe; }

    public Set<String> through() { return through; }
    public Set<String> without() { return without; }
    public String guard() { return guard; }
    public int maxPathLength() { return maxPathLength; }

    /** Built-in guard-name constants. */
    public static final class Guards {
        public static final String NONE = "";
        public static final String LENGTH_CHECK = "length-check";
        public static final String PARAMETERISED = "parameterised";
        private Guards() {}
    }

    @Override
    protected String ruleIdForFinding() { return ruleId; }
}
