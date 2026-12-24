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
 * Per-rule-type taint checker. Subclass of {@link TaintChecker} (in
 * this module) that overrides the source / sink / sanitizer family
 * lookup, plus {@link #id()} / severity / message text. R8.F's GEP /
 * Load / ExtractValue / BinaryOp / Cast propagation logic is reused
 * from the older monolithic taint checker.
 *
 * <p>One instance per MISRA flow rule (or any user-defined
 * taint-style rule). Rules are constructed with explicit source / sink
 * / sanitizer sets; empty sets fall back to the per-{@link RuleType}
 * default in {@link #defaultFamilyKeys(RuleType)}, so callers can
 * just pass {@code "COMMAND_INJECTION"} and automatically get the
 * standard command-injection sink set (system, execve, etc.).</p>
 */
public class TaintRuleChecker extends TaintChecker {

    private final String ruleId;
    private final String ruleDescription;
    private final RuleType ruleType;
    private final Finding.Severity ruleSeverity;
    private final String cwe;

    /**
     * @param ruleId           stable rule id (e.g. {@code "MisraCpp_0_1_1"}).
     * @param ruleDescription  short human-readable description.
     * @param ruleType         the rule type; controls the default
     *                         source/sink/sanitizer family.
     * @param ruleSeverity     severity for produced findings.
     * @param cwe              CWE id associated with the rule (may be
     *                         {@code null}).
     * @param sources          explicit source function-name set. Empty
     *                         means use the type default.
     * @param sinks            explicit sink function-name set. Empty
     *                         means use the type default.
     * @param sanitizers       explicit sanitizer function-name set.
     *                         Empty means use the type default.
     */
    public TaintRuleChecker(String ruleId,
                            String ruleDescription,
                            RuleType ruleType,
                            Finding.Severity ruleSeverity,
                            String cwe,
                            Set<String> sources,
                            Set<String> sinks,
                            Set<String> sanitizers) {
        this.ruleId = ruleId;
        this.ruleDescription = ruleDescription;
        this.ruleType = ruleType == null ? RuleType.GENERIC_TAINT : ruleType;
        this.ruleSeverity = ruleSeverity == null
                ? Finding.Severity.MEDIUM : ruleSeverity;
        this.cwe = cwe;
        // Materialize the rule's function-name sets into the global
        // registry, namespaced under the rule id. Empty sets fall
        // back to the type default.
        Set<String> effSources = effective(sources,
                defaultFamilyKeys(this.ruleType).sources);
        Set<String> effSinks = effective(sinks,
                defaultFamilyKeys(this.ruleType).sinks);
        Set<String> effSanitizers = effective(sanitizers,
                defaultFamilyKeys(this.ruleType).sanitizers);
        String sk = "rule:" + ruleId + ":sources";
        String snk = "rule:" + ruleId + ":sinks";
        String snz = "rule:" + ruleId + ":sanitizers";
        SinkFamilyRegistry.defaults().register(sk, effSources);
        SinkFamilyRegistry.defaults().register(snk, effSinks);
        SinkFamilyRegistry.defaults().register(snz, effSanitizers);
        setFamilyKeys(sk, snk, snz);
    }

    private static Set<String> effective(Set<String> explicit, String familyKey) {
        if (explicit != null && !explicit.isEmpty()) {
            return new LinkedHashSet<>(explicit);
        }
        return new LinkedHashSet<>(
                SinkFamilyRegistry.defaults().family(familyKey));
    }

    /**
     * The default source / sink / sanitizer family keys for a given
     * {@link RuleType}.
     */
    public static FamilyKeys defaultFamilyKeys(RuleType type) {
        if (type == null) type = RuleType.GENERIC_TAINT;
        switch (type) {
            case COMMAND_INJECTION:
                return new FamilyKeys("taint.sources", "command.sinks",
                        "command-sanitizers");
            case SQL_INJECTION:
                return new FamilyKeys("taint.sources", "sql.sinks",
                        "sql-sanitizers");
            case LDAP_INJECTION:
                return new FamilyKeys("taint.sources", "ldap.sinks",
                        "ldap-sanitizers");
            case FORMAT_STRING:
                return new FamilyKeys("taint.sources", "format-string.sinks",
                        "format-string-sanitizers");
            case PATH_TRAVERSAL:
                return new FamilyKeys("taint.sources", "file-path.sinks",
                        "path-sanitizers");
            case PROCESS_CONTROL:
                return new FamilyKeys("taint.sources", "process-control.sinks",
                        "process-control-sanitizers");
            case XXE:
                return new FamilyKeys("taint.sources", "xml.sinks",
                        "xml-sanitizers");
            case UNSAFE_DESERIALIZATION:
                return new FamilyKeys("taint.sources", "deserialization.sinks",
                        "deserialization-sanitizers");
            case SSRF:
                return new FamilyKeys("taint.sources", "ssrf.sinks",
                        "ssrf-sanitizers");
            case JNDI_INJECTION:
                return new FamilyKeys("taint.sources", "jndi.sinks",
                        "jndi-sanitizers");
            case REGEX_INJECTION:
                return new FamilyKeys("taint.sources", "regex.sinks",
                        "regex-sanitizers");
            case XPATH_INJECTION:
                return new FamilyKeys("taint.sources", "xpath.sinks",
                        "xpath-sanitizers");
            case GENERIC_TAINT:
            case NONE:
            default:
                return new FamilyKeys("taint.sources", "taint.sinks",
                        "taint.sinks");
        }
    }

    /** Carrier for the three family keys a TaintRuleChecker needs. */
    public static final class FamilyKeys {
        public final String sources;
        public final String sinks;
        public final String sanitizers;
        public FamilyKeys(String sources, String sinks, String sanitizers) {
            this.sources = sources;
            this.sinks = sinks;
            this.sanitizers = sanitizers;
        }
    }

    @Override public String id() { return ruleId; }
    @Override public String description() { return ruleDescription; }
    @Override public Finding.Severity defaultSeverity() { return ruleSeverity; }
    public RuleType ruleType() { return ruleType; }
    public String cwe() { return cwe; }

    @Override
    protected String ruleIdForFinding() { return ruleId; }
}
