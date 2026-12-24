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

import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.format.IssueType;

/**
 * External, language-neutral metadata for a single
 * rule. Pairs an on-disk {@link RuleId} (UUID + name) with
 * the human-facing documentation (description, CWE,
 * severity, tags) and a <b>Java class mapping</b> so
 * external config files can name a rule without referencing
 * the Java classpath.
 *
 * <h2>Why a separate {@code RuleDef}?</h2>
 * <p>The {@link Checker} interface already exposes
 * {@code id()}, {@code description()}, and {@code
 * defaultSeverity()}. But those values are hard-coded in
 * Java source — there's no way for a user-supplied
 * {@code fathom.yaml} to override them, suppress a rule
 * without code changes, or wire a custom Java class to
 * an existing UUID. {@code RuleDef} is the bridge between
 * the static Java world and the dynamic config world.</p>
 *
 * <p>Each {@code RuleDef} maps a {@link RuleId} to a Java
 * class via {@link #javaClass()}. The {@link RuleRegistry}
 * uses that mapping to instantiate the rule at startup.
 * Multiple {@code RuleDef}s may share a Java class (e.g.
 * the same {@code TaintChecker} backs both
 * {@code TAINT_SQL_INJECTION} and
 * {@code TAINT_PATH_TRAVERSAL}); each then uses a
 * distinct {@code description}, {@code tags}, and
 * {@code severity} to differentiate the finding output.</p>
 *
 * <p>Threading: instances are immutable; the registry
 * shares one across all engine runs.</p>
 */
public final class RuleDef {

    private final RuleId id;
    private final String javaClass;
    private final String description;
    private final Finding.Severity severity;
    private final IssueType type;
    private final List<String> cwe;
    private final List<String> tags;
    /**
     * R310: the standards this rule belongs to.
     *
     * <p>Distinct from {@link #cwe()} and {@link #tags()}: a CWE is a
     * weakness, a tag is a label, and a standard is a normative document
     * with a section - {@code "misra-cpp-2023:5.13.3"}. The AST rules
     * carry standards rather than CWEs, because the same syntactic
     * construct is a violation of several guidelines and of no single
     * weakness.</p>
     *
     * <p>The standards travel to the report as the rule's tags, so a
     * consumer can route a finding by the guideline it breaks. They are
     * deliberately <em>not</em> part of {@link #cwe()} or
     * {@link #tags()}: those two are what the legacy weakness fallback
     * matches against, and a rule that lists {@code cwe-758} there would
     * claim findings it did not produce.</p>
     */
    private final List<String> standards;
    private final boolean enabled;
    /** Optional override for the rule's checker-id
     *  (the id of the detector this rule stands for). */
    private final String checkerIdOverride;
    /**
     * R304: the CWE this rule is <em>about</em>, when it is about
     * exactly one.
     *
     * <p>Two rules can cover the same CWE - the detailed
     * {@code IntegerOverflowChecker} covers CWE-190 and CWE-191, and
     * the narrow-whitelist rule covers the same two.  When a finding
     * arrives with the legacy {@code fathom:CWE-XXX} id, one of them
     * has to be chosen, and the choice used to be made by looking for
     * the CWE number inside the rule's <em>name</em>
     * ({@code "CWE_190_INTEGER_OVERFLOW"} contains "190", so it won).
     * A name is not a place for a mapping: the rules are named after
     * what they check now, so the mapping has to be stated where the
     * rule is stated.</p>
     *
     * <p>Empty when the rule is not about one CWE in particular - the
     * detailed checkers cover a family, and the rule that is about a
     * single CWE is the one that says so.</p>
     */
    private final String primaryCwe;

    private RuleDef(Builder b) {
        this.id = Objects.requireNonNull(b.id, "id");
        this.javaClass = Objects.requireNonNull(b.javaClass, "javaClass");
        this.description = Objects.requireNonNullElse(b.description, "");
        this.severity = Objects.requireNonNullElse(b.severity,
                Finding.Severity.MEDIUM);
        this.type = Objects.requireNonNullElse(b.type,
                IssueType.VULNERABILITY);
        this.cwe = b.cwe == null ? List.of() : List.copyOf(b.cwe);
        this.tags = b.tags == null ? List.of() : List.copyOf(b.tags);
        this.standards = b.standards == null ? List.of() : List.copyOf(b.standards);
        this.enabled = b.enabled;
        this.checkerIdOverride = b.checkerIdOverride;
        this.primaryCwe = b.primaryCwe;
    }

    public RuleId id()                 { return id; }
    public String javaClass()           { return javaClass; }
    public String description()         { return description; }
    public Finding.Severity severity() { return severity; }
    public IssueType type()             { return type; }
    public List<String> cwe()           { return cwe; }
    public List<String> tags()          { return tags; }
    /** R310: the standards this rule belongs to. */
    public List<String> standards()     { return standards; }
    public boolean enabled()            { return enabled; }

    /**
     * R304: the CWE this rule is about, when it is about exactly one.
     * Empty when it covers a family.
     */
    public Optional<String> primaryCwe() {
        return Optional.ofNullable(primaryCwe);
    }

    /**
     * If non-null, the id of the <em>detector</em> this rule stands
     * for.
     *
     * <p>A rule normally stands for the detector whose Java class it
     * names, and that is what the scan runner resolves a finding
     * through. A rule that declares an id here says something
     * else: it claims that detector, and every finding that detector
     * produces is filed under this rule.</p>
     *
     * <p>Two uses:</p>
     * <ul>
     *   <li>a user declares a rule of their own over a built-in
     *       detector - the rule claims it, and the built-in rule
     *       does not report the same defect a second time;</li>
     *   <li>several rules stand for one detector, and each claims the
     *       detector's findings under its own name.</li>
     * </ul>
     *
     * <p>A rule that did not run owns nothing: the claim only counts
     * for a rule the scan actually ran.</p>
     */
    public Optional<String> checkerIdOverride() {
        return Optional.ofNullable(checkerIdOverride);
    }

    /** Builder. */
    public static Builder builder() { return new Builder(); }

    public static final class Builder {
        private RuleId id;
        private String javaClass;
        private String description;
        private Finding.Severity severity;
        private IssueType type;
        private List<String> cwe;
        private List<String> tags;
        private List<String> standards;
        private boolean enabled = true;
        private String checkerIdOverride;
        private String primaryCwe;

        public Builder id(RuleId id)                         { this.id = id; return this; }
        public Builder javaClass(String fqcn)                { this.javaClass = fqcn; return this; }
        public Builder description(String d)                 { this.description = d; return this; }
        public Builder severity(Finding.Severity s)         { this.severity = s; return this; }
        public Builder type(IssueType t)                     { this.type = t; return this; }
        public Builder cwe(List<String> c)                  { this.cwe = c; return this; }
        public Builder cwe(String... c)                     { this.cwe = List.of(c); return this; }
        public Builder tags(List<String> t)                  { this.tags = t; return this; }
        public Builder tags(String... t)                     { this.tags = List.of(t); return this; }
        /** R310: the standards this rule belongs to. */
        public Builder standards(List<String> s)             { this.standards = s; return this; }
        public Builder standards(String... s)                { this.standards = List.of(s); return this; }
        public Builder enabled(boolean e)                    { this.enabled = e; return this; }
        public Builder checkerIdOverride(String s)          { this.checkerIdOverride = s; return this; }
        /** The CWE this rule is about, when it is about one. */
        public Builder primaryCwe(String c)                 { this.primaryCwe = c; return this; }

        public RuleDef build() { return new RuleDef(this); }
    }
}
