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

/**
 * Categorises a {@link TaintRule} (or any other flow-style rule) by
 * vulnerability family. The type is the canonical machine-readable
 * key the data-flow engine uses to pick the right source / sink /
 * sanitiser family, the corresponding CWE number, the corresponding
 * Finding.Kind, and the ruleId prefix in reports.
 *
 * <p>The set is intentionally kept small and stable. New entries
 * should be added with a clear CWE mapping; rules that do not fit
 * any specific type fall back to {@link #GENERIC_TAINT} and inherit
 * the legacy monolithic TaintChecker behaviour.</p>
 *
 * <h2>Stable string id</h2>
 *
 * <p>{@link #id()} is the value the engine logs and the value
 * carried in the {@code ruleId} field of a {@link RuleViolation}
 * (e.g. {@code "CommandInjection"}). Adding new values is
 * non-breaking; renaming or removing existing values is a breaking
 * change for downstream consumers (CI dashboards, SARIF exporters,
 * etc.).</p>
 */
public enum RuleType {

    /** OS command injection. CWE-78 / CWE-77 / CWE-88.
     *  Sink family: {@code command.sinks}. */
    COMMAND_INJECTION("CommandInjection", "CWE-78"),

    /** SQL injection. CWE-89.
     *  Sink family: {@code sql.sinks}. */
    SQL_INJECTION("SqlInjection", "CWE-89"),

    /** LDAP injection. CWE-90.
     *  Sink family: {@code ldap.sinks}. */
    LDAP_INJECTION("LdapInjection", "CWE-90"),

    /** Uncontrolled format string. CWE-134.
     *  Sink family: {@code format-string.sinks}. */
    FORMAT_STRING("FormatString", "CWE-134"),

    /** Path traversal. CWE-22 / CWE-23 / CWE-36 / CWE-41.
     *  Sink family: {@code file-path.sinks}.
     *  Sanitiser family: {@code path-sanitizers}. */
    PATH_TRAVERSAL("PathTraversal", "CWE-22"),

    /** Process control / dynamic library loading. CWE-114 /
     *  CWE-426 / CWE-427.
     *  Sink family: {@code process-control.sinks}. */
    PROCESS_CONTROL("ProcessControl", "CWE-114"),

    /** Generic taint flow. Catches anything that does not match
     *  a more specific type. Kept for backward compatibility with
     *  the legacy monolithic TaintChecker id {@code "Taint"}. */
    GENERIC_TAINT("Taint", null),

    /** XML external entity injection. CWE-611. */
    XXE("Xxe", "CWE-611"),

    /** Unsafe deserialisation of untrusted data. CWE-502. */
    UNSAFE_DESERIALIZATION("UnsafeDeserialization", "CWE-502"),

    /** Server-side request forgery. CWE-918. */
    SSRF("Ssrf", "CWE-918"),

    /** Log4j-style JNDI lookup. CWE-917. */
    JNDI_INJECTION("JndiInjection", "CWE-917"),

    /** Regular expression injection. CWE-1333. */
    REGEX_INJECTION("RegexInjection", "CWE-1333"),

    /** XPath injection. CWE-643. */
    XPATH_INJECTION("XPathInjection", "CWE-643"),

    /** No-op type for non-taint rules (e.g. StyleRule). The engine
     *  uses it to skip TaintChecker-specific behaviour. */
    NONE("None", null);

    private final String id;
    private final String defaultCwe;

    RuleType(String id, String defaultCwe) {
        this.id = id;
        this.defaultCwe = defaultCwe;
    }

    /** Stable string id, e.g. {@code "CommandInjection"}. */
    public String id() { return id; }

    /** Default CWE id associated with the type, or {@code null}
     *  when the rule carries no canonical CWE. */
    public String defaultCwe() { return defaultCwe; }

    /** Resolves a type by {@link #id()} or enum name (e.g.
     *  {@code "SQL_INJECTION"}, {@code "COMMAND_INJECTION"}).
     *  Case-insensitive. Returns {@link #GENERIC_TAINT} for
     *  unknown values (default for old rules that did not declare
     *  a type). */
    public static RuleType fromId(String name) {
        if (name == null || name.isEmpty()) return GENERIC_TAINT;
        String trimmed = name.trim();
        for (RuleType t : values()) {
            if (t.id.equalsIgnoreCase(trimmed)) return t;
            if (t.name().equalsIgnoreCase(trimmed)) return t;
        }
        return GENERIC_TAINT;
    }

    /** True for data-flow rule types (everything other than NONE
     *  and GENERIC_TAINT). The data-flow engine uses this to decide
     *  whether to take the per-type TaintRuleChecker path or fall
     *  back to the legacy monolithic TaintChecker path. */
    public boolean isSpecific() {
        return this != NONE && this != GENERIC_TAINT;
    }
}
