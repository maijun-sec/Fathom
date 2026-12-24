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

import java.util.Objects;
import java.util.UUID;

/**
 * Stable, language-neutral identifier for a {@link
 * io.github.maijunsec.fathom.dfa.analyze.Checker}.
 *
 * <p>Each rule has two names:</p>
 * <ul>
 *   <li>A <b>UUID</b> ({@link #uuid()}) — globally unique, used
 *       in machine-readable output (JSON, SARIF, NDJSON), in
 *       suppression files, and in any cross-tool integration
 *       (CI, dashboards, baselines). The UUID never changes
 *       for the life of a rule, even across renames.</li>
 *   <li>A <b>name</b> ({@link #name()}) — human-friendly,
 *       following the Java static-constant naming convention
 *       ({@code UPPER_SNAKE_CASE}). Used in the CLI ({@code
 *       --rule NULL_POINTER_DEREFERENCE}), in {@code
 *       fathom.yaml} config files, and in log output. The
 *       name can be aliased (multiple names → one rule) for
 *       backwards compatibility, but the UUID is the source
 *       of truth.</li>
 * </ul>
 *
 * <p>Two rule ids are equal iff both their UUID and name
 * match. The {@link RuleRegistry} enforces uniqueness by UUID
 * (so the registry can never accidentally register two
 * classes with the same UUID) and by name (so CLI flags
 * can't have ambiguous spellings).</p>
 *
 * <h2>Why a record + UUID, not just a String?</h2>
 * <p>Pre-R113 the only stable identifier for a rule was the
 * {@code id()} string on the {@link
 * io.github.maijunsec.fathom.dfa.analyze.Checker} interface, e.g.
 * {@code "NullPtrDereference"}. This was unstable across
 * renames, fragile to typos in config files, and
 * machine-unfriendly. The UUID is the contract; the name
 * is the alias.</p>
 */
public record RuleId(UUID uuid, String name) {

    public RuleId {
        Objects.requireNonNull(uuid, "uuid");
        Objects.requireNonNull(name, "name");
        if (name.isBlank()) {
            throw new IllegalArgumentException("RuleId.name is blank");
        }
        // Enforce Java static-constant naming. ALL_CAPS_SNAKE_CASE.
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '_';
            if (!ok) {
                throw new IllegalArgumentException(
                        "RuleId.name must be UPPER_SNAKE_CASE: \"" + name + "\"");
            }
        }
        if (name.charAt(0) >= '0' && name.charAt(0) <= '9') {
            throw new IllegalArgumentException(
                    "RuleId.name must not start with a digit: \"" + name + "\"");
        }
    }

    /** Compact factory: parse a UUID from the canonical
     *  "uuid,name" string form used by the rule catalog
     *  and config files. Whitespace around the comma is
     *  trimmed. */
    public static RuleId parse(String spec) {
        Objects.requireNonNull(spec, "spec");
        int comma = spec.indexOf(',');
        if (comma < 0) {
            throw new IllegalArgumentException(
                    "RuleId.parse expects \"uuid,name\", got: " + spec);
        }
        UUID uuid = UUID.fromString(spec.substring(0, comma).trim());
        String name = spec.substring(comma + 1).trim();
        return new RuleId(uuid, name);
    }

    /** Canonical "uuid,name" form. */
    public String spec() {
        return uuid + "," + name;
    }

    @Override
    public String toString() {
        return spec();
    }
}
