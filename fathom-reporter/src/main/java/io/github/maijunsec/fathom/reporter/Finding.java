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
package io.github.maijunsec.fathom.reporter;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import io.github.maijunsec.fathom.reporter.format.PathLocation;
import io.github.maijunsec.fathom.tac.ir.SourceLocation;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;

/**
 * One issue / defect produced by a verification scan.
 *
 * <p>Finding is immutable and carries enough context for
 * downstream consumers (IDE, dashboard, SARIF exporter) to
 * present it. It re-uses the canonical
 * {@link io.github.maijunsec.fathom.rules.Finding.Severity} /
 * {@link io.github.maijunsec.fathom.rules.Finding.Kind} enums so the
 * data-flow engine, the AST rule executors, and the
 * reporter all share a single vocabulary.</p>
 *
 * <p>The {@code io.github.maijunsec.fathom.rules.Finding} class is the
 * canonical home for the enum vocabulary (it's a pure
 * leaf module with no other dependencies). The nested
 * enums in this class are fully-mirrored aliases for the
 * rules enums; the helper methods {@code canonical()}
 * and {@code fromCanonical()} perform the loss-less
 * mapping via an {@link EnumMap} populated in the static
 * initializer.</p>
 *
 * <p>Lives in {@code fathom-reporter} (not
 * {@code fathom-dfa}) so the engine and the consumer
 * module agree on a single canonical type and there is
 * no circular dependency between the analysis engine and
 * the reporting layer.</p>
 */
public class Finding {

    // ────────── aliases for the io.github.maijunsec.fathom.rules.Finding enums ──────────
    // The actual enum values live in {@link io.github.maijunsec.fathom.rules.Finding};
    // these inner enums are kept so the 200+ existing data-flow
    // checkers that historically imported
    // {@code io.github.maijunsec.fathom.reporter.Finding.Kind} and
    // {@code .Severity} keep compiling with the same
    // {@code Finding.Kind.MEMORY_LEAK} syntax. They are wired
    // to the canonical enums by the EnumMap below (constructed
    // in the static initializer).

    public enum Severity { INFO, LOW, MEDIUM, HIGH, CRITICAL }

    public enum Kind {
        TAINT_FLOW,
        BUFFER_OVERFLOW,
        MEMORY_LEAK,
        USE_AFTER_FREE,
        DOUBLE_FREE,
        NULL_DEREFERENCE,
        UNINITIALISED_READ,
        INTEGER_OVERFLOW,
        // R167: format string (CWE-134) — non-const format argument to
        // printf family.
        FORMAT_STRING,
        DIVISION_BY_ZERO,
        SUSPICIOUS_PATH,
        DANGEROUS_FUNCTION,
        OBSOLETE_FUNCTION,
        MISSING_DEFAULT_CASE,
        OMITTED_BREAK,
        INFINITE_LOOP,
        UNCHECKED_MALLOC,
        STYLE_RULE,
        // R117: code-quality checkers (DEADCODE / UNREACHABLE /
        // INFINITE_LOOP / UNUSED_VALUE / USELESS_CALL / NO_EFFECT).
        DEADCODE, UNREACHABLE, UNUSED_VALUE, NO_EFFECT, USELESS_CALL,
        // R118-1: SIZEOF_MISMATCH (CWE-467).
        SIZEOF_MISMATCH,
        // R118-2: BAD_ALLOC_STRLEN (CWE-131/467).
        BAD_ALLOC_STRLEN;

        private static final Map<io.github.maijunsec.fathom.rules.Finding.Kind, Kind> FROM_CANONICAL;
        private static final Map<Kind, io.github.maijunsec.fathom.rules.Finding.Kind> TO_CANONICAL;

        static {
            FROM_CANONICAL = new EnumMap<>(io.github.maijunsec.fathom.rules.Finding.Kind.class);
            TO_CANONICAL = new EnumMap<>(Kind.class);
            for (Kind k : values()) {
                io.github.maijunsec.fathom.rules.Finding.Kind canonical =
                        io.github.maijunsec.fathom.rules.Finding.Kind.valueOf(k.name());
                TO_CANONICAL.put(k, canonical);
                FROM_CANONICAL.put(canonical, k);
            }
        }

        /** Map to the canonical rules enum. */
        public io.github.maijunsec.fathom.rules.Finding.Kind canonical() {
            return TO_CANONICAL.get(this);
        }

        /** Map from the canonical rules enum. */
        public static Kind fromCanonical(io.github.maijunsec.fathom.rules.Finding.Kind k) {
            return FROM_CANONICAL.get(k);
        }
    }

    private final Kind kind;
    private final Severity severity;
    private final String message;
    /** Nullable: AST-only style checks have no corresponding TAC function. */
    private final TacFunction function;
    /** Nullable. */
    private final TacInstruction atInstruction;
    /** Nullable. */
    private final SourceLocation location;
    /** Nullable: Z3 counter-example summary. */
    private final String counterexample;
    /** Stable, machine-readable rule id. */
    private final String ruleId;
    /** Standards the rule is associated with. Never null. */
    private final List<String> standards;
    /**
     * R113: explicit data-flow path from the source(s) to
     * the sink (the "where the bug propagates from"). The
     * reporter renders this as a SARIF-style
     * {@code codeFlow} object so consumers can show the
     * path to the user. Empty for style rules or for
     * pre-R113 checkers that don't track a path; the
     * emitter falls back to a single SINK location in that
     * case.
     */
    private final List<PathLocation> pathLocations;
    /**
     * R309: the id of the <em>detector</em> that produced this
     * finding - the id of the checker, not the id of the rule.
     *
     * <p>The rule id answers "which rule is this defect
     * reported under"; that is a decision the rule registry
     * makes, and it is made from the rule set the scan runs.
     * The producer answers a different question - "which
     * detector saw this" - and only the detector can answer
     * it, because several rules can share one detector and one
     * detector can report under several ids.</p>
     *
     * <p>Nullable: a finding that was not produced by a
     * checker (an AST-only style rule) has no producer.</p>
     */
    private final String producerId;

    public Finding(Kind kind, Severity severity, String message,
                  TacFunction function, TacInstruction atInstruction,
                  SourceLocation location, String counterexample) {
        this(kind, severity, message, function, atInstruction, location,
                counterexample, null, List.of(), List.of());
    }

    public Finding(Kind kind, Severity severity, String message,
                  TacFunction function, TacInstruction atInstruction,
                  SourceLocation location, String counterexample,
                  String ruleId) {
        this(kind, severity, message, function, atInstruction, location,
                counterexample, ruleId, List.of(), List.of());
    }

    public Finding(Kind kind, Severity severity, String message,
                  TacFunction function, TacInstruction atInstruction,
                  SourceLocation location, String counterexample,
                  String ruleId, List<String> standards) {
        this(kind, severity, message, function, atInstruction, location,
                counterexample, ruleId, standards, List.of());
    }

    /**
     * R113: full ctor including the explicit
     * source-to-sink data-flow path. {@code pathLocations}
     * may be empty; the reporter will fall back to a
     * single SINK location derived from
     * {@code atInstruction}.
     */
    public Finding(Kind kind, Severity severity, String message,
                  TacFunction function, TacInstruction atInstruction,
                  SourceLocation location, String counterexample,
                  String ruleId, List<String> standards,
                  List<PathLocation> pathLocations) {
        this(kind, severity, message, function, atInstruction, location,
                counterexample, ruleId, standards, pathLocations, null);
    }

    /**
     * R309: full ctor including the id of the detector that
     * produced the finding.
     *
     * @param producerId the id of the producing detector, or
     *                   {@code null} when the finding did not
     *                   come from a checker
     */
    public Finding(Kind kind, Severity severity, String message,
                  TacFunction function, TacInstruction atInstruction,
                  SourceLocation location, String counterexample,
                  String ruleId, List<String> standards,
                  List<PathLocation> pathLocations, String producerId) {
        this.kind = Objects.requireNonNull(kind, "kind");
        this.severity = Objects.requireNonNull(severity, "severity");
        this.message = Objects.requireNonNull(message, "message");
        this.function = function;
        this.atInstruction = atInstruction;
        this.location = location;
        this.counterexample = counterexample;
        this.ruleId = ruleId;
        this.standards = standards == null
                ? List.of()
                : Collections.unmodifiableList(new ArrayList<>(standards));
        this.pathLocations = pathLocations == null
                ? List.of()
                : Collections.unmodifiableList(new ArrayList<>(pathLocations));
        this.producerId = producerId;
    }

    public Kind kind() { return kind; }
    public Severity severity() { return severity; }
    public String message() { return message; }
    public TacFunction function() { return function; }
    public TacInstruction atInstruction() { return atInstruction; }
    public SourceLocation location() { return location; }
    public String counterexample() { return counterexample; }
    public String ruleId() { return ruleId; }
    public List<String> standards() { return standards; }
    /** R113: explicit source-to-sink data-flow path. */
    public List<PathLocation> pathLocations() { return pathLocations; }
    /**
     * R309: the id of the detector that produced this finding,
     * or {@code null} when it did not come from a checker.
     */
    public String producerId() { return producerId; }

    /**
     * R308: a copy of this finding that carries another rule id.
     *
     * <p>Everything else - the kind, the severity, the message, the
     * location, the counter-example, the standards and the path -
     * is kept as it was: only the rule that the finding belongs to
     * changes.</p>
     */
    public Finding withRuleId(String newRuleId) {
        return new Finding(kind, severity, message, function, atInstruction,
                location, counterexample, newRuleId, standards, pathLocations,
                producerId);
    }

    /**
     * R309: a copy of this finding that names the detector that
     * produced it.
     *
     * <p>Everything else - the kind, the severity, the message, the
     * location, the counter-example, the rule id, the standards and
     * the path - is kept as it was: only the producer changes.</p>
     */
    public Finding withProducerId(String newProducerId) {
        return new Finding(kind, severity, message, function, atInstruction,
                location, counterexample, ruleId, standards, pathLocations,
                newProducerId);
    }

    @Override public String toString() {
        String loc = location == null ? "<unknown>" : location.toString();
        String fnName = function == null ? "<no-function>" : function.name();
        return "[" + severity + "] " + (ruleId == null ? kind.name() : ruleId)
                + " in " + fnName + "@" + loc
                + ": " + message
                + (counterexample == null ? "" : "  [Z3 counterexample: " + counterexample + "]");
    }
}
