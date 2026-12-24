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

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Comparator;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.ServiceLoader;
import java.util.UUID;
import java.util.function.Supplier;

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.format.IssueType;

/**
 * Maps {@link RuleId} to (a) the rule's documentation
 * metadata ({@link RuleDef}) and (b) the Java class that
 * implements the {@link Checker} the rule wraps. Built
 * once at scan startup, consulted once per rule enable
 * decision.
 *
 * <h2>Build paths</h2>
 * <ul>
 *   <li>{@link #builder()} — programmatic, used by tests
 *       and by the YAML config loader.</li>
 *   <li>{@link #withBuiltinDefaults()} — loads the
 *       engine's built-in CWE rules (the same 14 that
 *       ship in {@code fathom-dfa} today). Each rule's
 *       UUID is fixed; the canonical name is the
 *       {@link Checker#id()} of the underlying Java class,
 *       upper-cased to match the Java static-constant
 *       convention.</li>
 *   <li>{@link #viaServiceLoader()} — discovers
 *       externally-packaged rules (future use; ServiceLoader
 *       META-INF/services/ file).</li>
 * </ul>
 *
 * <h2>Threading</h2>
 * Immutable after {@link #build()}. Shared across all
 * concurrent scan workers.
 */
public final class RuleRegistry {

    /** Rule-id → documentation + java-class mapping. */
    private final Map<RuleId, RuleDef> byId;
    /** Name → RuleId, for CLI / YAML lookup. */
    private final Map<String, RuleId> byName;
    /** UUID → RuleId, for the rare case a caller only has
     *  the UUID string. */
    private final Map<UUID, RuleId> byUuid;
    /**
     * R614: the rules in a deterministic order (by name, then UUID).
     *
     * <p>{@link #byId} is a {@link Map#copyOf} immutable map, and the
     * JDK deliberately randomises the iteration order of those on
     * every JVM run (a per-process salt inside
     * {@code ImmutableCollections}). Any consumer that breaks a tie by
     * "first match wins" therefore picked a <em>different</em> rule
     * from one run to the next.</p>
     *
     * <p>The damage was not cosmetic: {@code ScanRunner#buildIssue}
     * resolves a legacy {@code fathom:CWE-XXX} rule id by matching it
     * against every rule whose {@code cwe[]} / {@code tags[]} contains
     * that CWE, and several rules share a CWE (CWE-121 is claimed by
     * BUFFER_OVERFLOW, BUFFER_BOUNDS_NARROW,
     * CWE_121_STACK_BUFFER_OVERFLOW and TAINTED_SCALAR alike). The
     * winner was decided by iteration order, so the very same finding
     * was reported under a different rule id on every scan &mdash;
     * which breaks baseline suppression (the baseline key contains
     * the rule id) and makes CI diffs noisy.</p>
     */
    private final List<RuleDef> ordered;

    private RuleRegistry(Map<RuleId, RuleDef> rules) {
        this.byId = Map.copyOf(rules);
        this.byName = new LinkedHashMap<>();
        this.byUuid = new LinkedHashMap<>();
        // R614: iterate the rules in a deterministic order (by name,
        // then UUID) so that every "first match wins" tie-break is a
        // property of the rule set rather than of the JVM run.
        List<Map.Entry<RuleId, RuleDef>> entries = new ArrayList<>(rules.entrySet());
        entries.sort(Comparator
                .comparing((Map.Entry<RuleId, RuleDef> e) -> e.getKey().name(),
                           Comparator.nullsFirst(Comparator.naturalOrder()))
                .thenComparing(e -> e.getKey().uuid().toString()));
        for (Map.Entry<RuleId, RuleDef> entry : entries) {
            RuleId rid = entry.getKey();
            // Name uniqueness: a name may only map to one rule.
            // (UUIDs are by construction unique; we still
            //  check both to fail fast on misconfiguration.)
            if (byName.put(rid.name(), rid) != null) {
                throw new IllegalStateException(
                        "duplicate rule name: " + rid.name());
            }
            if (byUuid.put(rid.uuid(), rid) != null) {
                throw new IllegalStateException(
                        "duplicate rule UUID: " + rid.uuid());
            }
        }
        List<RuleDef> orderedRules = new ArrayList<>(entries.size());
        for (Map.Entry<RuleId, RuleDef> e : entries) {
            orderedRules.add(e.getValue());
        }
        this.ordered = Collections.unmodifiableList(orderedRules);
    }

    /**
     * R614: the registered rules, in a deterministic order (by name,
     * then UUID). Never iterate {@link #byId} directly for anything
     * order-sensitive &mdash; its iteration order is randomised per JVM
     * run.
     */
    public Collection<RuleDef> rules() { return ordered; }
    public int size() { return byId.size(); }

    public Optional<RuleDef> byId(RuleId id) {
        return Optional.ofNullable(byId.get(id));
    }

    public Optional<RuleDef> byName(String name) {
        return Optional.ofNullable(byName.get(name))
                .map(byId::get);
    }

    public Optional<RuleDef> byUuid(UUID uuid) {
        return Optional.ofNullable(byUuid.get(uuid))
                .map(byId::get);
    }

    /** Resolve the rule id by any of UUID, name, or
     *  {@code "uuid,name"} form. Used by the CLI to
     *  accept either spelling. */
    public Optional<RuleDef> resolve(String token) {
        if (token == null || token.isBlank()) return Optional.empty();
        if (byName.containsKey(token)) return byName(token);
        if (token.indexOf(',') > 0) {
            return byId(RuleId.parse(token));
        }
        // Try UUID parse.
        try {
            UUID uuid = UUID.fromString(token);
            return byUuid(uuid);
        } catch (IllegalArgumentException ignored) {
            return Optional.empty();
        }
    }

    /** Create a checker instance for {@code def}. Caches
     *  instances within a single {@code instances} map so
     *  multiple rules backed by the same Java class share
     *  one checker (preserves the R29 cross-function
     *  state model). */
    public Checker instantiate(RuleDef def, Map<String, Checker> instances) {
        Objects.requireNonNull(def, "def");
        Objects.requireNonNull(instances, "instances");
        String key = def.javaClass();
        return instances.computeIfAbsent(key, k -> {
            try {
                Class<?> cls = Class.forName(k);
                if (!Checker.class.isAssignableFrom(cls)) {
                    throw new IllegalStateException(
                            k + " does not implement "
                                    + Checker.class.getName());
                }
                return (Checker) cls.getDeclaredConstructor().newInstance();
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException(
                        "Cannot instantiate rule " + def.id()
                                + " (" + k + ")", e);
            }
        });
    }

    public static Builder builder() { return new Builder(); }

    public static final class Builder {
        private final Map<RuleId, RuleDef> rules = new LinkedHashMap<>();

        public Builder add(RuleDef def) {
            Objects.requireNonNull(def, "def");
            RuleDef prev = rules.put(def.id(), def);
            if (prev != null) {
                throw new IllegalStateException(
                        "duplicate rule id: " + def.id()
                                + " (was " + prev.javaClass()
                                + ", now " + def.javaClass() + ")");
            }
            return this;
        }

        public Builder addAll(Iterable<RuleDef> defs) {
            for (RuleDef d : defs) add(d);
            return this;
        }

        public RuleRegistry build() { return new RuleRegistry(rules); }
    }

    // ───────────────────────── built-in defaults ─────────────────────────

    /**
     * The canonical UUID for every built-in CWE rule. The
     * numbers are random-but-stable; once published, never
     * change them (CI baselines depend on the UUID being
     * stable across releases).
     */
    public static final class Builtins {
        private Builtins() {}

        // The 14 rules that ship in fathom-dfa. Each UUID is
        // a stable v4 namespace UUID; the names are the
        // UPPER_SNAKE_CASE form of the underlying Checker id.
        public static final UUID NULL_POINTER_DEREFERENCE    = UUID.fromString("7c2b3a8e-4d1a-4e9f-9a1b-2c3d4e5f6a7b");
        public static final UUID USE_AFTER_FREE             = UUID.fromString("9d4e5f6a-7b8c-9d0e-1f2a-3b4c5d6e7f8a");
        public static final UUID DOUBLE_FREE                = UUID.fromString("5a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d");
        public static final UUID MEMORY_LEAK                = UUID.fromString("3c4d5e6f-7a8b-9c0d-1e2f-3a4b5c6d7e8f");
        public static final UUID INTEGER_OVERFLOW           = UUID.fromString("1e2f3a4b-5c6d-7e8f-9a0b-1c2d3e4f5a6b");
        public static final UUID DIVIDE_BY_ZERO             = UUID.fromString("8f9a0b1c-2d3e-4f5a-6b7c-8d9e0f1a2b3c");
        public static final UUID BUFFER_OVERFLOW            = UUID.fromString("6a7b8c9d-0e1f-2a3b-4c5d-6e7f8a9b0c1d");
        public static final UUID TAINT                      = UUID.fromString("4b5c6d7e-8f9a-0b1c-2d3e-4f5a6b7c8d9e");
        public static final UUID UNCHECKED_RETURN           = UUID.fromString("2c3d4e5f-6a7b-8c9d-0e1f-2a3b4c5d6e7f");
        public static final UUID UNINITIALIZED_READ         = UUID.fromString("0d1e2f3a-4b5c-6d7e-8f9a-0b1c2d3e4f5a");
        public static final UUID DANGEROUS_FUNCTION         = UUID.fromString("9e0f1a2b-3c4d-5e6f-7a8b-9c0d1e2f3a4b");
        public static final UUID WEAK_CRYPTO                = UUID.fromString("7b8c9d0e-1f2a-3b4c-5d6e-7f8a9b0c1d2e");
        public static final UUID FREE_NON_HEAP              = UUID.fromString("5c6d7e8f-9a0b-1c2d-3e4f-5a6b7c8d9e0f");
        public static final UUID HARDCODED_CREDENTIAL       = UUID.fromString("3d4e5f6a-7b8c-9d0e-1f2a-3b4c5d6e7f8a");
        public static final UUID RETURN_STACK_ADDRESS       = UUID.fromString("1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d");

        // ── R259: the rule registry is the scan entry point (the
        //    scan runner instantiates one checker per registered
        //    rule), so a checker that has no rule never runs in a
        //    default scan. These are the checkers whose per-checker
        //    Juliet measurement justified putting them on that path.
        //    Measured on their own corpus family, one checker at a
        //    time (see docs/R259-RULE-WIRING-2026-12-09.md):
        //      INFINITE_LOOP                 CWE-835  TP 6 / FP 0 / FN 0 / TN 6
        //      ASSIGNING_INSTEAD_OF_COMPARING CWE-481  TP 18 / FP 0 / FN 0 / TN 18
        //    The other code-quality / defect checkers (DeadCode,
        //    UnusedValue, Unreachable, UselessCall, NoEffect,
        //    SizeofMismatch, UnboundedRecursion, BadAllocStrlen) are
        //    deliberately NOT registered yet: their measurement shows
        //    either zero detections on their own family or a false
        //    positive flood. They get a rule when the capability
        //    works, not before.
        public static final UUID INFINITE_LOOP              = UUID.fromString("50718293-a4b5-c6d7-e8f9-0a1b2c3d4e5f");
        // R330: SIZEOF_MISMATCH (CWE-467).  The checker existed and
        // was exercised by the Juliet drivers, but it had no rule, so
        // the scan entry point never instantiated it - and the rule it
        // was written for never fired at all (its comparison was
        // against the pointer's own width, so it saw every ordinary
        // memcpy and none of the sizeof mistakes).
        public static final UUID SIZEOF_MISMATCH            = UUID.fromString("e6f7a8b9-c0d1-4e2f-8a3b-9c0d1e2f3a4b");
        public static final UUID ASSIGNING_INSTEAD_OF_COMPARING = UUID.fromString("83a4b5c6-d7e8-f90a-1b2c-3d4e5f607182");

        // R124: TAINTED_SCALAR check capability. Covers
        // CWE-129 (array index from untrusted source) /
        // CWE-805 (incorrect length value buffer access)
        // / CWE-121 (stack buffer overflow) / CWE-122
        // (heap buffer overflow) when the root cause is a
        // tainted scalar used as index or size. Shares
        // the taint propagation with the legacy TAINT
        // rule, but emits a separate rule id so
        // consumers can route these findings to the
        // buffer-overflow bucket instead of the
        // taint-bucket.
        public static final UUID TAINTED_SCALAR            = UUID.fromString("6f8a9b0c-1d2e-3f4a-5b6c-7d8e9f0a1b2c");

        // R134: MIXED_ENUMS check capability. Covers
        // CWE-704 (Incorrect Type Conversion or Cast). The
        // checker fires when a single TacVar in a function
        // is tagged with two different enum names — e.g. a
        // `Color` value assigned to a variable that was
        // declared `enum Size` elsewhere. The check is
        // purely a consumer of the per-TacVar enum tags
        // populated by DeclarationTranslator (R134); it
        // does not propagate, does not add new sources,
        // and does not modify any TAC instruction. The
        // Finding.Kind reuses TAINT_FLOW (same trade-off
        // as R124) so consumers route by ruleId.
        public static final UUID MIXED_ENUMS               = UUID.fromString("7e8f9a0b-1c2d-3e4f-5a6b-7c8d9e0f1a2b");

        // R135: BAD_EQ check capability. Covers CWE-697
        // (Incorrect Comparison). The checker fires when
        // an enum-typed variable is used in a bitwise-AND
        // (`&`) expression in a branch condition, which
        // is the canonical the C++ BAD_EQ pattern:
        // enum values are not bit-flags and should be
        // compared with `==`, not `&`. Reuses
        // Finding.Kind.TAINT_FLOW (same trade-off as
        // R124 / R134) so consumers route by ruleId.
        public static final UUID BAD_EQ                    = UUID.fromString("9a0b1c2d-3e4f-5a6b-7c8d-9e0f1a2b3c4d");

        // R136: LOCK check capability. Covers CWE-667 (Improper
        // Locking — lock leak: more acquires than releases) and
        // CWE-832 (Unlock of Resource That is Not Locked — more
        // releases than acquires). The checker is a pure
        // callee-name count comparison against the lock.acquire
        // and lock.release sink families; no new IR, no new
        // TacInstruction, no side-table. Reuses
        // Finding.Kind.SUSPICIOUS_PATH (the existing CWE-242 /
        // CWE-676 DFA hook already uses this Kind for
        // dangerous-function findings). One rule def with two
        // CWE standards (667 and 832) — the CWE tag in the
        // finding's standards list differentiates the two
        // sub-cases, while the single UUID keeps the
        // ScanRunner's `b.addClass(resolveClass(def))` loop
        // from registering the same LockLeakChecker class
        // twice (which would throw IllegalStateException at
        // registry build time).
        public static final UUID LOCK_LEAK                = UUID.fromString("b1c2d3e4-f5a6-7890-bcde-f01234567890");

        // R311: LOCK ORDER check capability. Covers CWE-833 (deadlock):
        // two functions that acquire the same set of locks in opposite
        // orders are a potential AB-BA deadlock. This is the other half
        // of the lock family R136 opened - R136 counts acquires against
        // releases, this one compares the order of the acquires.
        //
        // The UUID is derived from the rule's own name
        // (UUID.nameUUIDFromBytes("fathom:lock-order")), so it is stable
        // without being a constant somebody has to copy by hand.
        public static final UUID LOCK_ORDER               = UUID.fromString("95d6c81d-9cc5-35b6-95a0-ec580f673bf7");

        // R311: UNBOUNDED_RECURSION check capability. Covers
        // CWE-674 (Uncontrolled Recursion). The checker has been
        // there since R156 and the Juliet driver exercised it, but
        // it had no rule - and a checker with no rule is never
        // instantiated by the scan entry point, so the capability
        // was unreachable from a scan.
        //
        // R259 deliberately left this checker unregistered because
        // its family measurement then showed zero detections. The
        // R156++ hard-cap heuristic has since fixed that: measured
        // on the CWE-674 family the checker reports TP 2 / FP 0 /
        // FN 0 / TN 2 (precision 100%, recall 100%), so the
        // capability works and the rule is due.
        //
        // The UUID is derived from the rule's own name
        // (UUID.nameUUIDFromBytes("fathom:unbounded-recursion")).
        public static final UUID UNBOUNDED_RECURSION      = UUID.fromString("c504a786-7aa9-379b-8fa7-c432e2083dae");

        // R137: MISSING_RESTORE check capability. Covers
        // CWE-696 (Incorrect Behaviour Order). Detects a
        // signal handler that modifies errno (or other
        // interruptible state) without first saving it;
        // the C runtime would otherwise leak the
        // interrupted path's errno back to it on
        // return. Cross-function: scans every program
        // for `signal(sig, fn)` / `sigaction(sig, &sa, NULL)`
        // registrations, looks up the handler function in
        // the program's function list, and verifies the
        // handler body has an Assign / Cast / Store /
        // UnaryOp that mentions a variable named errno
        // (the save half of the save/restore pair; the
        // restore half is R137+). No new IR, no new
        // TacInstruction, no side-table. Reuses
        // Finding.Kind.SUSPICIOUS_PATH (consistent with
        // the R136 LOCK_LEAK pattern).
        public static final UUID MISSING_RESTORE         = UUID.fromString("d3e4f5a6-b7c8-9012-def0-123456789012");

        // R138: LOOP_BOUND check capability. Covers
        // CWE-121 / CWE-122 / CWE-124 from a loop-bound
        // angle: an array access indexed by a canonical
        // for-loop induction variable. The check is a
        // pure consumer of the R132 LoopInfo side-table
        // (header / body / step / exit labels + canonical
        // induction triple). No new IR, no new
        // TacInstruction, no new side-table. Reuses
        // Finding.Kind.SUSPICIOUS_PATH (consistent with
        // the R136 LOCK_LEAK / R137 MISSING_RESTORE
        // pattern). R138 ships the check capability; R138+
        // would integrate the loop-bound triple with the
        // OutOfBoundsChecker's Z3 path to suppress
        // connect_socket sub-family FPs when the loop
        // bound is provably less than the array size.
        public static final UUID LOOP_BOUND              = UUID.fromString("e4f5a6b7-c8d9-0123-ef01-234567890123");

        // R161: CWE-119 narrow-whitelist check capability
        // (R160 NVD catalog 2024-2025 C/C++ CVE coverage).
        // Covers CWE-119 (Buffer errors general) with three
        // narrow patterns: strcpy into local array (CVE-2024-7795),
        // memcpy with external size (CVE-2025-11721), array
        // access with external index (CVE-2024-7966). The
        // CWE-121 / CWE-122 sub-tags apply to the strcpy /
        // memcpy variants (stack- / heap-buffer overflow root
        // cause); the array-index variant is CWE-119 only.
        // The checker is a pure pattern-walk over the IR
        // (no Z3, no dataflow, no new side-table). Reuses
        // Finding.Kind.BUFFER_OVERFLOW (consistent with
        // the R138 LOOP_BOUND reuse of SUSPICIOUS_PATH)
        // so consumers route by ruleId
        // ("Cwe119BufferError" / cwe-119) plus the
        // r160-catalog:cve-2024-* standard for traceability.
        public static final UUID BUFFER_BOUNDS_NARROW     = UUID.fromString("a1b2c3d4-e5f6-7890-abcd-ef1234567890");

        // R162: CWE-125 (out-of-bounds read) narrow-whitelist
        public static final UUID OUT_OF_BOUNDS_READ_NARROW = UUID.fromString("b2c3d4e5-f6a7-8901-bcde-f23456789012");

        // R163: CWE-416 (use-after-free) narrow-whitelist
        public static final UUID USE_AFTER_FREE_NARROW    = UUID.fromString("c3d4e5f6-a7b8-9012-cdef-f34567890123");

        // R164: CWE-476 (NULL pointer dereference) narrow-whitelist
        public static final UUID NULL_POINTER_DEREFERENCE_NARROW = UUID.fromString("d4e5f6a7-b8c9-0123-defa-456789012345");

        // R165: CWE-787 (out-of-bounds write) narrow-whitelist
        public static final UUID OUT_OF_BOUNDS_WRITE_NARROW = UUID.fromString("e5f6a7b8-c9d0-1234-efab-567890123456");

        // R166: CWE-190 / CWE-191 (integer overflow / underflow) narrow-whitelist
        public static final UUID INTEGER_OVERFLOW_NARROW  = UUID.fromString("f6a7b8c9-d0e1-2345-fabc-678901234567");

        // R218: CWE-191 (integer underflow) focused sub-only narrow-whitelist.
        // Distinct UUID from CWE_190 so dashboards can route
        // underflow separately from overflow. The original
        // CWE_190 UUID is shared with the detailed Z3-based
        // IntegerOverflowChecker; this new UUID is owned by
        // IntegerUnderflowNarrowChecker only.
        public static final UUID INTEGER_UNDERFLOW_NARROW = UUID.fromString("71c2d3e4-f5a6-7890-bcde-1234567890ab");

        // R167a: CWE-134 (format string) narrow-whitelist
        public static final UUID FORMAT_STRING_NARROW     = UUID.fromString("07b8c9d0-e1f2-3456-bcde-f78901234567");

        // R167b: CWE-415 (double free) narrow-whitelist
        public static final UUID DOUBLE_FREE_NARROW       = UUID.fromString("18c9d0e1-f2a3-4567-cdef-890123456789");

        // R168a: CWE-131 (incorrect calculation of buffer size) narrow-whitelist
        public static final UUID BUFFER_SIZE_CALCULATION_NARROW = UUID.fromString("29d0e1f2-a3b4-5678-def0-901234567890");

        // R168b: CWE-401 (memory leak) narrow-whitelist
        public static final UUID MEMORY_LEAK_NARROW        = UUID.fromString("3ae1f2a3-b4c5-6789-ef01-a12345678901");

        // R307: the MISRA C++:2023 data-flow rules. Each of them is a
        // built-in rule seen through a standard - the undefined-
        // behaviour rule is the taint rule, the object-lifetime rule
        // is the use-after-free rule, the read-before-write rule is
        // the uninitialised-read rule - and the precondition rule has
        // no built-in counterpart. They are off by default and reach
        // the scan through the standard profile; the UUIDs are fixed
        // here for the same reason the other rules' are: a baseline
        // key and a suppression file depend on them.
        public static final UUID MISRA_CPP_0_3_2            = UUID.fromString("b7c8d9e0-f1a2-4b3c-8d4e-5f6a7b8c9d0e");
        public static final UUID MISRA_CPP_4_1_3            = UUID.fromString("c8d9e0f1-a2b3-4c5d-9e6f-7a8b9c0d1e2f");
        public static final UUID MISRA_CPP_6_8_1            = UUID.fromString("d9e0f1a2-b3c4-4d6e-af70-8b9c0d1e2f3a");
        public static final UUID MISRA_CPP_11_6_2           = UUID.fromString("e0f1a2b3-c4d5-4e7f-b081-9c0d1e2f3a4b");

        public static final UUID OUT_OF_BOUNDS              = BUFFER_OVERFLOW; // alias
    }

    /**
     * A registry that includes every built-in CWE rule.
     * Each rule's UUID is fixed; the rule's name is the
     * upper-cased form of the underlying {@link Checker#id()}.
     * Use this when no {@code fathom.yaml} is supplied.
     */
    public static RuleRegistry withBuiltinDefaults() {
        return builder()
                .add(def(Builtins.NULL_POINTER_DEREFERENCE,
                        "NULL_POINTER_DEREFERENCE",
                        "io.github.maijunsec.fathom.dfa.checkers.memory.NullPtrDereferenceChecker",
                        "Null pointer dereference (CWE-476).",
                        Finding.Severity.HIGH, "cwe-476"))
                .add(def(Builtins.USE_AFTER_FREE,
                        "USE_AFTER_FREE",
                        "io.github.maijunsec.fathom.dfa.checkers.memory.UseAfterFreeChecker",
                        "Use after free (CWE-416).",
                        Finding.Severity.CRITICAL, "cwe-416"))
                .add(def(Builtins.DOUBLE_FREE,
                        "DOUBLE_FREE",
                        "io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeChecker",
                        "Double free (CWE-415).",
                        Finding.Severity.CRITICAL, "cwe-415"))
                .add(def(Builtins.MEMORY_LEAK,
                        "MEMORY_LEAK",
                        "io.github.maijunsec.fathom.dfa.checkers.memory.MemoryLeakChecker",
                        "Memory leak (CWE-401).",
                        Finding.Severity.MEDIUM, "cwe-401"))
                .add(def(Builtins.INTEGER_OVERFLOW,
                        "INTEGER_OVERFLOW",
                        "io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowChecker",
                        "Integer overflow / wraparound (CWE-190, CWE-191).",
                        Finding.Severity.MEDIUM, "cwe-190", "cwe-191"))
                .add(def(Builtins.DIVIDE_BY_ZERO,
                        "DIVIDE_BY_ZERO",
                        "io.github.maijunsec.fathom.dfa.checkers.integer.DivideByZeroChecker",
                        "Division by zero (CWE-369).",
                        Finding.Severity.MEDIUM, "cwe-369"))
                .add(def(Builtins.BUFFER_OVERFLOW,
                        "BUFFER_OVERFLOW",
                        "io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker",
                        "Buffer overflow (CWE-121, CWE-122, CWE-680).",
                        Finding.Severity.HIGH, "cwe-121", "cwe-122", "cwe-680"))
                .add(def(Builtins.TAINT,
                        "TAINT",
                        "io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker",
                        "Tainted data flow reaching a sensitive sink (CWE-668).",
                        Finding.Severity.HIGH, "cwe-668"))
                .add(def(Builtins.UNCHECKED_RETURN,
                        "UNCHECKED_RETURN",
                        "io.github.maijunsec.fathom.dfa.checkers.resource.UncheckedReturnChecker",
                        "Unchecked return value (CWE-252, CWE-253).",
                        Finding.Severity.LOW, "cwe-252", "cwe-253"))
                .add(def(Builtins.UNINITIALIZED_READ,
                        "UNINITIALIZED_READ",
                        "io.github.maijunsec.fathom.dfa.checkers.quality.UninitializedReadChecker",
                        "Read of uninitialized memory (CWE-457).",
                        Finding.Severity.MEDIUM, "cwe-457"))
                .add(def(Builtins.DANGEROUS_FUNCTION,
                        "DANGEROUS_FUNCTION",
                        "io.github.maijunsec.fathom.dfa.checkers.platform.DangerousFunctionChecker",
                        "Use of a dangerous function (CWE-676, CWE-242).",
                        Finding.Severity.HIGH, "cwe-676", "cwe-242"))
                .add(def(Builtins.WEAK_CRYPTO,
                        "WEAK_CRYPTO",
                        "io.github.maijunsec.fathom.dfa.checkers.crypto.WeakCryptoChecker",
                        "Weak cryptographic primitive (CWE-327, CWE-328, CWE-338).",
                        Finding.Severity.MEDIUM, "cwe-327", "cwe-328", "cwe-338"))
                // R259: INFINITE_LOOP (CWE-835). The checker already
                // existed and was exercised by the Juliet drivers,
                // but it had no rule, so the scan entry point never
                // instantiated it. Measured per checker on the
                // CWE-835 family: TP 6 / FP 0 / FN 0 / TN 6.
                .add(def(Builtins.INFINITE_LOOP,
                        "INFINITE_LOOP",
                        "io.github.maijunsec.fathom.dfa.checkers.quality.InfiniteLoopChecker",
                        "Infinite loop (CWE-835).",
                        Finding.Severity.MEDIUM, "cwe-835"))
                // R259: ASSIGNING_INSTEAD_OF_COMPARING (CWE-481).
                // Same situation: a working checker that the scan
                // entry point could not reach. Measured per checker
                // on the CWE-481 family: TP 18 / FP 0 / FN 0 / TN 18.
                .add(def(Builtins.ASSIGNING_INSTEAD_OF_COMPARING,
                        "ASSIGNING_INSTEAD_OF_COMPARING",
                        "io.github.maijunsec.fathom.dfa.checkers.quality.AssigningInsteadOfComparingChecker",
                        "Assignment used as if-condition (CWE-481).",
                        Finding.Severity.MEDIUM, "cwe-481"))
                // R330: SIZEOF_MISMATCH (CWE-467).  The rule can
                // only be registered once the capability works: the
                // checker now asks the IR for the fact it needs, and
                // the Juliet CWE-467 family is made of exactly that
                // shape.
                .add(def(Builtins.SIZEOF_MISMATCH,
                        "SIZEOF_MISMATCH",
                        "io.github.maijunsec.fathom.dfa.checkers.memory.SizeofMismatchChecker",
                        "sizeof() applied to a pointer type (CWE-467).",
                        Finding.Severity.MEDIUM, "cwe-467"))
                .add(def(Builtins.FREE_NON_HEAP,
                        "FREE_NON_HEAP",
                        "io.github.maijunsec.fathom.dfa.checkers.memory.FreeNonHeapChecker",
                        "Free of non-heap memory (CWE-590, CWE-761, CWE-762).",
                        Finding.Severity.HIGH, "cwe-590", "cwe-761", "cwe-762"))
                .add(def(Builtins.HARDCODED_CREDENTIAL,
                        "HARDCODED_CREDENTIAL",
                        "io.github.maijunsec.fathom.dfa.checkers.crypto.HardcodedCredentialChecker",
                        "Hard-coded credential (CWE-259, CWE-321, CWE-798).",
                        Finding.Severity.CRITICAL, "cwe-259", "cwe-321", "cwe-798"))
                .add(def(Builtins.RETURN_STACK_ADDRESS,
                        "RETURN_STACK_ADDRESS",
                        "io.github.maijunsec.fathom.dfa.checkers.memory.ReturnStackAddressChecker",
                        "Return of stack address (CWE-562).",
                        Finding.Severity.LOW, "cwe-562"))
                // R124: TAINTED_SCALAR check capability.
                // Shares the taint engine with the TAINT
                // rule (TaintedScalarChecker extends
                // TaintChecker) but emits a separate rule
                // id. The CWE tags cover CWE-129 (array
                // index from untrusted source), CWE-805
                // (incorrect length value), and the
                // root-cause side of CWE-121 / CWE-122
                // (stack / heap buffer overflow caused by
                // a tainted size).
                .add(def(Builtins.TAINTED_SCALAR,
                        "TAINTED_SCALAR",
                        "io.github.maijunsec.fathom.dfa.checkers.taint.TaintedScalarChecker",
                        "Tainted scalar used as array index / buffer size "
                                + "(CWE-129, CWE-805, CWE-121, CWE-122).",
                        Finding.Severity.HIGH,
                        "cwe-129", "cwe-805", "cwe-121", "cwe-122"))
                // R134: MIXED_ENUMS check capability. CWE-704
                // (Incorrect Type Conversion or Cast of enum
                // values). The check fires when the same
                // TacVar in a function is tagged with two
                // different enum names. Reuses
                // Finding.Kind.TAINT_FLOW (same trade-off as
                // R124) so consumers route by ruleId
                // ("MIXED_ENUMS" / cwe-704).
                .add(def(Builtins.MIXED_ENUMS,
                        "MIXED_ENUMS",
                        "io.github.maijunsec.fathom.dfa.checkers.quality.MixedEnumsChecker",
                        "Variable used as two different enum types in "
                                + "the same function (CWE-704).",
                        Finding.Severity.MEDIUM,
                        "cwe-704"))
                // R135: BAD_EQ check capability. CWE-697
                // (Incorrect Comparison). The check fires
                // when an enum-typed variable is used in
                // a bitwise-AND (`&`) expression — the
                // canonical C++ BAD_EQ pattern
                // where the developer confused `==` with
                // `&`. Reuses Finding.Kind.TAINT_FLOW
                // (same trade-off as R124 / R134) so
                // consumers route by ruleId
                // ("BAD_EQ" / cwe-697).
                .add(def(Builtins.BAD_EQ,
                        "BAD_EQ",
                        "io.github.maijunsec.fathom.dfa.checkers.quality.BadEqChecker",
                        "Bitwise AND used on an enum-typed variable; "
                                + "should be equality (==) instead "
                                + "(CWE-697).",
                        Finding.Severity.LOW,
                        "cwe-697"))
                // R136: LOCK check capability. One rule def
                // covering both CWE-667 (lock leak: more
                // acquire than release) and CWE-832 (unlock
                // without matching acquire: more release than
                // acquire). The two sub-cases share the same
                // UUID and the same checker class; the CWE
                // tag in the finding's standards list
                // differentiates them. Both reuse
                // Finding.Kind.SUSPICIOUS_PATH (consistent
                // with R124's reuse of TAINT_FLOW and R134's
                // reuse of TAINT_FLOW). The checker is a
                // path-insensitive per-function count
                // comparison against the lock.acquire /
                // lock.release sink families; R136+ would
                // extend to cross-function lock passing and
                // lock-order analysis.
                .add(def(Builtins.LOCK_LEAK,
                        "LOCK_LEAK",
                        "io.github.maijunsec.fathom.dfa.checkers.resource.LockLeakChecker",
                        "Lock acquire / release imbalance "
                                + "(CWE-667 lock leak or CWE-832 "
                                + "unlock without matching acquire).",
                        Finding.Severity.MEDIUM,
                        "cwe-667", "cwe-832"))
                // R311: LOCK ORDER check capability. Covers CWE-833
                // (deadlock): two functions that acquire the same set of
                // locks in opposite orders are a potential AB-BA
                // deadlock. This is the other half of the lock family
                // R136 opened - R136 counts acquires against releases,
                // this one compares the order of the acquires.
                //
                // The checker is a pure consumer of the lock.acquire
                // sink family: no new IR, no new side-table. It reuses
                // Finding.Kind.SUSPICIOUS_PATH, the same kind the
                // lock-leak rule uses, so consumers route by rule id.
                .add(def(Builtins.LOCK_ORDER,
                        "LOCK_ORDER",
                        "io.github.maijunsec.fathom.dfa.checkers.resource.LockOrderChecker",
                        "Potential AB-BA deadlock: two functions acquire the "
                                + "same set of locks in opposite orders "
                                + "(CWE-833).",
                        Finding.Severity.MEDIUM,
                        "cwe-833"))
                // R311: UNBOUNDED_RECURSION check capability. Covers
                // CWE-674 (Uncontrolled Recursion): a function that
                // calls itself without a recognisable base case, or
                // with a base case but no hard cap on the depth.
                //
                // The checker reports under the "fathom:CWE-674"
                // token today, so the finding reaches this rule over
                // the weakness fallback. The rule is what makes the
                // capability reachable from the scan entry point at
                // all: a checker with no rule is never instantiated
                // there.
                //
                // Measured on the CWE-674 family (2 files): TP 2 /
                // FP 0 / FN 0 / TN 2.
                .add(def(Builtins.UNBOUNDED_RECURSION,
                        "UNBOUNDED_RECURSION",
                        "io.github.maijunsec.fathom.dfa.checkers.quality.UnboundedRecursionChecker",
                        "Uncontrolled recursion: a function calls itself "
                                + "without a recognisable base case or a hard "
                                + "cap on the recursion depth (CWE-674).",
                        Finding.Severity.MEDIUM,
                        "cwe-674"))
                // R137: MISSING_RESTORE check capability
                // (CWE-696). Cross-function: scans every
                // function for signal() / sigaction()
                // registrations, looks up the handler in
                // the program's function list, and
                // verifies the handler body has an errno
                // save. R137 MVP only checks the save
                // half; the restore half is a R137+
                // extension. No Juliet coverage yet —
                // CWE-364 / CWE-479 cover different
                // signal-handler patterns. R137+ would
                // add a hand-written Juliet-style test
                // driver.
                .add(def(Builtins.MISSING_RESTORE,
                        "MISSING_RESTORE",
                        "io.github.maijunsec.fathom.dfa.checkers.platform.SignalHandlerErrnoChecker",
                        "Signal handler that modifies errno "
                                + "without saving it first (CWE-696).",
                        Finding.Severity.MEDIUM,
                        "cwe-696"))
                // R138: LOOP_BOUND check capability
                // (CWE-121 / CWE-122 / CWE-124 from a
                // loop-bound angle). Consumer of the
                // R132 LoopInfo side-table. R138 ships
                // the check capability; R138+ would
                // integrate with the OutOfBoundsChecker
                // Z3 path.
                .add(def(Builtins.LOOP_BOUND,
                        "LOOP_BOUND",
                        "io.github.maijunsec.fathom.dfa.checkers.memory.LoopBoundArrayAccessChecker",
                        "Array access uses a canonical for-loop "
                                + "induction variable as index; verify the "
                                + "loop bound is <= the array size "
                                + "(CWE-121 / CWE-122 / CWE-124).",
                        Finding.Severity.MEDIUM,
                        "cwe-121", "cwe-122", "cwe-124"))
                // R161: CWE-119 narrow-whitelist check
                // capability. R160 NVD catalog 2024-2025
                // C/C++ CVE ground truth: 50 CVEs across 14
                // CWE families, of which 3 are CWE-119.
                // The checker uses 3 narrow patterns:
                //   Pattern A: strcpy/strcat into local array
                //     (CVE-2024-7795, Autel MaxiCharger).
                //   Pattern B: memcpy/memmove with external size
                //     (CVE-2025-11721, Firefox memory safety).
                //   Pattern C: array access with external index
                //     (CVE-2024-7966, Chrome Skia OOB).
                // Reuses Finding.Kind.BUFFER_OVERFLOW (so
                // existing dashboards that bucket by
                // CWE-119/121/122 see these findings) but
                // emits its own UUID + standards so the SARIF
                // exporter can route by ruleId
                // ("BufferBoundsNarrow").
                .add(specificDef(Builtins.BUFFER_BOUNDS_NARROW,
                        "BUFFER_BOUNDS_NARROW",
                        "io.github.maijunsec.fathom.dfa.checkers.memory.BufferBoundsNarrowChecker",
                        "CWE-119 buffer errors (R161 narrow-whitelist "
                                + "from R160 NVD catalog 2024-2025 C/C++ CVEs).",
                        Finding.Severity.HIGH,
                        "cwe-119", "cwe-121", "cwe-122"))
                // R162: CWE-125 (out-of-bounds read) narrow-whitelist
                // (7 CVEs from R160 catalog: linux kernel + chromium v8).
                // FP-suppressed by same-block constant-fold, same-block
                // bounds guard, and for-loop induction detection.
                .add(specificDef(Builtins.OUT_OF_BOUNDS_READ_NARROW,
                        "OUT_OF_BOUNDS_READ_NARROW",
                        "io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsReadNarrowChecker",
                        "CWE-125 out-of-bounds read (R162 narrow-whitelist "
                                + "from R160 NVD catalog 2024-2025 C/C++ CVEs).",
                        Finding.Severity.HIGH,
                        "cwe-125"))
                // R163: CWE-416 (use-after-free) narrow-whitelist
                // (6 CVEs from R160 catalog: kernel + mozilla).
                // Complements R83 UseAfterFreeChecker with two
                // narrow patterns: return-after-free in same function
                // and 1-hop caller-free via simple wrapper.
                .add(specificDef(Builtins.USE_AFTER_FREE_NARROW,
                        "USE_AFTER_FREE_NARROW",
                        "io.github.maijunsec.fathom.dfa.checkers.memory.UseAfterFreeNarrowChecker",
                        "CWE-416 use-after-free (R163 narrow-whitelist "
                                + "from R160 NVD catalog 2024-2025 C/C++ CVEs).",
                        Finding.Severity.HIGH,
                        "cwe-416"))
                // R164: CWE-476 (NULL pointer dereference) narrow-whitelist
                // (5 CVEs from R160 catalog: linux kernel). Complements the
                // detailed NullPtrDereferenceChecker with 4-rule FP
                // suppression: same-block null guard, predecessor-Branch
                // null guard, immediate non-null init, cross-block unknown.
                .add(specificDef(Builtins.NULL_POINTER_DEREFERENCE_NARROW,
                        "NULL_POINTER_DEREFERENCE_NARROW",
                        "io.github.maijunsec.fathom.dfa.checkers.memory.NullPointerDereferenceNarrowChecker",
                        "CWE-476 null pointer dereference (R164 narrow-whitelist "
                                + "from R160 NVD catalog 2024-2025 C/C++ CVEs).",
                        Finding.Severity.HIGH,
                        "cwe-476"))
                // R165: CWE-787 (out-of-bounds write) narrow-whitelist
                // (8 CVEs from R160 catalog: llama.cpp, git, libcoap, android).
                // Complements R162 (read-side) with write-side detection.
                .add(specificDef(Builtins.OUT_OF_BOUNDS_WRITE_NARROW,
                        "OUT_OF_BOUNDS_WRITE_NARROW",
                        "io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsWriteNarrowChecker",
                        "CWE-787 out-of-bounds write (R165 narrow-whitelist "
                                + "from R160 NVD catalog 2024-2025 C/C++ CVEs).",
                        Finding.Severity.HIGH,
                        "cwe-787"))
                // R166: CWE-190 / CWE-191 (integer overflow / underflow)
                // narrow-whitelist (6 CVEs from R160 catalog: windows,
                // sqlite, kernel, gstreamer, android, fedora). 5-rule
                // FP suppression: const-fold, overflow guard, post-
                // clamp via min/max, wider-type cast, unsigned op.
                .add(specificDef(Builtins.INTEGER_OVERFLOW_NARROW,
                        "INTEGER_OVERFLOW_NARROW",
                        "io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowNarrowChecker",
                        "CWE-190 / CWE-191 integer overflow / underflow "
                                + "(R166 narrow-whitelist from R160 NVD catalog "
                                + "2024-2025 C/C++ CVEs).",
                        Finding.Severity.MEDIUM,
                        "cwe-190", "cwe-191"))
                // R221: CWE-191 (integer underflow) focused sub-only
                // narrow-whitelist. Distinct UUID from CWE_190
                // (which is shared with the existing detailed Z3-based
                // IntegerOverflowChecker). Cwe191's tighter a >= b
                // underflow guard gives finer FP suppression.
                //
                // R232 (2026-08-05): tag reverted to "cwe-191" (was
                // "cwe-191-r218" in R221). R229 made ScanRunner's
                // cweToken resolution specificity-based (R229 picks
                // the RuleDef whose name contains the CWE number;
                // INTEGER_UNDERFLOW_NARROW wins over the legacy
                // IntegerOverflowChecker for CWE-191 findings). The
                // -r218 suffix was a defensive workaround for the
                // pre-R229 first-match-wins order-dependence; no
                // longer needed.
                .add(specificDef(Builtins.INTEGER_UNDERFLOW_NARROW,
                        "INTEGER_UNDERFLOW_NARROW",
                        "io.github.maijunsec.fathom.dfa.checkers.integer.IntegerUnderflowNarrowChecker",
                        "CWE-191 integer underflow (R218 sub-only "
                                + "narrow-whitelist, focused a>=b guard).",
                        Finding.Severity.MEDIUM,
                        "cwe-191"))
                // R167a: CWE-134 (format string) narrow-whitelist
                // (2 CVEs from R160 catalog). 2-rule FP suppression:
                // S1 string-literal format, S2 cross-block = unknown.
                .add(specificDef(Builtins.FORMAT_STRING_NARROW,
                        "FORMAT_STRING_NARROW",
                        "io.github.maijunsec.fathom.dfa.checkers.taint.FormatStringNarrowChecker",
                        "CWE-134 use of externally-controlled format string "
                                + "(R167a narrow-whitelist from R160 NVD catalog "
                                + "2024-2025 C/C++ CVEs).",
                        Finding.Severity.HIGH,
                        "cwe-134"))
                // R167b: CWE-415 (double free) narrow-whitelist
                // (3 CVEs from R160 catalog). 2-rule FP suppression:
                // S1 re-allocation, S2 cross-block = unknown.
                .add(specificDef(Builtins.DOUBLE_FREE_NARROW,
                        "DOUBLE_FREE_NARROW",
                        "io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeNarrowChecker",
                        "CWE-415 double free "
                                + "(R167b narrow-whitelist from R160 NVD catalog "
                                + "2024-2025 C/C++ CVEs).",
                        Finding.Severity.HIGH,
                        "cwe-415"))
                // R168a: CWE-131 (incorrect calculation of buffer
                // size) narrow-whitelist (2 CVEs from R160 catalog).
                // 2-rule FP suppression: S1 explicit +1, S2 cross-
                // block = unknown.
                .add(specificDef(Builtins.BUFFER_SIZE_CALCULATION_NARROW,
                        "BUFFER_SIZE_CALCULATION_NARROW",
                        "io.github.maijunsec.fathom.dfa.checkers.memory.BufferSizeCalculationNarrowChecker",
                        "CWE-131 incorrect calculation of buffer size "
                                + "(R168a narrow-whitelist from R160 NVD catalog "
                                + "2024-2025 C/C++ CVEs).",
                        Finding.Severity.MEDIUM,
                        "cwe-131"))
                // R168b: CWE-401 (memory leak) narrow-whitelist
                // (3 CVEs from R160 catalog). 2-rule FP suppression:
                // S1 alloc-is-return-value, S2 no-early-return.
                .add(specificDef(Builtins.MEMORY_LEAK_NARROW,
                        "MEMORY_LEAK_NARROW",
                        "io.github.maijunsec.fathom.dfa.checkers.memory.MemoryLeakNarrowChecker",
                        "CWE-401 memory leak "
                                + "(R168b narrow-whitelist from R160 NVD catalog "
                                + "2024-2025 C/C++ CVEs).",
                        Finding.Severity.MEDIUM,
                        "cwe-401"))
                // R460-25 (2026-08-12): R460TaintProduction
                // checker. Independent of the legacy
                // TaintChecker. Uses the Cooddy-style
                // cross-function taint analysis
                // (TaintCrossFunctionAnalyzer) and emits
                // findings with rule id
                // "TaintProduction". Can be filtered
                // independently of TAINT.
                .add(def(UUID.fromString("a8b9c0d1-e2f3-4567-89ab-cdef01234567"),
                        "TAINT_PRODUCTION",
                        "io.github.maijunsec.fathom.dfa.checkers.taint.TaintProductionChecker",
                        "R460 framework taint (production, cross-fn, "
                                + "R460-23 2026-08-12).",
                        Finding.Severity.HIGH,
                        "cwe-668"))
                // R460-25 (2026-08-12):
                // R460IntegerOverflowProduction checker.
                // Independent of the legacy
                // IntegerOverflowChecker. Uses Z3
                // (mkBVAddNoOverflow /
                // mkBVSubNoUnderflow /
                // mkBVMulNoOverflow) + path-condition
                // suppression. Emits findings with rule
                // ids "IntegerOverflowOverflow" /
                // "IntegerOverflowUnderflow".
                .add(def(UUID.fromString("b9c0d1e2-f3a4-5678-9abc-def012345678"),
                        "INTEGER_OVERFLOW_PRODUCTION",
                        "io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowProductionChecker",
                        "R460 framework integer overflow/underflow "
                                + "(production, Z3, R460-24 2026-08-12).",
                        Finding.Severity.MEDIUM,
                        "cwe-190", "cwe-191"))
                // R460-38 (2026-08-13): OobShadowChecker.
                // Conservative 0-FP OOB detector using the
                // R460 framework (BufferSizeComputer +
                // cross-fn PointsTo). Walks both
                // ArrayLoad/ArrayStore and GetElementPtr so
                // the C++ `new T[N]; p[OOB]` family
                // (CWE-122 cpp_dest) is detected in addition
                // to the C-stack-array cases. Emits
                // findings with rule id
                // "OobShadow".
                .add(def(UUID.fromString("c0d1e2f3-a4b5-6789-abcd-ef0123456789"),
                        "OOB_SHADOW",
                        "io.github.maijunsec.fathom.dfa.checkers.memory.OobShadowChecker",
                        "R460 framework OOB shadow (conservative, "
                                + "ArrayLoad/Store + GEP, R460-22/R460-38 "
                                + "2026-08-13).",
                        Finding.Severity.HIGH,
                        "cwe-119", "cwe-122"))
                // R460-39 (2026-08-13): R460OOBProduction
                // checker. Production twin of the
                // R460-22/R460-38 shadow. Same logic,
                // different rule id
                // ("OobProduction" without the
                // "-shadow" suffix). Default-ON in
                // DefaultCheckerRegistry.all() so the
                // production code path is exercised
                // alongside the shadow for
                // 0-FP validation. A future round
                // will compare shadow vs production
                // outputs and, on 0-FP match, retire
                // the legacy OutOfBoundsChecker.
                .add(def(UUID.fromString("d1e2f3a4-b5c6-7890-9abc-def012345678"),
                        "OOB_PRODUCTION",
                        "io.github.maijunsec.fathom.dfa.checkers.memory.OobProductionChecker",
                        "R460 framework OOB production (conservative, "
                                + "ArrayLoad/Store + GEP, R460-39 2026-08-13).",
                        Finding.Severity.HIGH,
                        "cwe-119", "cwe-122"))
                // R459 phase 2 step 2c: shadow
                // path-sensitive taint production
                // twin. Inherits cross-fn analysis
                // from TaintProductionChecker
                // and layers
                // PathConditionTaintTransfer on
                // top. The actual path-sensitive
                // findings emission is R459 phase
                // 3 (Z3 path-feasibility).
                .add(def(UUID.fromString("e2f3a4b5-c6d7-8901-abcd-ef0123456789"),
                        "TAINT_PATH_SENSITIVE",
                        "io.github.maijunsec.fathom.dfa.checkers.taint.TaintPathSensitiveChecker",
                        "R459 framework path-sensitive taint "
                                + "(shadow, opt-in for CWE-606/400, "
                                + "R459-2 step 2c 2026-08-14).",
                        Finding.Severity.MEDIUM,
                        "cwe-606", "cwe-400"))
                .build();
    }

    /**
     * R304: a rule that is about exactly one CWE.
     *
     * <p>Two rules can cover the same CWE - the detailed
     * {@code IntegerOverflowChecker} covers CWE-190 and CWE-191, and
     * the narrow-whitelist rule covers the same two.  When a finding
     * arrives with the legacy {@code fathom:CWE-XXX} id, one of them
     * has to be chosen, and the choice used to be made by looking for
     * the CWE number inside the rule's name.  A name is not a place
     * for a mapping, so the fact is stated here instead.</p>
     *
     * <p>The primary CWE is the first entry of the rule's own cwe
     * list: for every one of these rules that entry is the CWE the
     * rule is named after, and taking it from the list keeps the two
     * from drifting apart.</p>
     */
    private static RuleDef specificDef(UUID uuid, String name, String fqcn,
                                        String description,
                                        Finding.Severity sev,
                                        String... cwe) {
        String primary = (cwe.length > 0) ? cwe[0] : null;
        return RuleDef.builder()
                .id(new RuleId(uuid, name))
                .javaClass(fqcn)
                .description(description)
                .severity(sev)
                .type(IssueType.VULNERABILITY)
                .cwe(cwe)
                .primaryCwe(primary)
                .build();
    }

    private static RuleDef def(UUID uuid, String name, String fqcn,
                                String description, Finding.Severity sev,
                                String... cwe) {
        return RuleDef.builder()
                .id(new RuleId(uuid, name))
                .javaClass(fqcn)
                .description(description)
                .severity(sev)
                .type(IssueType.VULNERABILITY)
                .cwe(cwe)
                .build();
    }

    // ───────────────────────── ServiceLoader discovery ─────────────────────────

    /** Discover rule definitions via the JDK's
     *  {@link ServiceLoader} mechanism. Plugin authors
     *  register a {@link RuleDefSupplier} on the
     *  classpath via {@code META-INF/services/}. */
    @SuppressWarnings("unused")
    public static RuleRegistry viaServiceLoader() {
        Builder b = builder();
        for (RuleDefSupplier s : ServiceLoader.load(RuleDefSupplier.class)) {
            s.get().forEach(b::add);
        }
        return b.build();
    }

    /** SPI for plugin authors who want to ship rules in a
     *  separate jar without recompiling fathom. */
    @FunctionalInterface
    public interface RuleDefSupplier {
        java.util.stream.Stream<RuleDef> get();
    }
}
