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
package io.github.maijunsec.fathom.dfa.checkers.quality;

import java.util.Map;
import java.util.Set;
import java.util.UUID;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import io.github.maijunsec.fathom.dfa.rule.RuleRegistry;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.reporter.format.Severity;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R134: <b>MIXED_ENUMS</b> check capability. Detects a
 * {@link TacOperand.TacVar} that is treated as two different
 * enum types in the same function (CWE-704 — "Incorrect Type
 * Conversion or Cast"). The check is purely a consumer of the
 * per-TacVar enum tags populated by {@code DeclarationTranslator}
 * (R134); it does not propagate, does not add new sources, and
 * does not modify any TAC instruction.
 *
 * <h2>Why a new rule id and not a {@code new Finding.Kind}?</h2>
 * Same trade-off as R124 (TAINTED_SCALAR). The Finding.Kind
 * vocabulary is shared between the data-flow engine and the AST
 * rule executors; adding a new value would require coordinated
 * changes across {@code fathom-rules} and the reporter. The
 * {@code ruleId} already differentiates rules in the engine
 * output, and the rule's CWE tag ({@code cwe-704}) lets
 * downstream consumers route MIXED_ENUMS findings to the right
 * bucket.
 *
 * <h2>Why the side-table pattern?</h2>
 * Pre-R134, the TAC builder stored every enum declarator as
 * {@code TacType.UNKNOWN} (see {@code DeclSpecTranslator.translate}'s
 * {@code IASTEnumerationSpecifier} arm). The enum name,
 * enumerator names, and explicit values were lost on the floor;
 * a checker had no way to see that two different {@code TacVar}s
 * (or two different SSA versions of the same var) were being
 * treated as different enum types. R134 populates:
 * <ol>
 *   <li>{@code TacBuilderContext.enumDecls} — the structured
 *       per-TU enum declarations (name, enumerator list,
 *       explicit values, scoped flag).</li>
 *   <li>{@code TacFunction.recordEnumTag(TacVar, String)} —
 *       per-TacVar enum-name tags, mirrored from the
 *       builder-context table at translate-time so they survive
 *       past the per-build lifetime.</li>
 * </ol>
 * This checker reads {@code TacFunction.enumTags()} and fires
 * when a tag is the {@code MIXED:a+b+...} sentinel written by
 * {@code TacFunction.recordEnumTag} when a var is tagged with
 * more than one enum name.
 *
 * <h2>Scope</h2>
 * The MVP scope covers:
 * <ul>
 *   <li>Variables declared as {@code enum X v;} — the
 *       declaration specifier is an {@code IASTEnumerationSpecifier}
 *       and the translator tags the var with the enum name.</li>
 *   <li>Variables assigned an enumerator constant — the
 *       translator tags the var with the source enum name. (This
 *       requires the init RHS to resolve to a known enum enumerator;
 *       R134 currently only tags via the decl-spec arm. R134+ will
 *       extend to expression-side propagator.)</li>
 * </ul>
 * Cross-function propagation (a callee's enum return tagging
 * the caller's LHS) is a R134+ candidate.
 */
public final class MixedEnumsChecker extends DfaChecker {

    /** Sentinel prefix written by {@link TacFunction#recordEnumTag} when
     *  a var is tagged with more than one enum name. The full key is
     *  {@code MIXED:a+b+...} (deduplicated, sorted). */
    private static final String MIXED_PREFIX = "MIXED:";

    public MixedEnumsChecker() {
        // No fact kinds — the check is a pure consumer of the
        // TacFunction-level side table populated by the
        // DeclarationTranslator. declareKinds is empty.
    }

    @Override
    public String id() { return "MIXED_ENUMS"; }

    @Override
    public String description() {
        return "Variable treated as two different enum types in the "
                + "same function (CWE-704).";
    }

    @Override
    public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }

    @Override
    public Set<io.github.maijunsec.fathom.dfa.analyze.FactKind> readKinds() { return Set.of(); }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        if (fn == null) return;
        // Walk the function's per-TacVar enum tag map; for
        // every var whose value starts with MIXED_PREFIX,
        // emit a finding. The map is keyed by
        // TacVar.toString() (the name_version form) per the
        // R134 design. Multiple vars in the same function
        // can each be mixed (e.g. several variables used
        // as both Color and Size) — we fire once per var
        // rather than once per function.
        Map<String, String> tags = fn.enumTags();
        if (tags != null) {
            for (Map.Entry<String, String> e : tags.entrySet()) {
                String tag = e.getValue();
                if (tag == null || !tag.startsWith(MIXED_PREFIX)) continue;
                String rest = tag.substring(MIXED_PREFIX.length());
                String[] names = rest.split("\\+");
                String msg = "Variable '" + e.getKey() + "' is treated as "
                        + "multiple enum types in the same function: "
                        + String.join(", ", names)
                        + ". This indicates a likely incorrect cast between "
                        + "unrelated enum types (CWE-704).";
                reporter.report(new Finding(
                        Finding.Kind.TAINT_FLOW,
                        defaultSeverity(),
                        msg,
                        fn,
                        /* atInstruction */ firstAssignInFn(fn, e.getKey()),
                        /* location */ null,
                        /* counterexample */ null,
                        ruleIdForFinding()));
            }
        }
        // Also consult the program-level side table
        // (R134). File-scope enum placeholders (e.g. the
        // TacVar emitted for each enumerator of a top-level
        // `enum Foo {...}` declaration) never make it into
        // any function block — TacBuilderContext.emit is a
        // no-op when there is no current block — so the
        // per-function side table cannot see them. The
        // program-level table preserves the tags past the
        // build so the checker can fire on file-scope
        // MIXED conditions. R134+ will extend this to a
        // cross-TU map; for now, we report against the
        // first function in the program (a stand-in
        // anchor for the global IR location).
        io.github.maijunsec.fathom.tac.ir.TacProgram program = fs.store().allTUs().stream()
                .flatMap(tu -> tu.program() == null
                        ? java.util.stream.Stream.empty()
                        : java.util.stream.Stream.of(tu.program()))
                .findFirst()
                .orElse(null);
        if (program == null) return;
        Map<String, String> programTags = program.enumTags();
        if (programTags == null || programTags.isEmpty()) return;
        // Avoid duplicating findings that were already
        // attributed to a function-level tag (the same
        // var can in theory be tagged both ways). Use the
        // toString key for the dedup set.
        java.util.Set<String> alreadyReported = new java.util.HashSet<>();
        if (tags != null) {
            for (Map.Entry<String, String> e : tags.entrySet()) {
                if (e.getValue() != null && e.getValue().startsWith(MIXED_PREFIX)) {
                    alreadyReported.add(e.getKey());
                }
            }
        }
        for (Map.Entry<String, String> e : programTags.entrySet()) {
            if (alreadyReported.contains(e.getKey())) continue;
            String tag = e.getValue();
            if (tag == null || !tag.startsWith(MIXED_PREFIX)) continue;
            String rest = tag.substring(MIXED_PREFIX.length());
            String[] names = rest.split("\\+");
            String msg = "Variable '" + e.getKey() + "' (program scope) is treated as "
                    + "multiple enum types: "
                    + String.join(", ", names)
                    + ". This indicates a likely incorrect cast between "
                    + "unrelated enum types (CWE-704).";
            reporter.report(new Finding(
                    Finding.Kind.TAINT_FLOW,
                    defaultSeverity(),
                    msg,
                    fn,
                    /* atInstruction */ firstAssignInFn(fn, e.getKey()),
                    /* location */ null,
                    /* counterexample */ null,
                    ruleIdForFinding()));
        }
    }

    /**
     * Find the first {@link TacInstruction.Assign} in this function
     * whose target's {@code toString()} equals the given key
     * (the {@code name_version} form). Used to anchor the
     * finding to a real source location; falls back to
     * {@code null} when the var is declared but never assigned
     * (e.g. an uninitialised-enum local). The R134 enumTags
     * side table is keyed by {@code TacVar.toString()}, so
     * the lookup uses the same string form.
     */
    private static TacInstruction firstAssignInFn(TacFunction fn, String toStringKey) {
        for (var block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign a) {
                    TacOperand tgt = a.target();
                    if (tgt != null && toStringKey.equals(tgt.toString())) return a;
                }
            }
        }
        return null;
    }

    /**
     * The rule id assigned to MIXED_ENUMS findings. Reads the
     * stable {@link RuleRegistry.Builtins#MIXED_ENUMS} UUID so the
     * rule id survives refactors of the rule-def name table.
     */
    public static String ruleIdForFinding() {
        UUID u = RuleRegistry.Builtins.MIXED_ENUMS;
        return u.toString();
    }
}
