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
package io.github.maijunsec.fathom.dfa.checkers.taint;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R167a: CWE-134 (Use of externally-controlled format string)
 * narrow-whitelist checker.
 *
 * <p>Complements the existing
 * {@link io.github.maijunsec.fathom.dfa.taint.TaintRuleChecker} (which already
 * routes {@code taint.sources} → {@code format-string.sinks} as
 * a taint-flow) by detecting the narrow pattern that NVD
 * 2024-2025 CWE-134 CVEs repeatedly show:
 *
 * <ol>
 *   <li><b>Pattern A — printf-family with non-const first
 *       argument</b>. A {@code Call printf(args...)} /
 *       {@code fprintf} / {@code sprintf} / {@code snprintf} /
 *       {@code syslog} etc. where the first argument is a
 *       non-const {@code TacVar} (likely user-controlled). The
 *       printf family treats the first argument as a format
 *       string; if the user can supply {@code "%s%s%s%s%n"} the
 *       program can read / write arbitrary memory.</li>
 * </ol>
 *
 * <h3>False-positive suppression (R167 hard requirement, 2 rules)</h3>
 *
 * <ul>
 *   <li><b>S1 (string-literal format)</b>: if the first argument
 *       is a string-literal constant (e.g. {@code "hello %d"}),
 *       the developer has explicitly chosen the format. Safe.</li>
 *   <li><b>S2 (cross-block = unknown)</b>: any guard in a
 *       different block is silently ignored (R166 candidate).</li>
 * </ul>
 *
 * <h3>Why a new check (R167a)?</h3>
 *
 * <p>R167a follows the R161 / R162 / R163 / R164 / R165 / R166
 * narrow-whitelist pattern. R167a emits a dedicated CWE-134
 * tagged finding with the UPPER_SNAKE_CASE ruleId convention.
 * The detailed TaintRuleChecker remains the source of taint
 * analysis; R167a is a complementary narrow pattern that maps
 * cleanly to the 2 R160 catalog CWE-134 CVEs.</p>
 */
public final class FormatStringNarrowChecker extends DfaChecker {

    /** Enable debug prints when -Dr167.debug=1. */
    private static final boolean DEBUG = "1".equals(
            System.getProperty("r167.debug"));

    /** Pattern A: printf-family sinks with non-const format string.
     *  Maps each callee to the argument index where the format
     *  string lives (because some sinks take a leading FILE* or
     *  buffer/length first, e.g. {@code fprintf(file, fmt, ...)}
     *  has format at index 1, not 0). */
    private static final Map<String, Integer> PRINTF_FAMILY = buildPrintfFamily();

    private static Map<String, Integer> buildPrintfFamily() {
        Map<String, Integer> m = new LinkedHashMap<>();
        m.put("printf",    0);
        m.put("fprintf",   1);
        m.put("sprintf",   1);
        m.put("snprintf",  2);
        m.put("vprintf",   0);
        m.put("vfprintf",  1);
        m.put("vsprintf",  1);
        m.put("vsnprintf", 2);
        m.put("syslog",    1);
        m.put("wprintf",   0);
        m.put("fwprintf",  1);
        m.put("swprintf",  2);
        m.put("vwprintf",  0);
        m.put("vfwprintf", 1);
        m.put("vswprintf", 2);
        m.put("err",       1);
        m.put("warn",      0);
        m.put("errx",      1);
        m.put("warnx",     0);
        return java.util.Collections.unmodifiableMap(m);
    }

    private final Map<TacFunction, Map<String, TacInstruction>> firstByFunction = new LinkedHashMap<>();

    public FormatStringNarrowChecker() {
        // No fact kinds; pure pattern walk.
    }

    @Override public String id() { return "FormatStringNarrow"; }

    @Override public String description() {
        return "CWE-134: format string (R167a narrow-whitelist, "
                + "R160 catalog)";
    }

    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.HIGH; }

    @Override public Set<io.github.maijunsec.fathom.dfa.analyze.FactKind> readKinds() {
        return Set.of();
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        if (DEBUG) System.err.println("[R167-DEBUG] initFunction: " + fn.name());
        Map<String, TacInstruction> map = new LinkedHashMap<>();
        firstByFunction.put(fn, map);

        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) continue;
                String calleeName = calleeLeafName(call);
                if (calleeName == null) continue;
                Integer fmtIdx = PRINTF_FAMILY.get(calleeName);
                if (fmtIdx == null) continue;

                if (DEBUG) System.err.println("[R167-DEBUG]   candidate: "
                        + calleeName + " args=" + call.arguments().size()
                        + " fmtIdx=" + fmtIdx
                        + " fmtArg=" + (call.arguments().size() > fmtIdx
                                ? call.arguments().get(fmtIdx) : "<none>"));

                if (isFormatStringVulnerable(call, fmtIdx)) {
                    if (DEBUG) System.err.println("[R167-DEBUG]     FIRE: " + call);
                    map.putIfAbsent("A:" + calleeName, ins);
                } else if (DEBUG) {
                    System.err.println("[R167-DEBUG]     suppress: " + call);
                }
            }
        }
    }

    /**
     * Returns true iff {@code call} is a printf-family sink with
     * a non-const format string at {@code fmtIdx}.
     */
    private boolean isFormatStringVulnerable(
            TacInstruction.Call call, int fmtIdx) {
        var args = call.arguments();
        if (args == null || args.size() <= fmtIdx) return false;
        TacOperand fmt = args.get(fmtIdx);
        // S1: format string is a literal constant (compile-time
        // string). The developer has explicitly chosen the format.
        if (fmt instanceof TacOperand.TacConst) return false;
        // Non-const TacVar (e.g. char *buf from fgets) — attacker-
        // controlled, vulnerable.
        if (fmt instanceof TacOperand.TacVar) return true;
        return false;
    }

    /** Mirrors R161 callee-name extraction (TacConst string /
     *  TacVar SSA-suffixed). */
    private String calleeLeafName(TacInstruction.Call c) {
        TacOperand callee = c.function();
        if (callee instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) {
            int colonColon = s.lastIndexOf("::");
            if (colonColon >= 0) s = s.substring(colonColon + 2);
            int at = s.indexOf('@');
            if (at >= 0) s = s.substring(0, at);
            int dot = s.lastIndexOf('.');
            if (dot >= 0) s = s.substring(dot + 1);
            return s;
        }
        if (callee instanceof TacOperand.TacVar tv) {
            String n = tv.name();
            int idx = n.lastIndexOf('_');
            if (idx > 0) {
                String tail = n.substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    return n.substring(0, idx);
                }
            }
            return n;
        }
        return null;
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        Map<String, TacInstruction> map = firstByFunction.get(fn);
        if (map == null || map.isEmpty()) return;

        for (var entry : map.entrySet()) {
            String key = entry.getKey();
            TacInstruction ins = entry.getValue();
            String cve = "CWE-134 (R160 catalog)";

            String msg = String.format(
                    "Format string (%s) [R167a narrow-whitelist, %s]",
                    key, cve);

            List<String> standards = new java.util.ArrayList<>();
            standards.add("cwe-134");
            standards.add("r160-catalog:cwe-134");

            Finding f = new Finding(
                    Finding.Kind.FORMAT_STRING,
                    defaultSeverity(),
                    msg,
                    fn,
                    ins,
                    null,
                    null,
                    "FormatStringNarrow",
                    standards,
                    List.of()
            );
            reporter.report(f);
        }
    }
}
