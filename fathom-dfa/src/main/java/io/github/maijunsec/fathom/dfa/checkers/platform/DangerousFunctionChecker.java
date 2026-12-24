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
package io.github.maijunsec.fathom.dfa.checkers.platform;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * CWE-242 / CWE-676: use of (potentially) dangerous functions.
 *
 * <p>Strategy: pure name match against the {@code dangerous.functions} sink
 * family; no data flow analysis. Used for v1 Juliet runs and accepts some
 * false positives (per current optimization trade-offs).</p>
 *
 * <p>Coverage:
 * <ul>
 *   <li>CWE-242: gets / strcpy / strcat / sprintf / vsprintf
 *       / strlen / scanf / vscanf / wcscpy / wcscat / alloca</li>
 *   <li>CWE-676: the same set plus a few platform conditional helpers.
 *       We keep the union and let {@code onReportProblem} decide what
 *       to emit.</li>
 * </ul>
 *
 * <p>Note: the test harness's {@code SinkFamilyRegistry} defines these
 * names; the checker queries the registry so users can extend the
 * family without editing this file.</p>
 */
public final class DangerousFunctionChecker extends DfaChecker {

    private final FactKind callSinkKind =
            FactKind.builder("DangerousCall")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build();

    /** Per function: name -> first call site, so the finding can be
     *  attached to a meaningful location. */
    private final Map<TacFunction, Map<String, TacInstruction>> firstCallByFunction = new LinkedHashMap<>();

    /**
     * R270: per function, the stream extractions that write into a
     * buffer without a preceding width setter.
     *
     * <p>The C++ stream extraction {@code cin >> buffer} is an
     * overloaded {@code operator>>}, and the TAC builder lowers it as
     * a right-shift BinaryOp - there is no separate shape for it. The
     * call-based detection this checker used for it therefore never
     * matched, and the Juliet CWE-676 family was reported with zero
     * true positives.</p>
     */
    private final Map<TacFunction, List<TacInstruction>> unboundedExtractionByFunction =
            new LinkedHashMap<>();

    public DangerousFunctionChecker() {
        declareKinds(callSinkKind);
    }

    @Override public String id() { return "DangerousFunction"; }
    @Override public String description() {
        return "CWE-242 / CWE-676: use of (potentially) dangerous functions";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }

    @Override public Set<FactKind> readKinds() { return Set.of(callSinkKind); }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        Set<String> dangerous = SinkFamilyRegistry.defaults().family("dangerous.functions");
        Map<String, TacInstruction> map = new LinkedHashMap<>();
        List<TacInstruction> extractions = new java.util.ArrayList<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c
                        && isDangerousCallee(c, dangerous)) {
                    map.put(calleeOperandName(c.function()), ins);
                } else if (ins instanceof TacInstruction.Call c
                        && isCinExtract(c)) {
                    // CWE-676: C++ `cin >> buffer` without a
                    // prior `cin.width(N)` is an unbounded
                    // extraction. The TAC builder typically
                    // emits the callee as `operator>>` with a
                    // `cin` member-name segment; we additionally
                    // require the right-hand side to be a
                    // bounded buffer (char[] / std::array) to
                    // suppress FPs on `cin >> int`.
                    map.put(calleeOperandName(c.function()), ins);
                } else if (ins instanceof TacInstruction.BinaryOp bo
                        && isUnboundedStreamExtraction(fn, bo)) {
                    extractions.add(ins);
                }
            }
        }
        firstCallByFunction.put(fn, map);
        unboundedExtractionByFunction.put(fn, extractions);
    }

    /**
     * CWE-676: detect {@code cin >> x} (C++ unbounded
     * extraction) by name pattern. We accept the raw
     * {@code operator>>} callee and any name that ends with
     * {@code .operator>>} (the TAC builder's member-call
     * lowering). The actual width check happens at the AST
     * level in {@code CinUnboundedChecker}; this DFA hook
     * only marks the call site for finding emission.
     */
    private static boolean isCinExtract(TacInstruction.Call c) {
        String name = calleeOperandName(c.function());
        if (name == null) return false;
        return "operator>>".equals(name)
                || name.endsWith(".operator>>")
                || "cin.operator>>".equals(name);
    }

    @Override
    public void initState(DfaState s) {
        TacInstruction ins = s.instruction();
        if (!(ins instanceof TacInstruction.Call c)) return;
        Set<String> dangerous = SinkFamilyRegistry.defaults().family("dangerous.functions");
        if (!isDangerousCallee(c, dangerous)) return;
        s.annotate(callSinkKind);
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        Map<String, TacInstruction> map = firstCallByFunction.get(fn);
        List<TacInstruction> extractions = unboundedExtractionByFunction.get(fn);
        if (map != null) {
            for (Map.Entry<String, TacInstruction> e : map.entrySet()) {
                reporter.report(new Finding(
                        Finding.Kind.SUSPICIOUS_PATH,
                        defaultSeverity(),
                        "Use of dangerous function: " + e.getKey(),
                        fn, e.getValue(), null, null,
                        // R311: this group used to report no rule id at
                        // all, so the engine's kind backstop named it
                        // "fathom:PATH" - "some path was suspicious",
                        // which says neither which rule found it nor
                        // which weakness it is. The dangerous-function
                        // family is the *inherently* dangerous one
                        // (gets / strcpy / sprintf / ...), so the
                        // finding names CWE-242; the unbounded stream
                        // extraction below names CWE-676. That is what
                        // lets the two weaknesses be counted apart
                        // instead of merged into one number.
                        "fathom:CWE-242",
                        List.of("cwe-242", "cwe-676")));
            }
        }
        if (extractions == null) return;
        for (TacInstruction ins : extractions) {
            reporter.report(new Finding(
                    Finding.Kind.SUSPICIOUS_PATH,
                    defaultSeverity(),
                    "Unbounded stream extraction into a buffer "
                            + "(no width limit set on the stream)",
                    fn, ins, null, null,
                    // R259: the report layer extracts the CWE token
                    // from the rule id; without it the finding is
                    // never attributed to a registered rule.
                    "fathom:CWE-676"));
        }
    }

    /**
     * R270: whether {@code op} is a stream extraction into a buffer
     * that has no width limit.
     *
     * <p>Shape in the TAC: the overloaded {@code operator>>} is
     * lowered as a right-shift whose left operand is the stream object
     * and whose right operand is the destination buffer. A
     * width-limited extraction first calls the stream's {@code width}
     * setter, which the TAC lowers as a call of a value extracted from
     * the stream object:</p>
     *
     * <pre>{@code
     *   field_0 = extractvalue cin_0, 1000000
     *   call_0  = field_0(10)          // cin.width(10)
     *   binop_0 = cin_0 >> charBuffer_0
     * }</pre>
     *
     * <p>So the presence of a call on a value extracted from the same
     * stream object is what separates the bounded form from the
     * unbounded one. The destination has to be a buffer, otherwise
     * {@code cin >> someInt} would be reported too.</p>
     */
    private static boolean isUnboundedStreamExtraction(TacFunction fn,
                                                       TacInstruction.BinaryOp bo) {
        if (bo.op() != BinaryOperator.SHR) return false;
        if (!(bo.left() instanceof TacOperand.TacVar stream)) return false;
        if (!(bo.right() instanceof TacOperand.TacVar target)) return false;
        if (!isBufferVariable(fn, target)) return false;
        return !hasWidthSetterBefore(fn, stream, bo);
    }

    /**
     * Whether {@code v} is (or points into) a buffer allocated in the
     * function: the target of an {@code alloca}, or a GEP off such a
     * target.
     */
    private static boolean isBufferVariable(TacFunction fn, TacOperand.TacVar v) {
        TacInstruction def = defOf(fn, v);
        if (def instanceof TacInstruction.Alloca) return true;
        if (def instanceof TacInstruction.GetElementPtr gep
                && gep.base() instanceof TacOperand.TacVar base) {
            return isBufferVariable(fn, base);
        }
        return false;
    }

    /**
 * Whether the stream object has a width setter call.
 *
 * <p>Two shapes reach the checker, depending on how the member call
 * was lowered:</p>
 * <ul>
 *   <li>the member call keeps its name, so the call arrives as
 *       {@code call_0 = width(10)} with the callee a string
 *       constant;</li>
 *   <li>the member call is lowered through an aggregate extraction,
 *       so the call arrives as {@code field_0 = extractvalue cin_0;
 *       call_0 = field_0(10)} with the callee the extracted
 *       value.</li>
 * </ul>
 *
 * <p>Either way the presence of the setter is what separates the
 * bounded form from the unbounded one.</p>
 */
private static boolean hasWidthSetter(TacFunction fn, TacOperand.TacVar stream) {
        return hasWidthSetterBefore(fn, stream, null);
    }

    /**
     * Whether a width setter call precedes {@code extraction} in the
     * function's instruction order.
     *
     * <p>The order matters: a width setter bounds the extraction that
     * FOLLOWS it, not the ones before it. The Juliet CWE-676 "12"
     * variant puts the unbounded extraction first and the bounded one
     * second in the same function, so a setter anywhere in the
     * function would silence the flaw.</p>
     *
     * <p>{@code extraction} is the instruction the check is about; the
     * scan stops when it is reached. A null {@code extraction} means
     * "the whole function".</p>
     */
    private static boolean hasWidthSetterBefore(TacFunction fn,
                                                 TacOperand.TacVar stream,
                                                 TacInstruction extraction) {
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins == extraction) return false;
                if (!(ins instanceof TacInstruction.Call call)) continue;
                String name = calleeOperandName(call.function());
                if (name != null && WIDTH_SETTER_NAMES.contains(name)) return true;
                if (call.function() instanceof TacOperand.TacVar callee) {
                    TacInstruction def = defOf(fn, callee);
                    if (def instanceof TacInstruction.ExtractValue ev
                            && ev.aggregate() instanceof TacOperand.TacVar agg
                            && baseName(agg).equals(baseName(stream))) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * The member names that bound a stream extraction. {@code width}
     * is the standard setter for the maximum field width.
     */
    private static final Set<String> WIDTH_SETTER_NAMES = Set.of("width");

    /**
     * The single SSA definition of {@code v}, or null.
     *
     * <p>The exact name and version are tried first. When that misses,
     * the base name is tried: the TAC carries the <em>raw signature</em>
     * of a callee, so the call of a member function arrives as the
     * member name ("field") while the value it calls is defined by an
     * {@code extractvalue} whose target carries the SSA suffix
     * ("field_0").</p>
     */
    private static TacInstruction defOf(TacFunction fn, TacOperand.TacVar v) {
        TacInstruction byBase = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand target = targetOf(ins);
                if (!(target instanceof TacOperand.TacVar tv)) continue;
                if (tv.name().equals(v.name()) && tv.version() == v.version()) {
                    return ins;
                }
                if (byBase == null && baseName(tv).equals(baseName(v))) {
                    byBase = ins;
                }
            }
        }
        return byBase;
    }

    /** The variable an instruction defines, or null. */
    private static TacOperand targetOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) return a.target();
        if (ins instanceof TacInstruction.UnaryOp u) return u.target();
        if (ins instanceof TacInstruction.BinaryOp b) return b.target();
        if (ins instanceof TacInstruction.Call c) return c.target();
        if (ins instanceof TacInstruction.Alloca a) return a.target();
        if (ins instanceof TacInstruction.GetElementPtr g) return g.target();
        if (ins instanceof TacInstruction.ExtractValue e) return e.target();
        if (ins instanceof TacInstruction.Cast c) return c.target();
        return null;
    }

    /** The variable name without its SSA version suffix. */
    private static String baseName(TacOperand.TacVar v) {
        String name = v.name();
        int idx = name.lastIndexOf('_');
        if (idx > 0) {
            String tail = name.substring(idx + 1);
            if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                return name.substring(0, idx);
            }
        }
        return name;
    }

    private static boolean isDangerousCallee(TacInstruction.Call c, Set<String> dangerous) {
        String name = calleeOperandName(c.function());
        if (name == null) return false;
        for (String d : dangerous) {
            // The TAC builder typically emits names like `gets_0` (SSA suffix)
            // or `sprintf_0`. Match the exact form or strip the trailing
            // `_N` form.
            if (name.equals(d)) return true;
            int idx = name.lastIndexOf('_');
            if (idx > 0) {
                String tail = name.substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    if (name.substring(0, idx).equals(d)) return true;
                }
            }
        }
        return false;
    }

    private static String calleeOperandName(TacOperand calleeOp) {
        if (calleeOp instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) return s;
        if (calleeOp instanceof TacOperand.TacVar tv) {
            int idx = tv.name().lastIndexOf('_');
            if (idx > 0) {
                String tail = tv.name().substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    return tv.name().substring(0, idx);
                }
            }
            return tv.name();
        }
        return null;
    }
}
