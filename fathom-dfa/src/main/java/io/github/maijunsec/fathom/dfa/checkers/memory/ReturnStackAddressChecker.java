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
package io.github.maijunsec.fathom.dfa.checkers.memory;

import java.util.LinkedHashSet;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.checkers.util.ParamUtil;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * CWE-562: return of stack variable address.
 *
 * <h3>Strategy (v1.1)</h3>
 *
 * <p>Two patterns are flagged:</p>
 *
 * <ol>
 *   <li>{@code Return(TacConst("&local"))} — explicit address-of a
 *       local. The TAC builder lowers {@code &local} to a
 *       {@code TacConst} literal; the v1 path flags any Return
 *       whose value is a string literal starting with {@code &}.</li>
 *   <li>{@code Return(TacVar)} where the variable is a stack
 *       {@link TacInstruction.Alloca} (e.g. {@code char buf[10]; return buf;}).
 *       This covers the common Juliet v1.3 pattern where the
 *       array decays to a pointer-on-return and the TAC drops the
 *       explicit {@code &}.</li>
 * </ol>
 *
 * <p>The v1.1 path also walks the function body once in
 * {@code initFunction} to build a set of stack-allocated names
 * (all {@code Alloca} targets, plus the synthetic {@code &} SSA
 * names emitted by the builder), and consults that set inside
 * {@code checkFunction}.</p>
 */
public final class ReturnStackAddressChecker extends DfaChecker {

    private final FactKind returnStackKind =
            FactKind.builder("ReturnStackAddr")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build();

    /** Per-function set of stack-allocated names that, if
     *  returned, would leak a dangling pointer. Populated in
     *  {@link #initFunction} and read in {@link #checkFunction}.
     *  Excludes {@code static} locals, which have program-wide
     *  lifetime and so are not dangling. */
    private final java.util.Map<TacFunction, Set<String>> stackNamesByFunction = new java.util.LinkedHashMap<>();

    public ReturnStackAddressChecker() {
        declareKinds(returnStackKind);
    }

    @Override public String id() { return "ReturnStackAddr"; }
    @Override public String description() {
        return "CWE-562: return of stack variable address";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.HIGH; }

    @Override public Set<FactKind> readKinds() { return Set.of(returnStackKind); }

    @Override
    public void initState(DfaState s) {
        TacInstruction ins = s.instruction();
        if (ins instanceof TacInstruction.Return r
                && TacAddresses.isAddressOf(r.value())) {
            s.annotate(returnStackKind);
        }
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        Set<String> names = new LinkedHashSet<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Alloca a) {
                    if (a.staticLocal()) continue;   // program-wide lifetime
                    TacOperand target = a.target();
                    if (target instanceof TacOperand.TacVar dst) {
                        names.add(dst.name());
                    }
                }
            }
        }
        stackNamesByFunction.put(fn, names);
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        Set<String> stackNames = stackNamesByFunction.getOrDefault(fn, Set.of());
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Return r)) continue;
                TacOperand v = r.value();

                // Pattern 1: explicit &-of-local.
                // R607: the address is a typed AddressOf constant
                // naming the object; the legacy "&..." string is
                // still recognised.
                String addressed = TacAddresses.designatedVariable(v);
                if (addressed != null) {
                    reporter.report(new Finding(
                            Finding.Kind.SUSPICIOUS_PATH,
                            defaultSeverity(),
                            "Return of stack variable address: &" + addressed,
                            fn, r, null, null));
                    continue;
                }

                // Pattern 2: returning a stack-allocated local by name.
                // Skip if the value is a function parameter — those are
                // caller-owned, not stack-locals. We rely on the SSA
                // version being attached so the same name appearing in
                // a different function does not cross-contaminate.
                if (v instanceof TacOperand.TacVar tv
                        && stackNames.contains(tv.name())
                        && !isParameter(fn, tv.name())) {
                    reporter.report(new Finding(
                            Finding.Kind.SUSPICIOUS_PATH,
                            defaultSeverity(),
                            "Return of stack-allocated local: " + tv.name(),
                            fn, r, null, null));
                }

                // DEBUG: log returns for diagnosis
                if (v instanceof TacOperand.TacVar tv
                        && tv.name().contains("charString")) {
                    System.err.println("[ReturnStackAddr DEBUG] "
                            + fn.name() + " returns " + tv.name()
                            + " (stack=" + stackNames.contains(tv.name()) + ")");
                }
            }
        }
    }

    private static boolean isParameter(TacFunction fn, String name) {
        // R176 follow-up: delegated to {@link ParamUtil#isParameterByName}
        // (shared with IntegerOverflow / Uninit / Cwe476).
        return ParamUtil.isParameterByName(fn, name);
    }
}
