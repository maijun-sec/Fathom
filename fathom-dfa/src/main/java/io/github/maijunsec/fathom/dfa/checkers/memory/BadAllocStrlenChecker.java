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

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R118-2: <b>BAD_ALLOC_STRLEN</b> — reports defects when it
 * finds {@code strlen(p+1)} used as the {@code size} argument of an
 * allocation site. The developer usually intended
 * {@code strlen(p)+1} (length of {@code p} plus an extra byte for
 * a null terminator).
 *
 * <p>The TAC builder lowers both forms predictably:</p>
 * <ul>
 *   <li>{@code strlen(p+1)} → {@code v1 = p + 1; v2 = strlen(v1);
 *       malloc(v2)} (the size argument is a {@code Call} whose only
 *       operand is a {@code BinaryOp(+, 1)}).</li>
 *   <li>{@code strlen(p)+1} → {@code v1 = strlen(p); v2 = v1 + 1;
 *       malloc(v2)} (the size argument is a {@code BinaryOp(+, 1)}
 *       whose left operand is a {@code Call} named {@code strlen}).</li>
 * </ul>
 *
 * <p>This checker flags the first form when the size argument of a
 * built-in allocation function ({@code malloc}, {@code calloc},
 * {@code realloc}, {@code strdup}, {@code strndup},
 * {@code strcat}-style buffer duplicates) is a {@code strlen} call
 * over a {@code p+1} expression. The second form is the correct one
 * and is silently passed through.</p>
 *
 * <p>The CWE is
 * <a href="https://cwe.mitre.org/data/definitions/131.html">CWE-131</a>
 * (Incorrect Calculation of Buffer Size) and
 * <a href="https://cwe.mitre.org/data/definitions/467.html">CWE-467</a>
 * (Use of sizeof() on a Pointer Type — relevant for the
 * {@code +1} off-by-one variant).</p>
 */
public final class BadAllocStrlenChecker extends DfaChecker {

    private final FactKind badAllocKind =
            FactKind.builder("BadAllocStrlen")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();

    private final Map<TacFunction, List<TacInstruction>> badByFunction = new LinkedHashMap<>();

    /** Allocation-like functions whose first argument is a size. */
    private static final Set<String> ALLOC_FUNCS_1ARG = Set.of(
            "malloc", "strdup", "strndup", "realpath", "getpass"
    );

    /** calloc(count, elemSize): element size is the second arg. */
    private static final Set<String> ALLOC_FUNCS_2ARG = Set.of(
            "calloc"
    );

    public BadAllocStrlenChecker() {
        declareKinds(badAllocKind);
    }

    @Override public String id() { return "BadAllocStrlen"; }
    @Override public String description() {
        return "CWE-131: strlen(p+1) used as allocation size (off-by-one, missing +1 for null terminator)";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }
    @Override public java.util.Set<FactKind> readKinds() { return java.util.Set.of(badAllocKind); }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        List<TacInstruction> items = new java.util.ArrayList<>();
        // Build a per-function "var name → defining instruction" map
        // so we can trace the size argument back to its source
        // expression. This is a simplified def-use map scoped to
        // a single function.
        java.util.Map<String, TacInstruction> defs = new java.util.HashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar produced = producedVar(ins);
                if (produced != null) {
                    defs.put(varKey(produced), ins);
                }
            }
        }
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) continue;
                String callee = extractCalleeName(call);
                if (callee == null) continue;
                String leaf = stripMangled(callee);
                List<TacOperand> args = call.arguments();
                TacOperand sizeArg = null;
                if (ALLOC_FUNCS_1ARG.contains(leaf)) {
                    if (args.isEmpty()) continue;
                    sizeArg = args.get(0);
                } else if (ALLOC_FUNCS_2ARG.contains(leaf)) {
                    // calloc(count, elemSize) — element size is the
                    // second arg; flag if elemSize is strlen(p+1).
                    if (args.size() < 2) continue;
                    sizeArg = args.get(1);
                } else {
                    continue;
                }
                if (isStrlenPlusOne(sizeArg, defs)) {
                    items.add(ins);
                }
            }
        }
        badByFunction.put(fn, items);
    }

    /**
     * The size argument looks like {@code strlen(p+1)}:
     * the var is defined by a {@code Call("strlen", x)} where
     * {@code x} is itself defined by a {@code BinaryOp(_, _, PLUS, 1)}.
     * The "good" form {@code strlen(p)+1} is a
     * {@code BinaryOp(Call("strlen", _), _, PLUS, 1)} and is NOT
     * flagged.
     */
    private static boolean isStrlenPlusOne(TacOperand op,
                                            java.util.Map<String, TacInstruction> defs) {
        if (!(op instanceof TacOperand.TacVar v)) return false;
        TacInstruction defInsn = defs.get(varKey(v));
        if (!(defInsn instanceof TacInstruction.Call strlenCall)) return false;
        String callee = extractCalleeName(strlenCall);
        if (callee == null || !stripMangled(callee).equals("strlen")) return false;
        if (strlenCall.arguments().isEmpty()) return false;
        TacOperand strlenArg = strlenCall.arguments().get(0);
        if (!(strlenArg instanceof TacOperand.TacVar av)) return false;
        TacInstruction avDef = defs.get(varKey(av));
        return avDef instanceof TacInstruction.BinaryOp bo
                && bo.op() == BinaryOperator.PLUS
                && asIntConst(bo.right()) != null
                && asIntConst(bo.right()) == 1L;
    }

    private static TacOperand.TacVar producedVar(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a
                && a.target() instanceof TacOperand.TacVar tv) return tv;
        if (ins instanceof TacInstruction.UnaryOp u
                && u.target() instanceof TacOperand.TacVar tv) return tv;
        if (ins instanceof TacInstruction.BinaryOp b
                && b.target() instanceof TacOperand.TacVar tv) return tv;
        if (ins instanceof TacInstruction.Cast c
                && c.target() instanceof TacOperand.TacVar tv) return tv;
        if (ins instanceof TacInstruction.Call call
                && call.target() instanceof TacOperand.TacVar tv) return tv;
        return null;
    }

    private static String varKey(TacOperand.TacVar v) {
        return v.name() + "#" + v.version();
    }

    private static Long asIntConst(TacOperand op) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Number n) return n.longValue();
        }
        return null;
    }

    private static String extractCalleeName(TacInstruction.Call call) {
        TacOperand f = call.function();
        if (f instanceof TacOperand.TacConst cn) {
            Object v = cn.value();
            return v == null ? null : v.toString();
        }
        if (f instanceof TacOperand.TacVar v) {
            return v.name();
        }
        return null;
    }

    private static String stripMangled(String name) {
        int idx = name.lastIndexOf("::");
        if (idx >= 0) return name.substring(idx + 2);
        int dot = name.lastIndexOf('.');
        if (dot >= 0) return name.substring(dot + 1);
        return name;
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        List<TacInstruction> items = badByFunction.get(fs.function());
        if (items == null || items.isEmpty()) return;
        for (TacInstruction ins : items) {
            reporter.report(new Finding(
                    Finding.Kind.BAD_ALLOC_STRLEN,
                    Finding.Severity.MEDIUM,
                    "Allocation size is strlen(p+1) — likely should be strlen(p)+1 (off-by-one for null terminator)",
                    fs.function(), ins, null, null));
        }
    }

    static void resetStaticState() { /* no static state */ }
}
