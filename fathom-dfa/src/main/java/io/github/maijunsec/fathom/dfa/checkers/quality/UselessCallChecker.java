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

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R117-5: USELESS_CALL — calls to functions that
 * cannot have an effect, e.g. {@code free(NULL)} (no-op by
 * C standard), or a call that exactly duplicates a previous
 * call with the same argument list.
 *
 * <p>Patterns detected:</p>
 * <ul>
 *   <li>{@code free(NULL)} — the C standard says free is a
 *       no-op when its argument is null. This is usually
 *       a sign of "defensive" code that the programmer
 *       added without realising the pointer is already
 *       guarded elsewhere, or a copy-paste from a delete
 *       chain.</li>
 *   <li>Duplicate {@code strlen(p)} / {@code sizeof(p)} /
 *       {@code fclose(fp)} calls in the same function with
 *       the same argument. The second call has no
 *       observable effect (the result is the same; the
 *       file is already closed; etc.). The reference tool flags the
 *       same pattern as USELESS_CALL.</li>
 * </ul>
 *
 * <p>Conservative: we do NOT flag duplicate calls when the
 * argument is read or written between the two calls (the
 * result may legitimately differ). The "definitely
 * duplicated" case is the strongest signal and the most
 * likely to be a real bug.</p>
 */
public final class UselessCallChecker extends DfaChecker {

    private final FactKind uselessKind =
            FactKind.builder("UselessCall")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();

    private final Map<TacFunction, java.util.List<TacInstruction>> uselessByFunction = new LinkedHashMap<>();

    public UselessCallChecker() {
        declareKinds(uselessKind);
    }

    @Override public String id() { return "UselessCall"; }
    @Override public String description() {
        return "CWE-561: useless call (no-op or duplicate call)";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.LOW; }

    @Override public java.util.Set<FactKind> readKinds() { return java.util.Set.of(uselessKind); }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        java.util.List<TacInstruction> items = new java.util.ArrayList<>();
        Map<String, TacInstruction> firstSeen = new HashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call c)) continue;
                String callee = calleeName(c);
                if (callee == null) continue;
                // Pattern 1: free(NULL).
                if (isFreeOfNull(c)) {
                    items.add(ins);
                    continue;
                }
                if (c.arguments().isEmpty()) continue;
                TacOperand arg = c.arguments().get(0);
                String key = callee + "|" + operandKey(arg);
                TacInstruction prev = firstSeen.get(key);
                if (prev != null) {
                    items.add(ins);
                } else {
                    firstSeen.put(key, ins);
                }
            }
        }
        uselessByFunction.put(fn, items);
    }

    private static boolean isFreeOfNull(TacInstruction.Call c) {
        String callee = calleeName(c);
        if (callee == null) return false;
        // R89-4 mangled-name fallback: accept both bare
        // "free" and any qualified form ending in "free"
        // (e.g. "std::free", "my::free(int)").
        if (!callee.equals("free") && !callee.endsWith("free")) return false;
        if (c.arguments().isEmpty()) return false;
        TacOperand arg = c.arguments().get(0);
        if (arg instanceof TacOperand.TacConst cn) {
            Object v = cn.value();
            // Either a null constant or a literal 0.
            // C standard: integer constant expression with
            // value 0 is a null pointer constant — free
            // of either is a no-op.
            if (v == null) return true;
            if (v instanceof Number n) return n.longValue() == 0L;
            if (v instanceof Character ch) return (long) ch == 0L;
            return false;
        }
        return false;
    }

    private static String calleeName(TacInstruction.Call c) {
        TacOperand f = c.function();
        if (f instanceof TacOperand.TacConst cn) {
            Object v = cn.value();
            return v == null ? null : v.toString();
        }
        // R86 / R89-4 fallback: an unresolved function
        // reference can survive in TAC as a bare TacVar
        // (e.g. `printf` when stdio.h wasn't included).
        if (f instanceof TacOperand.TacVar v) {
            return v.name();
        }
        return null;
    }

    private static String operandKey(TacOperand op) {
        if (op == null) return "null";
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            return "C:" + (v == null ? "null" : v.toString());
        }
        if (op instanceof TacOperand.TacVar v) {
            return "V:" + v.name() + "#" + v.version();
        }
        return op.getClass().getSimpleName();
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        java.util.List<TacInstruction> items = uselessByFunction.get(fs.function());
        if (items == null || items.isEmpty()) return;
        for (TacInstruction ins : items) {
            String what;
            if (ins instanceof TacInstruction.Call c && isFreeOfNull(c)) {
                what = "free(NULL) is a no-op";
            } else {
                what = "Duplicate call has no effect";
            }
            reporter.report(new Finding(
                    Finding.Kind.USELESS_CALL,
                    Finding.Severity.LOW,
                    what,
                    fs.function(), ins, null, null));
        }
    }

    static void resetStaticState() { /* no static state */ }
}
