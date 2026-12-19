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
package org.fathom.dfa.checkers.memory;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.fathom.dfa.analyze.DfaChecker;
import org.fathom.dfa.analyze.DfaFunctionState;
import org.fathom.dfa.analyze.FactKind;
import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;
import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;
import org.fathom.reporter.format.Severity;

/**
 * R118-1 / R330: <b>SIZEOF_MISMATCH</b> — {@code sizeof()} applied to
 * a POINTER type where the size of the DATA was meant.
 *
 * <p>The shape:</p>
 *
 * <pre>
 *   char *p = (char *)malloc(sizeof(p));    // the size of the POINTER
 *   char *q = (char *)malloc(sizeof(*q));   // the size of the DATA
 * </pre>
 *
 * <p>The first one allocates eight bytes for a one-byte object, and
 * the second one allocates one.  The front end folds both {@code sizeof}
 * expressions into a plain number, so by the time the analysis sees
 * the constant the difference is gone — {@code sizeof(p)} and
 * {@code sizeof(*p)} are the same number whenever the element is a
 * byte.  R330 fixed that: the constant carries the size of the data
 * behind the pointer whose size was taken
 * ({@code TacOperand.TacConst.pointeeSizeBytes()}), and this rule asks
 * the constant instead of guessing.</p>
 *
 * <p>What the rule reports:</p>
 *
 * <ul>
 *   <li>the size argument is a constant that came from {@code sizeof}
 *       applied to a POINTER type, and</li>
 *   <li>the data behind that pointer is <b>smaller</b> than the
 *       pointer itself — so the size counts the pointer, not the
 *       data.</li>
 * </ul>
 *
 * <p>What it does <b>not</b> report: a literal size argument
 * ({@code malloc(8)} is eight bytes on purpose as often as not), a
 * {@code sizeof} of the data ({@code sizeof(*q)}), and a {@code sizeof}
 * of a pointer whose data is exactly as big as the pointer (there is
 * no harm in counting the pointer then).</p>
 *
 * <p>R330 also removed the old comparison — the size argument against
 * the width of the pointer the call operates on.  A copy length is a
 * byte count, not a type width, so that comparison fired on ordinary
 * code ({@code memcpy(buf, src, 4)}) and stayed silent on the shape
 * above.  The CWE is
 * <a href="https://cwe.mitre.org/data/definitions/467.html">CWE-467</a>
 * (Use of sizeof() on a Pointer Type).</p>
 */
public final class SizeofMismatchChecker extends DfaChecker {

    private final FactKind mismatchKind =
            FactKind.builder("SizeofMismatch")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();

    private final Map<TacFunction, java.util.List<TacInstruction>> mismatchByFunction = new LinkedHashMap<>();

    /**
     * Builtin allocation / memory functions that take a size
     * argument. Position is 0-indexed.
     */
    private static final Map<String, Integer> SIZE_ARG_POS = Map.of(
            "malloc", 0,
            // R330: calloc(count, size) - the SIZE is the second
            // argument.  The table said 0, so the rule compared the
            // COUNT with a type width.
            "calloc", 1,
            "realloc", 1,
            "memcpy", 2,
            "memmove", 2,
            "memset", 2,
            "memcmp", 2
    );

    public SizeofMismatchChecker() {
        declareKinds(mismatchKind);
    }

    @Override public String id() { return "SizeofMismatch"; }
    @Override public String description() {
        return "CWE-467: sizeof mismatch (size argument inconsistent with operand type)";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }
    @Override public java.util.Set<FactKind> readKinds() { return java.util.Set.of(mismatchKind); }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        java.util.List<TacInstruction> items = new java.util.ArrayList<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) continue;
                String callee = extractCalleeName(call);
                if (callee == null) continue;
                Integer sizeIdx = SIZE_ARG_POS.get(stripMangled(callee));
                if (sizeIdx == null) continue;
                java.util.List<TacOperand> args = call.arguments();
                if (sizeIdx >= args.size()) continue;
                TacOperand sizeArg = args.get(sizeIdx);
                // R330: the shape the rule is about.  The size
                // argument has to be a constant that the front end
                // produced by applying `sizeof` to a POINTER type -
                // the constant carries the size of the data behind
                // that pointer.
                if (!isSizeOfPointer(sizeArg)) continue;
                Long literal = asIntConst(sizeArg);
                if (literal == null) continue;
                // The size of the data behind the pointer.  Zero
                // means the constant carries no pointer fact, -1 means
                // the data's size is not known - in both cases the
                // rule stays quiet, because "not known" is not
                // evidence.
                int dataSize = pointeeSizeOf(sizeArg);
                if (dataSize <= 0) continue;
                // The data has to be SMALLER than the pointer, or
                // counting the pointer instead of the data costs
                // nothing.
                if (dataSize >= literal) continue;
                items.add(ins);
            }
        }
        mismatchByFunction.put(fn, items);
    }

    /**
     * Extract the textual callee name from a {@link TacInstruction.Call},
     * falling back to the underlying {@link TacVar} name when the
     * callee could not be resolved at parse time (e.g. an unresolved
     * function reference such as {@code printf} when {@code <stdio.h>}
     * is not on the include path).
     */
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

    /**
     * Strip a mangled callee name down to the bare leaf, e.g.
     * {@code std::memcpy} → {@code memcpy}, {@code my::malloc} →
     * {@code malloc}. Used to look up against the SIZE_ARG_POS
     * table.
     */
    private static String stripMangled(String name) {
        int idx = name.lastIndexOf("::");
        if (idx >= 0) return name.substring(idx + 2);
        int dot = name.lastIndexOf('.');
        if (dot >= 0) return name.substring(dot + 1);
        return name;
    }

    /** Extract an integer constant from a {@link TacOperand}. */
    private static Long asIntConst(TacOperand op) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Number n) return n.longValue();
            if (v instanceof Character ch) return (long) (int) ch;
        }
        return null;
    }

    /**
     * R330: whether the operand is a constant that the front end
     * produced by applying {@code sizeof} to a POINTER type.
     */
    private static boolean isSizeOfPointer(TacOperand op) {
        return op instanceof TacOperand.TacConst c && c.isSizeOfPointer();
    }

    /**
     * R330: the size of the data behind the pointer whose size the
     * constant is, or a value that is not a size when the constant
     * carries no such fact.
     */
    private static int pointeeSizeOf(TacOperand op) {
        return (op instanceof TacOperand.TacConst c)
                ? c.pointeeSizeBytes()
                : TacOperand.TacConst.NOT_A_POINTER_SIZE;
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        java.util.List<TacInstruction> items = mismatchByFunction.get(fs.function());
        if (items == null || items.isEmpty()) return;
        for (TacInstruction ins : items) {
            reporter.report(new Finding(
                    Finding.Kind.SIZEOF_MISMATCH,
                    Finding.Severity.MEDIUM,
                    "Size taken from the pointer type instead of the data (sizeof(ptr) where sizeof(*ptr) was meant)",
                    fs.function(), ins, null, null,
                    // R259: this checker used to emit a null rule id.
                    // The engine's rule-id backstop has no mapping for
                    // SIZEOF_MISMATCH, so the finding stayed
                    // unattributed and never reached a registered rule.
                    "fathom:CWE-467"));
        }
    }

    static void resetStaticState() { /* no static state */ }
}
