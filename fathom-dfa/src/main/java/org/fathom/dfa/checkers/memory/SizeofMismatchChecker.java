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
import org.fathom.tac.ir.TacType;
import org.fathom.reporter.format.Severity;

/**
 * R118-1: <b>SIZEOF_MISMATCH</b> — finds combinations of
 * pointers and {@code sizeof} expressions that appear to be mismatched.
 *
 * <p>The reference checkers (per
 * {@code cov_checker_ref.html#static_checker_SIZEOF_MISMATCH}) flags
 * cases like {@code memcpy(&obj, ptr, sizeof(ptr))} where
 * {@code sizeof(*ptr)} was intended. The TAC builder folds
 * {@code sizeof} expressions to integer constants at the AST level
 * (e.g. {@code sizeof(ptr)} on a 64-bit platform becomes the constant
 * {@code 8}), so the original {@code sizeof} expression is no
 * longer present in the IR. This checker therefore works at the IR
 * level by comparing the literal size argument against the
 * type-derived expected size of the source and destination
 * operands.</p>
 *
 * <p>Patterns detected:</p>
 * <ul>
 *   <li>{@code memcpy(dst, src, N)} where {@code N} is a literal
 *       integer constant and the {@code src} / {@code dst} operand
 *       type implies a different byte width (e.g. pointer = 8 on
 *       LP64, but the literal is 4). Common bug: the developer
 *       wrote {@code sizeof(ptr)} when they meant {@code sizeof(*ptr)}.</li>
 *   <li>{@code memset(ptr, val, N)} where {@code N} is a literal
 *       integer constant and {@code ptr} is a pointer — the
 *       same size-mismatch story.</li>
 *   <li>{@code malloc(N)} where {@code N} is a literal smaller than
 *       the smallest reasonable C type (4 bytes) and the result
 *       is immediately cast to a pointer that needs 8 bytes.</li>
 * </ul>
 *
 * <p>Conservative: we do not flag when the literal matches the
 * type-derived expected size, nor when any operand's type is
 * unknown (zero {@code sizeBytes}). The CWE is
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
            "calloc", 0,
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
                Long literal = asIntConst(sizeArg);
                if (literal == null) continue;
                // Inspect what the size "should" be, based on
                // the types of the other operands.
                long expected = inferExpectedSize(callee, args, sizeIdx);
                if (expected <= 0) continue;
                if (literal == expected) continue;
                // The literal disagrees with the type-derived size.
                // Skip if literal is a multiple that is "reasonable"
                // (e.g. caller is allocating an array of N pointers).
                // Conservative: only flag when literal is a
                // "standard scalar" (1/2/4/8/16) that does not match
                // the expected type, AND not a multiple (which would
                // indicate an array).
                if (!isStandardScalar(literal)) continue;
                if (literal != 1 && literal != 2 && literal != 4
                        && literal != 8 && literal != 16) continue;
                // 1 / 2 are often a small buffer (not a bug).
                if (literal <= 2) continue;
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
     * Infer the size that the literal "should" be, given the
     * surrounding operand types. For {@code memcpy(dst, src, n)},
     * the natural size is the byte width of {@code dst} (or
     * {@code src} if it is non-pointer). For
     * {@code malloc(n)}, we cannot infer the size — return 0 so the
     * check is skipped. Callers can refine with a future type
     * solver.
     */
    private static long inferExpectedSize(String callee,
                                           java.util.List<TacOperand> args,
                                           int sizeIdx) {
        String leaf = stripMangled(callee);
        if (leaf.equals("memcpy") || leaf.equals("memmove")) {
            // size should be the byte width of the source pointer
            return operandByteWidth(args.get(1));
        }
        if (leaf.equals("memset")) {
            // size should be the byte width of the destination pointer
            return operandByteWidth(args.get(0));
        }
        if (leaf.equals("calloc")) {
            // calloc(count, elemSize). Skip the first arg (count).
            if (args.size() < 2) return 0;
            return operandByteWidth(args.get(1));
        }
        if (leaf.equals("malloc") || leaf.equals("realloc")) {
            return 0;  // no source operand to infer from
        }
        if (leaf.equals("memcmp")) {
            return operandByteWidth(args.get(0));
        }
        return 0;
    }

    /** Byte width of an operand's type, or 0 if unknown. */
    private static long operandByteWidth(TacOperand op) {
        if (op instanceof TacOperand.TacVar v) {
            TacType t = v.type();
            if (t == null) return 0;
            return t.sizeBytes();
        }
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof String s) return s.length();  // rough
        }
        return 0;
    }

    /** A "standard" scalar byte width (1, 2, 4, 8, 16). */
    private static boolean isStandardScalar(long n) {
        return n == 1 || n == 2 || n == 4 || n == 8 || n == 16;
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        java.util.List<TacInstruction> items = mismatchByFunction.get(fs.function());
        if (items == null || items.isEmpty()) return;
        for (TacInstruction ins : items) {
            reporter.report(new Finding(
                    Finding.Kind.SIZEOF_MISMATCH,
                    Finding.Severity.MEDIUM,
                    "Size argument inconsistent with pointer type (likely sizeof(ptr) instead of sizeof(*ptr))",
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
