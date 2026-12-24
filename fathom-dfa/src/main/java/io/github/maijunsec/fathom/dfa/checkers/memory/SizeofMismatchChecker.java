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
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.reporter.format.Severity;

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
 *   <li>the size argument is <b>larger</b> than the size of one
 *       element of the thing the call operates on — so the call
 *       runs past the end of that element.</li>
 * </ul>
 *
 * <p>What that element is depends on the family:</p>
 *
 * <ul>
 *   <li>For an <b>allocation</b> ({@code malloc}, {@code calloc},
 *       {@code realloc}) it is the data behind the pointer whose size
 *       was taken: {@code malloc(sizeof(p))} makes room for a
 *       {@code char} when {@code p} is a {@code char *}.  The size
 *       constant carries that size, so the rule asks the constant.</li>
 *   <li>For a <b>copy</b> ({@code memcpy}, {@code memmove},
 *       {@code memset}, {@code memcmp}) it is the element the call
 *       copies: the copied operand's own pointee.  This is the
 *       discriminator R331 added: {@code memcpy(dst, &amp;p, sizeof(p))}
 *       copies a POINTER — the copied operand has type
 *       {@code char **}, so one element is eight bytes and the size
 *       is right — while {@code memcpy(buf, src, sizeof(src))}
 *       copies the DATA behind {@code src}, whose element is one byte,
 *       so eight bytes is eight too many.</li>
 * </ul>
 *
 * <p>What it does <b>not</b> report: a literal size argument
 * ({@code malloc(8)} is eight bytes on purpose as often as not), a
 * {@code sizeof} of the data ({@code sizeof(*q)}), a copy whose copied
 * operand has no known element size, and a size that does not exceed
 * one element (counting the pointer instead of the data costs nothing
 * when the data is at least as big).</p>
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

    /**
     * R331: the operand whose ELEMENT the call copies, and therefore
     * the element size the size argument is compared with.
     *
     * <p>Position is 0-indexed.  The allocation functions are not in
     * the table: they have no copied operand, and the size of the data
     * they allocate is the fact the size constant already carries.</p>
     *
     * <ul>
     *   <li>{@code memcpy(dst, src, n)} / {@code memmove(dst, src, n)}
     *       &mdash; the SOURCE is argument 1.</li>
     *   <li>{@code memset(dst, c, n)} &mdash; the DESTINATION is
     *       argument 0: it is what the bytes are written into.</li>
     *   <li>{@code memcmp(a, b, n)} &mdash; argument 0; the two
     *       operands are compared against each other.</li>
     * </ul>
     */
    private static final Map<String, Integer> COPIED_ELEMENT_ARG = Map.of(
            "memcpy", 1,
            "memmove", 1,
            "memset", 0,
            "memcmp", 0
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
                String name = stripMangled(callee);
                Integer sizeIdx = SIZE_ARG_POS.get(name);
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
                // R331: the size of ONE ELEMENT of the thing the call
                // operates on.  For a copy it is the copied operand's
                // element; for an allocation it is the data behind the
                // pointer whose size was taken.  Zero means "not a
                // size", -1 means "not known" - in both cases the rule
                // stays quiet, because "not known" is not evidence.
                int element = elementSizeOf(name, args, sizeArg);
                if (element <= 0) continue;
                // The size must not exceed one element: a size that
                // does is bigger than the thing it measures, so the
                // call runs past its end.  A size that fits is fine -
                // counting the pointer instead of the data costs
                // nothing when the data is at least as big.
                if (literal <= element) continue;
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

    /**
     * R331: the size of ONE ELEMENT of the thing the call operates on.
     *
     * <p>One reader for the shape, with the two families in it:</p>
     *
     * <ul>
     *   <li>A <b>copy</b> copies ELEMENTS of its copied operand, so
     *       the element is the operand's pointee: a {@code char *} has
     *       one-byte elements, a {@code char **} has eight-byte ones
     *       (a pointer is copied).  This is what tells
     *       {@code memcpy(dst, &amp;p, sizeof(p))} - a pointer is
     *       copied, the operand is a {@code char **}, so eight bytes
     *       is right - apart from
     *       {@code memcpy(buf, src, sizeof(src))} - the data behind
     *       {@code src} is copied, one byte per element, so eight
     *       bytes is too many.</li>
     *   <li>An <b>allocation</b> has no copied operand: the room it
     *       makes is for the data behind the pointer whose size was
     *       taken, and the size constant already carries that size.</li>
     * </ul>
     */
    private static int elementSizeOf(String callee,
                                      java.util.List<TacOperand> args,
                                      TacOperand sizeArg) {
        Integer elemIdx = COPIED_ELEMENT_ARG.get(callee);
        if (elemIdx == null) {
            return pointeeSizeOf(sizeArg);
        }
        if (elemIdx >= args.size()) {
            return pointeeSizeOf(sizeArg);
        }
        int s = elementSizeOf(args.get(elemIdx));
        if (s > 0) {
            return s;
        }
        // R331: the copied operand's element size is not known - a
        // `void *`, a type the front end could not name.  The rule
        // falls back to the size constant's own fact, which is the
        // question R330 asked: "not known" must not make the rule
        // quieter than it was, it must make it ask the other
        // question.
        return pointeeSizeOf(sizeArg);
    }

    /**
     * R331: the size of ONE ELEMENT of an operand.
     *
     * <p>An operand that is a pointer has elements of the size of its
     * pointee.  Anything else &mdash; an array, a scalar, an unknown
     * type &mdash; has no element size the rule can use, and the rule
     * stays quiet rather than guessing.</p>
     */
    private static int elementSizeOf(TacOperand op) {
        if (op == null) return TacOperand.TacConst.UNKNOWN_POINTEE_SIZE;
        TacType t = op.type();
        if (t instanceof TacType.Pointer p) {
            // The copy reads the data behind the pointer, so one
            // element is the pointee - and a `char **` has eight-byte
            // elements, because what is copied there is a POINTER.
            int s = p.pointee().sizeBytes();
            return s > 0 ? s : TacOperand.TacConst.UNKNOWN_POINTEE_SIZE;
        }
        if (t instanceof TacType.Array a) {
            // The copy reads the WHOLE array, so the size it is
            // measured against is the array's size - not the size of
            // one of its elements.
            int s = a.sizeBytes();
            return s > 0 ? s : TacOperand.TacConst.UNKNOWN_POINTEE_SIZE;
        }
        return TacOperand.TacConst.UNKNOWN_POINTEE_SIZE;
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
