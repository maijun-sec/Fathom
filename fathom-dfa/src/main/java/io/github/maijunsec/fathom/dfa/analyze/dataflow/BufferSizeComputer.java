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
package io.github.maijunsec.fathom.dfa.analyze.dataflow;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * R460-20 (2026-08-12): computes
 * {@link BufferSizeSummary} for a function by
 * walking the TAC and recording sizes for
 * Alloca / malloc / calloc calls.
 *
 * <p>This is the bridge from TAC to
 * {@link BufferSizeSummary}. Run after
 * {@code DataFlowEngine.analyzeIntra} to
 * populate the per-var size map.</p>
 *
 * <h3>What it records (R460-20 scope)</h3>
 *
 * <ul>
 *   <li>{@code Alloca target = alloca type[N]} →
 *       record(target, Size.known(N * sizeof(type)))</li>
 *   <li>{@code Assign target = call malloc(n)} →
 *       record(target, Size.known(n) if n is
 *       const else Size.unknown())</li>
 *   <li>{@code Assign target = call calloc(n, m)} →
 *       record(target, Size.known(n * m) if both
 *       const else Size.unknown())</li>
 *   <li>Pointer assign {@code p = q} where q has a
 *       known size → p inherits q's size</li>
 * </ul>
 *
 * <h3>R460-38 (2026-08-13): C++ heap alloc tracking</h3>
 *
 * <p>Adds the C++ heap-alloc path that the
 * CWE-122 {@code cpp_dest} family exercises:</p>
 *
 * <ul>
 *   <li>{@code Assign target = call operator_new(n)}
 *       (or {@code _Znwm} / {@code _Znam} on Itanium ABI)
 *       → record(target, Size.known(n) if n is
 *       const else Size.unknown())</li>
 *   <li>{@code Cast target = (T*) call X} → target
 *       inherits the call result's size. The C++
 *       compiler emits {@code p = (int*)
 *       operator_new(40)}; the {@code (int*)} cast
 *       alone wouldn't propagate the size, so the
 *       Cast handler also walks back to the call.</li>
 * </ul>
 *
 * <p>Together with R460-22's OOB shadow (now
 * R460-38-extended to also walk {@code GEP}
 * base/offset pairs), this lets the framework fire
 * on the CWE-122 {@code new T[N]; p[OOB]} family
 * without the C++ specific path-condition
 * machinery.</p>
 */
public final class BufferSizeComputer {

    private BufferSizeComputer() {}

    /** Walk the function and return a populated
     *  {@link BufferSizeSummary}. */
    public static BufferSizeSummary compute(TacFunction fn) {
        BufferSizeSummary s = new BufferSizeSummary();
        if (fn == null) return s;
        // Pass 1: Alloca — direct size.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Alloca alc) {
                    long bytes = sizeOfType(alc.allocatedType());
                    s.record(alc.target().name(),
                            BufferSizeSummary.Size.known(bytes));
                    // R460-41: also record per-dim
                    // sizes for the multi-dim GEP
                    // walker. e.g. `int arr[3][5]`
                    // has allocatedType
                    // Array(Array(INT, 3), 5) →
                    // dimSizes = [3, 5].
                    java.util.List<Long> dims =
                            arrayDimSizes(alc.allocatedType());
                    if (!dims.isEmpty()) {
                        s.recordDimSizes(alc.target().name(), dims);
                    }
                } else if (ins instanceof TacInstruction.Alloc a) {
                    // R460-38: C++ `new T[N]` lowers to
                    // Alloc(target, "T[N]", []) — the
                    // array size is encoded in the
                    // typeName string. Parse it out
                    // and record the byte size. e.g.
                    //   new int[10]   → "int[10]" → 40
                    //   new char[64]  → "char[64]" → 64
                    //   new int       → "int" → unknown
                    //     (single element, no bound
                    //     to check; skip)
                    Long size = parseAllocTypeNameSize(a.typeName());
                    if (size != null && a.target() instanceof TacOperand.TacVar allocTgt) {
                        s.record(allocTgt.name(),
                                BufferSizeSummary.Size.known(size));
                    }
                }
            }
        }
        // Pass 2: Assigns that propagate size
        // (e.g. p = q, p = malloc(n), p = calloc(n, m)).
        // Use a worklist for fixed-point iteration
        // (R460-21 will extend this to cross-function).
        // R460-38: also record `call target = malloc(n)`
        // / `calloc(n, m)` / `operator_new(n)` so the
        // CWE-122 cpp_dest family can be detected by
        // the R460-22 (now R460-38-extended) OOB shadow.
        // R460-38: also record Cast target = (T*) src →
        // target inherits src's size. The C++ compiler
        // emits `p = (int*) operator_new(40)` as
        //   call_0 = operator_new(40)
        //   cast_0 = (int*) call_0
        //   p_0    = cast_0
        // Without the Cast handler, p_0 has no size.
        Map<String, String> copy = new LinkedHashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign a) {
                    if (!(a.target() instanceof TacOperand.TacVar tgt)) continue;
                    if (!(a.source() instanceof TacOperand.TacVar src)) continue;
                    copy.put(tgt.name(), src.name());
                } else if (ins instanceof TacInstruction.Call call) {
                    // R460-38: call result buffer size.
                    // (e.g. `call_0 = malloc(40)` →
                    // record(call_0, Size.known(40)))
                    if (!(call.target() instanceof TacOperand.TacVar callTgt)) continue;
                    if (call.function() instanceof TacOperand.TacVar calleeTv) {
                        Long callSize = allocatorSizeFromCall(
                                calleeTv.name(), call.arguments());
                        if (callSize != null) {
                            s.record(callTgt.name(),
                                    BufferSizeSummary.Size.known(callSize));
                        }
                    }
                } else if (ins instanceof TacInstruction.Cast cast) {
                    // R460-38: Cast target = (T*) src →
                    // record(target, src's size). The C++
                    // heap-alloc pattern lowers to
                    //   call_0 = operator_new(40)
                    //   cast_0 = (int*) call_0
                    //   p_0    = cast_0
                    // The cast itself doesn't carry a size,
                    // but it points back to the call result,
                    // so we add target → src as a copy edge.
                    if (cast.target() instanceof TacOperand.TacVar castTgt
                            && cast.source() instanceof TacOperand.TacVar castSrc) {
                        copy.put(castTgt.name(), castSrc.name());
                    }
                }
            }
        }
        // Iteratively propagate sizes.
        boolean changed = true;
        int safety = 0;
        while (changed && safety++ < 16) {
            changed = false;
            for (Map.Entry<String, String> e : copy.entrySet()) {
                if (s.sizeOf(e.getKey()).known) continue;
                BufferSizeSummary.Size srcSize =
                        s.sizeOf(e.getValue());
                if (srcSize.known) {
                    s.record(e.getKey(), srcSize);
                    changed = true;
                }
            }
        }
        return s;
    }

    /**
     * R460-38: look up a call's allocator size from
     * the callee name + argument list. Returns
     * {@code null} if the callee is not a recognised
     * allocator, or the size argument is non-constant.
     *
     * <p>Recognised allocators:
     * <ul>
     *   <li>{@code malloc(n)} → n</li>
     *   <li>{@code calloc(n, m)} → n * m</li>
     *   <li>{@code realloc(p, n)} → n (size is
     *       the 2nd arg, not the 1st!)</li>
     *   <li>{@code operator new(n)} /
     *       {@code _Znwm(n)} / {@code _Znam(n)} →
     *       n (C++ heap alloc; same shape as malloc)</li>
     * </ul>
     */
    public static Long allocatorSizeFromCall(String calleeName,
            List<TacOperand> args) {
        if (calleeName == null || args == null) return null;
        // Strip SSA _N suffix
        int i = calleeName.length() - 1;
        while (i >= 0 && Character.isDigit(calleeName.charAt(i))) i--;
        String base = calleeName.substring(0, i + 1);
        if (base.endsWith("_")) base = base.substring(0, base.length() - 1);
        if ("malloc".equals(base)
                || "operator_new".equals(base)
                || "_Znwm".equals(base)
                || "_Znam".equals(base)) {
            // size is arg 0
            if (args.size() >= 1
                    && args.get(0) instanceof TacOperand.TacConst c0
                    && c0.value() instanceof Number n) {
                return n.longValue();
            }
        } else if ("realloc".equals(base)) {
            // size is arg 1 (arg 0 is the existing
            // pointer being reallocated)
            if (args.size() >= 2
                    && args.get(1) instanceof TacOperand.TacConst c1
                    && c1.value() instanceof Number n) {
                return n.longValue();
            }
        } else if ("calloc".equals(base)) {
            if (args.size() >= 2
                    && args.get(0) instanceof TacOperand.TacConst c0
                    && c0.value() instanceof Number n
                    && args.get(1) instanceof TacOperand.TacConst c1
                    && c1.value() instanceof Number m) {
                return n.longValue() * m.longValue();
            }
        }
        return null;
    }


    private static long sizeOfType(TacType t) {
        if (t == null) return 0L;
        if (t instanceof TacType.Array a) {
            long elem = sizeOfType(a.element());
            return a.length() * elem;
        }
        if (t instanceof TacType.Primitive p) {
            return p.sizeBytes();
        }
        return 0L;
    }

    /**
     * R460-41: walk a {@link TacType} and collect
     * per-dim sizes, outermost first. e.g.
     * {@code int[3][5]} → {@code [3, 5]};
     * {@code int[10]} → {@code [10]};
     * {@code int *} (Pointer) → empty (no
     * known fixed dims). Stops walking at the
     * first non-Array type, so
     * {@code int (*p)[5]} (Pointer → Array)
     * returns {@code []} — the engine can
     * record the inner dim only if it can see
     * the full type chain.
     */
    private static java.util.List<Long> arrayDimSizes(TacType t) {
        java.util.List<Long> out = new java.util.ArrayList<>();
        while (t instanceof TacType.Array a) {
            out.add(a.length());
            t = a.element();
        }
        return out;
    }

    /**
     * R460-38: parse a C++ {@code new T[N]} typeName
     * (as emitted by the TAC builder's Alloc
     * instruction) and return the byte size of the
     * resulting buffer. Returns {@code null} when
     * the type is not a fixed-size array (e.g. a
     * single object, a vector, a string, or a
     * templated type whose dimension cannot be
     * recovered from the name).
     *
     * <p>Examples:
     * <ul>
     *   <li>{@code "int[10]"} → 40 (10 × 4 bytes)</li>
     *   <li>{@code "char[64]"} → 64</li>
     *   <li>{@code "int"} → null (single element)</li>
     *   <li>{@code "std::vector<int>"} → null
     *       (templated container, no fixed bound)</li>
     * </ul>
     */
    public static Long parseAllocTypeNameSize(String typeName) {
        if (typeName == null) return null;
        // Look for the trailing `[N]` dimension.
        int lb = typeName.lastIndexOf('[');
        int rb = typeName.lastIndexOf(']');
        if (lb < 0 || rb < lb) return null;
        String dimStr = typeName.substring(lb + 1, rb).trim();
        long count;
        try {
            count = Long.parseLong(dimStr);
        } catch (NumberFormatException e) {
            return null;
        }
        // Element type is the part before `[`.
        String elem = typeName.substring(0, lb).trim();
        long elemBytes = primitiveSizeOf(elem);
        if (elemBytes <= 0) return null;
        return count * elemBytes;
    }

    /** Return the byte size of a primitive C/C++
     *  type name. Returns 0 for unknown / class /
     *  templated types (no fixed bound). */
    private static int primitiveSizeOf(String name) {
        if (name == null) return 0;
        switch (name) {
            case "char":      return 1;
            case "bool":      return 1;
            case "short":
            case "short int": return 2;
            case "int":       return 4;
            case "long":      return 8;
            case "long long": return 8;
            case "float":     return 4;
            case "double":    return 8;
            case "wchar_t":   return 4;
            default:          return 0;
        }
    }
}
