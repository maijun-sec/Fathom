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

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.IndexBounds;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.PlaceCapacity;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.StringBoundTracker;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R161: CWE-119 (Buffer errors general) narrow-whitelist checker.
 *
 * <p>Detects three canonical patterns drawn from the R160 NVD catalog
 * (2024-2025 C/C++ CVEs) ground-truth set:</p>
 *
 * <ol>
 *   <li><b>Pattern A — strcpy/strcat into stack array of fixed size
 *       (CVE-2024-7795: Autel MaxiCharger stack-based buffer overflow).
 *       Sink call: calleeSig is {@code strcpy} / {@code strcat} /
 *       {@code wcscpy} / {@code wcscat} / {@code sprintf}; first arg is
 *       a local {@code TacVar} (not a string literal); second arg is
 *       NOT a string literal constant.</b></li>
 *
 *   <li><b>Pattern B — memcpy/memmove with attacker-controlled length
 *       (CVE-2025-11721: Firefox memory-safety bug variant). Sink call:
 *       calleeSig is {@code memcpy} / {@code memmove} / {@code wmemcpy};
 *       third arg is a non-const {@code TacVar} (size from external input).</b></li>
 *
 *   <li><b>Pattern C — array[external_index] without bounds check
 *       (CVE-2024-7966: Skia out-of-bounds memory access). Fathom's
 *       TAC lowers {@code buf[index]} to {@code gep_0 = gep buf, index}
 *       + {@code load_0 = *(gep_0)} (LLVM-style); we detect both the
 *       GEP instruction and the {@code ArrayLoad}/{@code ArrayStore}
 *       forms so the pattern holds across codegen styles.</b></li>
 * </ol>
 *
 * <p>Each finding reports with the appropriate CWE-119 family tag
 * (CWE-119 general, CWE-121 stack overflow, CWE-122 heap overflow)
 * plus a CVE reference from the R160 catalog for traceability.</p>
 *
 * <h3>Why a new check (R161) and not a refinement of
 * {@link DangerousFunctionChecker} / {@link OutOfBoundsChecker}?</h3>
 *
 * <p>R161 follows the R148g/R151/R152/R156 narrow-whitelist pattern
 * (proven most ROI at 0% per-family baseline). General checkers
 * (DangerousFunctionChecker for {@code strcpy}; OutOfBoundsChecker
 * for OOB) cover most individual patterns, but their findings are
 * <em>tagged</em> with CWE-242/CWE-676/CWE-125/CWE-787 rather than
 * CWE-119. R161 ships a single dedicated checker so users can route
 * CWE-119 / CWE-121 / CWE-122 findings to a dedicated dashboard.</p>
 *
 * <h3>Side-table / IR impact</h3>
 *
 * <p>None. R161 only reads existing {@code TacInstruction.Call} /
 * {@code TacInstruction.ArrayLoad} / {@code TacInstruction.GetElementPtr}
 * and {@code TacOperand.TacConst} / {@code TacOperand.TacVar} fields.
 * No new IR, no new {@code TacInstruction}, no new side-table.</p>
 */
public final class BufferBoundsNarrowChecker extends DfaChecker {

    /** Pattern A: strcpy/strcat family into fixed-size local array. */
    private static final Set<String> STRCPY_FAMILY = Set.of(
            "strcpy", "strcat", "wcscpy", "wcscat", "sprintf", "vsprintf"
    );

    /** Pattern B: memcpy/memmove family with size from external call. */
    private static final Set<String> MEMCPY_FAMILY = Set.of(
            "memcpy", "memmove", "wmemcpy"
    );

    /**
     * R337: the copies that write exactly the source's string.
     *
     * <p>{@code strcpy} writes {@code strlen(src) + 1} bytes - the
     * string and its terminator.  {@code strcat} appends to the
     * destination, {@code sprintf} formats, and {@code wcscpy} counts
     * ELEMENTS, so none of them writes that.</p>
     */
    private static final Set<String> EXACT_COPY_FAMILY = Set.of(
            "strcpy"
    );

    /**
     * R336: the copies whose size argument counts BYTES.
     *
     * <p>{@code wmemcpy} is not in this set: its size argument counts
     * ELEMENTS ({@code wchar_t}), so comparing it with a byte count
     * would invent findings that are not there.  The family stays in
     * {@link #MEMCPY_FAMILY} for the attacker-controlled-size shape,
     * where the unit does not matter.</p>
     */
    private static final Set<String> BYTE_COPY_FAMILY = Set.of(
            "memcpy", "memmove"
    );

    /** Per function: pattern+callee -> the first offending shape. */
    private final Map<TacFunction, Map<String, Hit>> firstByFunction = new LinkedHashMap<>();

    /**
     * One reported shape: where it is, what it says, and the CWE and
     * the catalog entry it carries.
     *
     * <p>R336: the shape carries its own wording, because the fourth
     * shape says something the other three do not - it names the two
     * numbers it compared.</p>
     */
    private record Hit(TacInstruction ins, String describe, String cwe, String cve) { }

    /** Enable debug prints when env var R161_DEBUG=1. */
    private static final boolean DEBUG = "1".equals(System.getenv("R161_DEBUG"));

    public BufferBoundsNarrowChecker() {
        // No fact kinds; pure pattern walk.
    }

    @Override public String id() { return "BufferBoundsNarrow"; }

    @Override public String description() {
        return "CWE-119 / CWE-121 / CWE-122: buffer errors (R161 narrow-whitelist, R160 catalog)";
    }

    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.HIGH; }

    @Override public Set<io.github.maijunsec.fathom.dfa.analyze.FactKind> readKinds() {
        return Set.of();
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        Map<String, Hit> map = new LinkedHashMap<>();
        firstByFunction.put(fn, map);
        // R336: how much each place of this function can hold.
        PlaceCapacity capacity = PlaceCapacity.forFunction(fn);
        // R337: how long the strings of this function are.
        StringBoundTracker strings = StringBoundTracker.forFunction(fn);
        // R338: is this array index provably inside the array?  The
        // reader belongs to the run, so the three rules that ask it
        // share one copy.
        IndexBounds indexBounds = fs.context().programTables().indexBounds(fn);

        for (TacBasicBlock block : fn.blocks()) {
            // Pattern A + B: walk calls.
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) {
                    continue;
                }
                String calleeName = calleeLeafName(call);
                if (DEBUG) System.err.println("[R161-DEBUG] call: " + calleeName + " args=" + call.arguments().size() + " target=" + call.target());
                if (calleeName == null) {
                    continue;
                }

                if (STRCPY_FAMILY.contains(calleeName)) {
                    Hit hit = patternA(call, capacity, strings);
                    if (DEBUG) System.err.println("[R161-DEBUG]   strcpy-family candidate: " + calleeName + " matchesA=" + (hit != null));
                    if (hit != null) {
                        map.putIfAbsent("A:" + calleeName, hit);
                    }
                } else if (MEMCPY_FAMILY.contains(calleeName)) {
                    if (DEBUG) System.err.println("[R161-DEBUG]   memcpy-family candidate: " + calleeName + " matchesB=" + matchesPatternB(call));
                    if (matchesPatternB(call)) {
                        map.putIfAbsent("B:" + calleeName, new Hit(ins,
                                "memcpy/memmove with attacker-controlled size",
                                "CWE-119", "CVE-2025-11721"));
                    } else {
                        PlaceCapacity.Capacity cap =
                                matchesPatternD(call, capacity);
                        if (cap != null) {
                            // R336: the size is a CONSTANT and it does
                            // not fit the destination.  A separate key,
                            // so the two shapes stay two findings.
                            map.putIfAbsent("D:" + calleeName, new Hit(ins,
                                    describeD(call, cap),
                                    cap.heap() ? "CWE-122" : "CWE-121", ""));
                        }
                    }
                }
            }

            // Pattern C: array access with attacker-controlled index.
            // Covers three Fathom TAC IR shapes for `buf[index]`:
            //   - ArrayLoad al  (al.index() is TacVar)
            //   - ArrayStore as (as.index() is TacVar)
            //   - GetElementPtr gep (any indices[i] is TacVar; this is the
            //     most common form when the access is followed by Load/Store)
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.ArrayLoad al) {
                    if (DEBUG) System.err.println("[R161-DEBUG]   ArrayLoad index=" + al.index() + " matchesC=" + matchesPatternC(al, block, indexBounds));
                    if (matchesPatternC(al, block, indexBounds)) {
                        map.putIfAbsent("C:arrayload", new Hit(al,
                                "array access with attacker-controlled index",
                                "CWE-119", "CVE-2024-7966"));
                        break;
                    }
                }
                if (ins instanceof TacInstruction.ArrayStore as) {
                    if (matchesPatternCStore(as, block, indexBounds)) {
                        if (DEBUG) System.err.println("[R161-DEBUG]   ArrayStore index=" + as.index() + " matchesCStore=true");
                        map.putIfAbsent("C:arrayload", new Hit(as,
                                "array access with attacker-controlled index",
                                "CWE-119", "CVE-2024-7966"));
                        break;
                    }
                }
                if (ins instanceof TacInstruction.GetElementPtr gep) {
                    if (DEBUG) System.err.println("[R161-DEBUG]   GEP base=" + gep.base() + " indices=" + gep.indices() + " matchesC=" + matchesPatternCGep(gep, block, indexBounds));
                    if (matchesPatternCGep(gep, block, indexBounds)) {
                        map.putIfAbsent("C:arrayload", new Hit(gep,
                                "array access with attacker-controlled index",
                                "CWE-119", "CVE-2024-7966"));
                        break;
                    }
                }
            }
        }
    }

    private String calleeLeafName(TacInstruction.Call c) {
        // Mirrors DangerousFunctionChecker.calleeOperandName: handle both
        // TacConst (string value) and TacVar (SSA-suffixed name).
        TacOperand callee = c.function();
        if (callee instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) {
            // Strip optional namespace prefixes (TAC builder may emit
            // `std::strcpy` or `strcpy@GLIBC_2.2.5` forms).
            int colonColon = s.lastIndexOf("::");
            if (colonColon >= 0) s = s.substring(colonColon + 2);
            int at = s.indexOf('@');
            if (at >= 0) s = s.substring(0, at);
            int dot = s.lastIndexOf('.');
            if (dot >= 0) s = s.substring(dot + 1);
            return s;
        }
        if (callee instanceof TacOperand.TacVar tv) {
            // Indirect call: callee is a function pointer stored in a
            // TacVar. We can't resolve the actual target statically, but
            // we can still strip the SSA `_N` suffix and return a
            // recognizable name for downstream diagnostics.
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

    /**
     * Pattern A: the strcpy family, with the size of the destination.
     *
     * <p>The old shape asked "is the destination a variable and the
     * source not a literal?"  That question says nothing about SIZE,
     * so a heap buffer of fifty bytes and a heap buffer of a hundred
     * bytes both answered yes - and the good side of the Juliet
     * CWE-122 families was reported too.</p>
     *
     * <p>R337: when the LENGTH of the source's string and the CAPACITY
     * of the destination are both known, the comparison answers the
     * question, and the wording names the two numbers.  When either
     * one is unknown, the old shape applies - "not known" is not
     * evidence.</p>
     */
    private Hit patternA(TacInstruction.Call call, PlaceCapacity capacity,
                         StringBoundTracker strings) {
        var args = call.arguments();
        if (args == null || args.size() < 2) return null;
        TacOperand dst = args.get(0);
        TacOperand src = args.get(1);
        // dst must be a TacVar (local pointer / array) — TacConst would mean
        // direct char* from .rodata which doesn't apply to "fixed-size local".
        if (!(dst instanceof TacOperand.TacVar)) return null;
        // src must NOT be a string literal constant.
        if (src instanceof TacOperand.TacConst) {
            return null;
        }
        if (EXACT_COPY_FAMILY.contains(calleeLeafName(call))) {
            PlaceCapacity.Capacity cap = capacity.capacityOf(dst);
            if (cap.known()) {
                long bound = strings.strlenBoundOf(src);
                PlaceCapacity.Capacity from = capacity.capacityOf(src);
                // A length bound is only a LENGTH when the string and
                // its terminator fit inside the source buffer: a
                // zero-filling memset over a whole buffer leaves the
                // tracker with a bound of n, and the string in there
                // is empty.  The guard keeps that case out, so the
                // comparison below can be the exact one.
                if (bound != StringBoundTracker.UNKNOWN_BOUND
                        && from.known() && bound + 1 <= from.bytes()) {
                    // The copy writes the string and its terminator.
                    long written = bound + 1;
                    if (written <= cap.bytes()) {
                        return null;
                    }
                    return new Hit(call, String.format(
                            "strcpy writes at most %d bytes into a %d-byte destination",
                            written, cap.bytes()),
                            cap.heap() ? "CWE-122" : "CWE-121", "");
                }
            }
        }
        return new Hit(call,
                "strcpy/strcat/sprintf into local array without length check",
                "CWE-121", "CVE-2024-7795");
    }

    private boolean matchesPatternB(TacInstruction.Call call) {
        var args = call.arguments();
        if (args == null || args.size() < 3) return false;
        TacOperand n = args.get(2);
        // n must be a non-const TacVar (size from external call).
        if (!(n instanceof TacOperand.TacVar)) return false;
        return true;
    }

    /**
     * R336: the copy whose constant size does not fit the destination.
     *
     * <p>Two numbers have to be comparable, and both of them have to
     * be facts:</p>
     *
     * <ul>
     *   <li>the size argument has to be a CONSTANT - a size that comes
     *       from a call says nothing about how big the destination
     *       is, and "not known" is not evidence;</li>
     *   <li>the destination has to have a known capacity - the static
     *       type of the place, or the allocation it points at.</li>
     * </ul>
     *
     * <p>The Juliet {@code type_overrun_memcpy} family is the first
     * shape: the copy takes the size of the WHOLE object and writes it
     * into a FIELD of it, and the field's type says how big the field
     * is.  The {@code CWE805} family is the second: the destination is
     * a heap buffer and only the allocation says how big it is.</p>
     */
    private PlaceCapacity.Capacity matchesPatternD(TacInstruction.Call call,
                                                   PlaceCapacity capacity) {
        String callee = calleeLeafName(call);
        if (callee == null || !BYTE_COPY_FAMILY.contains(callee)) return null;
        var args = call.arguments();
        if (args == null || args.size() < 3) return null;
        Long size = asIntConst(args.get(2));
        if (size == null || size <= 0) return null;
        PlaceCapacity.Capacity cap = capacity.capacityOf(args.get(0));
        if (!cap.known()) return null;
        return size > cap.bytes() ? cap : null;
    }

    /**
     * R336: what the copy does, in numbers.
     */
    private String describeD(TacInstruction.Call call,
                             PlaceCapacity.Capacity cap) {
        Long size = asIntConst(call.arguments().get(2));
        return String.format(
                "memcpy/memmove writes %d bytes into a %d-byte destination",
                size == null ? -1 : size, cap.bytes());
    }

    /** R336: the value of an integer constant, or null. */
    private static Long asIntConst(TacOperand op) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Number n) return n.longValue();
            if (v instanceof Character ch) return (long) (int) ch;
        }
        return null;
    }

    private boolean matchesPatternC(TacInstruction.ArrayLoad al, TacBasicBlock block,
                                    IndexBounds indexBounds) {
        // ArrayLoad index must be a Call result (atoi, strtol, etc.).
        var idx = al.index();
        if (!(idx instanceof TacOperand.TacVar)) {
            return false;
        }
        // R338: an index that is provably inside the array is not
        // a buffer error - the path condition (or the index's own
        // constant value) says so.
        return !indexBounds.provenInBounds(idx, al.base(), block);
    }

    /** Pattern C-store: ArrayStore of attacker-controlled index into a buffer
     *  (CVE-2025-11721 heap-OOB variant — for-loop body equivalent). */
    private boolean matchesPatternCStore(TacInstruction.ArrayStore as, TacBasicBlock block,
                                         IndexBounds indexBounds) {
        var idx = as.index();
        if (!(idx instanceof TacOperand.TacVar)) {
            return false;
        }
        // R338: see matchesPatternC.
        return !indexBounds.provenInBounds(idx, as.base(), block);
    }

    /**
     * Pattern C-GEP: the Fathom TAC builder typically lowers
     * {@code buf[index]} into {@code gep t = gep buf, index} followed
     * by a {@code load t} or {@code store t, v}. We treat any GEP
     * whose index list contains a non-const {@code TacVar} as a
     * potential external-index access.
     */
    private boolean matchesPatternCGep(TacInstruction.GetElementPtr gep, TacBasicBlock block,
                                       IndexBounds indexBounds) {
        var indices = gep.indices();
        if (indices == null || indices.isEmpty()) return false;
        // First index is the array element offset; later indices are
        // struct field / nested-array offsets. Any one of them being
        // a TacVar is suspicious for CWE-119.
        for (int i = 0; i < indices.size(); i++) {
            TacOperand idx = indices.get(i);
            if (idx instanceof TacOperand.TacVar) {
                // R338: the element offset that is provably inside
                // the array is not a buffer error.
                if (i == 0 && indexBounds.provenInBounds(idx, gep.base(), block)) {
                    continue;
                }
                return true;
            }
        }
        return false;
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        Map<String, Hit> map = firstByFunction.get(fn);
        if (map == null || map.isEmpty()) return;

        for (var entry : map.entrySet()) {
            Hit hit = entry.getValue();
            TacInstruction ins = hit.ins();
            String cwe = hit.cwe();
            String cve = hit.cve();
            String describe = hit.describe();
            String msg = String.format(
                    "Buffer error (%s) [R161 narrow-whitelist, R160 catalog %s]",
                    describe, cve);

            List<String> standards = new java.util.ArrayList<>();
            standards.add("cwe-119");
            if (cwe.contains("CWE-121")) standards.add("cwe-121");
            if (cwe.contains("CWE-122")) standards.add("cwe-122");
            if (!cve.isEmpty()) standards.add("r160-catalog:" + cve.toLowerCase());

            Finding f = new Finding(
                    Finding.Kind.BUFFER_OVERFLOW,
                    defaultSeverity(),
                    msg,
                    fn,
                    ins,
                    null,           // location derived from atInstruction
                    null,           // counterexample
                    "BufferBoundsNarrow",   // ruleId (uppercase, matches registry)
                    standards,
                    List.of()       // pathLocations
            );
            reporter.report(f);
        }
    }
}
