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
package io.github.maijunsec.fathom.dfa.analyze;

import java.util.LinkedHashMap;
import java.util.Map;

import io.github.maijunsec.fathom.dfa.analyze.CfgLiveness;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * Per-function upper-bound length for a string flowing through a named
 * SSA pointer.
 *
 * <p>Juliet CWE-121 / CWE-122 / CWE-124 / CWE-126 / CWE-127, grouped under
 * CWE-806, have a recurring pattern that vanilla OutOfBoundsChecker cannot
 * reason about:</p>
 *
 * <pre>
 *   char * data = (char *) ALLOCA(100);
 *   memset(data, 'A', 99);
 *   data[99] = '\0';
 *   char dest[50];
 *   memcpy(dest, data, strlen(data) * sizeof(char));
 * </pre>
 *
 * <p>The bad case fills {@code data} with 99 'A' characters and copies 99
 * bytes into the 50-byte dest -- a classic OOB. The good case uses 49 'A'
 * characters, which is safe. Both have the same symbolic size
 * {@code strlen(data)} for the memcpy argument. Intuitively, the bad case
 * can only be triggered via an unbounded Z3 query (unsound -- any value
 * works) or by tracking {@code strlen(data) <= 99} (the memset length) --
 * which is exactly what we want.</p>
 *
 * <p>This class does that tracking. One linear scan over the function body:
 * for each {@code memset(p, c, n)} call record {@code strlen(p) <= n};
 * for each {@code fgets(p, n, fp)} record {@code strlen(p) <= n-1};
 * for each {@code strncpy(p, src, n)} record {@code strlen(p) <= n};
 * for each {@code strcpy(p, q)} / {@code wcscpy(p, q)} propagate
 * {@code strlen(p) <= strlen(q)} (the caller can chase the source via a
 * single-hop Assign chain). Lookup is by pointer; later "tighter" memsets
 * overwrite the looser prior bound.</p>
 *
 * <p>The upper bound is conservative: when analysis cannot determine it,
 * the tracker reports {@link #UNKNOWN_BOUND} (effectively infinity). The
 * OOB checker treats an unknown bound as unbounded, falling back to the
 * per-buffer alloca/malloc size from {@link BufferSizeResolver} -- i.e.
 * the prior behaviour.</p>
 */
public final class StringBoundTracker {

    /** "No bound" sentinel. Larger than any realistic string. */
    public static final long UNKNOWN_BOUND = Long.MAX_VALUE;

    /** {@code TacVar.name() -> strlen <= N} (the tightest bound seen so
     *  far). The "0" sentinel is reserved for "look up the source via
     *  the Assign chain" (used by {@code strcpy} / {@code wcscpy}); a
     *  real strlen bound of 0 is essentially never seen in practice. */
    private final Map<String, Long> strlenByName = new LinkedHashMap<>();
    private final Map<String, Long> wcslenByName = new LinkedHashMap<>();
    /** R425: the same bounds, keyed by the VERSIONED identity of the
     *  variable ({@code name_version}).  The maps above are keyed by the
     *  BASE name, and the base name of a local is not an identity: two
     *  different locals of one function - a shadowing one, or the same
     *  name in two scopes - carry it, and the TAC tells them apart by
     *  the version ({@code data_0} and {@code data_1}).  So the two
     *  shared ONE bound, and the bound of a set is the TIGHTEST one:
     *  the longer of the two strings was measured with the shorter
     *  one's bound, and the overflow that was really there was not
     *  reported.  These maps are asked FIRST; the base-name maps stay
     *  as the fallback. */
    private final Map<String, Long> strlenByVar = new LinkedHashMap<>();
    private final Map<String, Long> wcslenByVar = new LinkedHashMap<>();
    /** R426: the BYTE count of an ALLOCATION, keyed by the VERSIONED
     *  identity of the call result.  An allocation says how many BYTES
     *  it hands out - and for a WIDE buffer the byte count is not the
     *  length of the string in it: {@code alloca(100 * sizeof(wchar_t))}
     *  is a hundred ELEMENTS, not four hundred characters.  The element
     *  count is what a wide length is measured in, and the element size
     *  is only known after the CAST that gives the buffer its type. */
    private final Map<String, Long> allocBytesByVar = new LinkedHashMap<>();
    /** Owning function; stored so the public lookup methods can walk the
     *  Assign / Cast chain without the caller having to pass it
     *  explicitly. */
    private final TacFunction ownerFn;

    /** R428: the program-level answer for a file-scope variable.  A
     *  tracker reads the body of ONE function, so a length that was
     *  established in another function - behind a file-scope pointer -
     *  did not travel; this is where it comes from.  It is optional:
     *  a tracker without one answers about its own function alone. */
    private GlobalLengthSource globalLengths;

    /** R269: the CFG liveness helper of the owning function. A merge
     *  Phi only offers the values of the incoming edges control flow
     *  can actually take; an arm behind a constant branch condition
     *  never runs and carries no value. */
    private final CfgLiveness liveness;

    /** R269: the def-chain walk is bounded so a cyclic Phi chain
     *  cannot spin forever. */
    private static final int MAX_WALK_DEPTH = 16;

    private StringBoundTracker(TacFunction ownerFn) {
        this.ownerFn = ownerFn;
        this.liveness = CfgLiveness.of(ownerFn);
    }

    public static StringBoundTracker forFunction(TacFunction fn) {
        StringBoundTracker t = new StringBoundTracker(fn);
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                t.foldInstruction(ins, fn);
            }
        }
        return t;
    }

    /**
     * R428: where the tracker asks about a file-scope variable.
     *
     * <p>The tracker reads the body of one function, and a string length
     * that was established in another function - behind a file-scope
     * pointer - is not in that body.  This is the source that answers
     * the question for the whole program.</p>
     *
     * @param source the program-level source, or null to answer about
     *               the function alone
     */
    public void setGlobalLengths(GlobalLengthSource source) {
        this.globalLengths = source;
    }

    /**
     * Best-effort upper bound on {@code strlen(var)} (or {@code wcslen}
     * when the pointer has been used in a wide-string context). Returns
     * {@link #UNKNOWN_BOUND} when no bound was recorded.
     */
    public long strlenBoundOf(TacOperand op) {
        return strlenBoundOf(op, ownerFn, new java.util.HashSet<>(), 0);
    }

    public long wcslenBoundOf(TacOperand op) {
        return wcslenBoundOf(op, ownerFn, new java.util.HashSet<>(), 0);
    }

    private long strlenBoundOf(TacOperand op, TacFunction fn,
                                java.util.Set<String> visited, int depth) {
        if (depth > MAX_WALK_DEPTH) return UNKNOWN_BOUND;
        if (!(op instanceof TacOperand.TacVar v)) return UNKNOWN_BOUND;
        // R425: the cycle guard counts the VERSIONED identity.  The
        // base name is not an identity: every call result shares the
        // base name "call", so the guard called the SECOND call result
        // a repeat - and the walk stopped there, before it reached the
        // allocation that holds the length.
        if (!visited.add(varKey(v))) return UNKNOWN_BOUND; // cycle guard
        // R424: a value that a LENGTH CALL defines has exactly one
        // answer: the length of the string that call measures.  The
        // name map cannot answer it - the map is keyed by the BASE
        // name, and every call result shares the base name "call", so
        // the map answers with some OTHER call's bound.  That is how
        // the old engine came to "measure" a copy whose size was
        // `strlen(src)`: the bound of a `memset` somewhere else in
        // the function answered for it - right by luck, and wrong as
        // soon as the function holds a second string.
        if (fn != null) {
            TacInstruction def = findAssignDef(fn, v);
            if (def instanceof TacInstruction.Call call
                    && LengthCalls.kindOf(call) != LengthCalls.NONE) {
                return lengthOfCall(call, fn, visited, depth, false);
            }
        }
        // R425: the exact variable first - a bound that was recorded
        // for THIS variable is a bound for this variable.  The
        // base-name map is the fallback: it is what the engine always
        // answered, and it still answers when the exact key is absent.
        Long exact = strlenByVar.get(varKey(v));
        if (exact != null && exact > 0) return exact;
        Long direct = strlenByName.get(v.name());
        if (direct != null && direct > 0) return direct;
        if (fn != null) {
            TacInstruction def = findAssignDef(fn, v);
            // R-NEW-1.1: walk Cast as well as Assign so the
            // bound follows `cast_0 = (char *) call_0` chains.
            if (def instanceof TacInstruction.Assign asg) {
                Long srcBound = strlenBoundOf(asg.source(), fn, visited, depth + 1);
                if (srcBound != UNKNOWN_BOUND) return srcBound;
            } else if (def instanceof TacInstruction.Cast ca) {
                Long srcBound = strlenBoundOf(ca.source(), fn, visited, depth + 1);
                if (srcBound != UNKNOWN_BOUND) return srcBound;
            } else if (def instanceof TacInstruction.Phi ph) {
                // R269: a merged pointer takes its value from one of
                // the incoming edges, so the safe bound is the
                // smallest one the live edges give. Only the live
                // edges count: an arm behind a constant branch
                // condition never runs and carries no value.
                long srcBound = phiBound(ph, fn, visited, depth, false);
                if (srcBound != UNKNOWN_BOUND) return srcBound;
            } else if (def instanceof TacInstruction.BinaryOp bo) {
                // R-NEW-2.1: fold `100 * sizeof(char)` and
                // friends when both sides resolve to a
                // concrete number. This unlocks every
                // Juliet memcpy/strncpy size argument that
                // uses sizeof-as-a-multiplier (the C
                // idiom `memcpy(dst, src, N*sizeof(T))`),
                // which is in basically every CWE-121/122
                // case. The fold is exact: if either side
                // doesn't resolve, we bail (return UNKNOWN).
                Long l = asConstValue(bo.left());
                Long r = asConstValue(bo.right());
                if (l != null && r != null) {
                    try {
                        long folded = switch (bo.op()) {
                            case PLUS  -> Math.addExact(l, r);
                            case MINUS -> Math.subtractExact(l, r);
                            case MULT  -> Math.multiplyExact(l, r);
                            case DIV   -> (r == 0) ? UNKNOWN_BOUND : l / r;
                            case MOD   -> (r == 0) ? UNKNOWN_BOUND : l % r;
                            case SHL   -> (r >= 64) ? UNKNOWN_BOUND : l << r;
                            case SHR   -> (r >= 64) ? UNKNOWN_BOUND : l >>> r;
                            case BITAND -> l & r;
                            case BITOR  -> l | r;
                            case BITXOR -> l ^ r;
                            default   -> UNKNOWN_BOUND;
                        };
                        if (folded > 0) return folded;
                    } catch (ArithmeticException e) {
                        // fall through to UNKNOWN
                    }
                }
                // R430: a LENGTH plus a CONSTANT.  The canonical shape
                // is `strlen(src) + 1` - "the copy carries the
                // terminator" - and the length of the string is a fact
                // this tracker already has; the caller's addition was
                // the only thing missing, so the size of such a copy
                // was UNKNOWN and the overflow was never reported.
                //
                // The constant may sit on either side (`1 + strlen(src)`
                // is the same shape).  A MINUS is NOT folded: the result
                // of a subtraction can UNDERFLOW (a length is a size_t,
                // so `0 - 1` is a huge number), and a bound that is not an
                // upper bound is worse than no bound at all.
                if (bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.PLUS) {
                    Long k = asConstValue(bo.left());
                    TacOperand other = bo.right();
                    if (k == null) {
                        k = asConstValue(bo.right());
                        other = bo.left();
                    }
                    if (k != null && k >= 0) {
                        long len = strlenBoundOf(other, fn, visited, depth + 1);
                        if (len != UNKNOWN_BOUND && len <= Long.MAX_VALUE - k) {
                            long sum = len + k;
                            if (sum > 0) return sum;
                        }
                    }
                }
            } else if (def instanceof TacInstruction.Call call) {
                // R424: the value of a `strlen(x)` call IS the length
                // of x, so the walk can follow it to the string it
                // measures.  This is what makes the size of a copy
                // written as `strlen(src)` known.
                long len = lengthOfCall(call, fn, visited, depth, false);
                if (len != UNKNOWN_BOUND) return len;
            }
        }
        // R428: the value is a FILE-SCOPE variable.  Its content was
        // filled in another function, so the length is a fact about the
        // program and not about this function - and this is where that
        // fact comes from.  It is asked LAST: a definition inside this
        // function is a closer statement than the program's.
        if (globalLengths != null && fn != null) {
            long global = globalLengths.boundOf(fn, v, false);
            if (global != UNKNOWN_BOUND) return global;
        }
        return UNKNOWN_BOUND;
    }

    private long wcslenBoundOf(TacOperand op, TacFunction fn,
                                java.util.Set<String> visited, int depth) {
        if (depth > MAX_WALK_DEPTH) return UNKNOWN_BOUND;
        if (!(op instanceof TacOperand.TacVar v)) return UNKNOWN_BOUND;
        // R425: the cycle guard counts the VERSIONED identity - see the
        // note in the narrow walk above.
        if (!visited.add(varKey(v))) return UNKNOWN_BOUND;
        // R424: the same for the wide length - see the note in the
        // narrow walk above.
        if (fn != null) {
            TacInstruction def = findAssignDef(fn, v);
            if (def instanceof TacInstruction.Call call
                    && LengthCalls.kindOf(call) != LengthCalls.NONE) {
                return lengthOfCall(call, fn, visited, depth, true);
            }
        }
        // R425: the exact variable first - see the note in the narrow
        // walk above.
        Long exact = wcslenByVar.get(varKey(v));
        if (exact != null && exact > 0) return exact;
        Long direct = wcslenByName.get(v.name());
        if (direct != null && direct > 0) return direct;
        if (fn != null) {
            TacInstruction def = findAssignDef(fn, v);
            if (def instanceof TacInstruction.Assign asg) {
                Long srcBound = wcslenBoundOf(asg.source(), fn, visited, depth + 1);
                if (srcBound != UNKNOWN_BOUND) return srcBound;
            } else if (def instanceof TacInstruction.Cast ca) {
                Long srcBound = wcslenBoundOf(ca.source(), fn, visited, depth + 1);
                if (srcBound != UNKNOWN_BOUND) return srcBound;
            } else if (def instanceof TacInstruction.Phi ph) {
                // R269: see the strlen walk above.
                long srcBound = phiBound(ph, fn, visited, depth, true);
                if (srcBound != UNKNOWN_BOUND) return srcBound;
            } else if (def instanceof TacInstruction.BinaryOp bo) {
                Long l = asConstValue(bo.left());
                Long r = asConstValue(bo.right());
                if (l != null && r != null) {
                    try {
                        long folded = switch (bo.op()) {
                            case PLUS  -> Math.addExact(l, r);
                            case MINUS -> Math.subtractExact(l, r);
                            case MULT  -> Math.multiplyExact(l, r);
                            case DIV   -> (r == 0) ? UNKNOWN_BOUND : l / r;
                            case MOD   -> (r == 0) ? UNKNOWN_BOUND : l % r;
                            case SHL   -> (r >= 64) ? UNKNOWN_BOUND : l << r;
                            case SHR   -> (r >= 64) ? UNKNOWN_BOUND : l >>> r;
                            case BITAND -> l & r;
                            case BITOR  -> l | r;
                            case BITXOR -> l ^ r;
                            default   -> UNKNOWN_BOUND;
                        };
                        if (folded > 0) return folded;
                    } catch (ArithmeticException e) {
                        // fall through
                    }
                }
                // R430: a LENGTH plus a CONSTANT.  The canonical shape
                // is `strlen(src) + 1` - "the copy carries the
                // terminator" - and the length of the string is a fact
                // this tracker already has; the caller's addition was
                // the only thing missing, so the size of such a copy
                // was UNKNOWN and the overflow was never reported.
                //
                // The constant may sit on either side (`1 + strlen(src)`
                // is the same shape).  A MINUS is NOT folded: the result
                // of a subtraction can UNDERFLOW (a length is a size_t,
                // so `0 - 1` is a huge number), and a bound that is not an
                // upper bound is worse than no bound at all.
                if (bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.PLUS) {
                    Long k = asConstValue(bo.left());
                    TacOperand other = bo.right();
                    if (k == null) {
                        k = asConstValue(bo.right());
                        other = bo.left();
                    }
                    if (k != null && k >= 0) {
                        long len = wcslenBoundOf(other, fn, visited, depth + 1);
                        if (len != UNKNOWN_BOUND && len <= Long.MAX_VALUE - k) {
                            long sum = len + k;
                            if (sum > 0) return sum;
                        }
                    }
                }
            } else if (def instanceof TacInstruction.Call call) {
                // R424: the same for the wide length: the value of a
                // `wcslen(x)` call is the length of the wide string x.
                long len = lengthOfCall(call, fn, visited, depth, true);
                if (len != UNKNOWN_BOUND) return len;
            }
        }
        // R428: the same for the wide length - see the note in the
        // narrow walk above.
        if (globalLengths != null && fn != null) {
            long global = globalLengths.boundOf(fn, v, true);
            if (global != UNKNOWN_BOUND) return global;
        }
        return UNKNOWN_BOUND;
    }

    /** Conservative ceiling for the size of a memcpy that uses
     *  {@code strlen(op) * elem} as the byte count. We take the min of
     *  the {@code strlen} bound and the alloca / malloc size from the
     *  {@code BufferSizeResolver}. */
    long upperBoundForMemcpy(TacOperand op, long fallbackAllocaSize) {
        long strlen = strlenBoundOf(op);
        long wcslen = wcslenBoundOf(op);
        long best = Math.min(strlen, wcslen);
        if (best == UNKNOWN_BOUND) {
            return fallbackAllocaSize;
        }
        // Cap by the underlying buffer size so we never
        // claim a strlen is larger than the storage can
        // possibly hold.
        return Math.min(best, fallbackAllocaSize);
    }


    /**
     * R424: the length a call returns, when the call is a LENGTH call.
     *
     * <p>{@code strlen(x)} returns the length of {@code x} and
     * {@code wcslen(x)} the length of the wide string {@code x}.  The
     * value of such a call IS a length, so the walk can follow it to
     * the string it measures - and the size of a copy that is written
     * as {@code strlen(src)} becomes known.</p>
     *
     * <p>Only the two length calls count.  {@code strnlen(x, n)} returns
     * the length of {@code x} CAPPED at {@code n}, which is a second
     * fact, and the formatted calls return something else again.</p>
     *
     * <p>WHICH call is a length call, and which string it measures, is
     * read by {@link LengthCalls} - the one reader of that shape.</p>
     *
     * @param call    the call
     * @param fn      the function the call is in
     * @param visited the names the walk has already seen
     * @param depth   how deep the walk is
     * @param wide    true for the wide length, false for the narrow one
     * @return the bound, or {@link #UNKNOWN_BOUND} when the call is not
     *         a length call
     */
    private long lengthOfCall(TacInstruction.Call call, TacFunction fn,
                              java.util.Set<String> visited, int depth,
                              boolean wide) {
        TacOperand arg = LengthCalls.measuredString(call, wide);
        if (arg == null) return UNKNOWN_BOUND;
        return wide ? wcslenBoundOf(arg, fn, visited, depth + 1)
                    : strlenBoundOf(arg, fn, visited, depth + 1);
    }
    // ------------------------ folding pass ------------------------

    private void foldInstruction(TacInstruction ins, TacFunction fn) {
        // Stack array Alloca: `target = alloca T[N], name` --
        // the buffer can hold at most N-1 chars (the last byte
        // is reserved for the NUL terminator in any well-formed
        // C string). R41.2 fix: the previous version recorded
        // N as the strlen bound, which over-approximated by one
        // and caused Juliet CWE-121/122/193's
        // `char source[10+1] = "AAAAAAAAAA"` to report
        // strlenBound(source) = 11, then 11 >= 10 (dataBadBuffer)
        // fired a false positive on the goodG2B variant
        // (dataGoodBuffer[11], where 11 < 11 would be a
        // self-equality match -- but 11 was wrong). Recording
        // N-1 instead of N correctly yields strlenBound = 10
        // for source[11] and lets the OOB checker's
        // `10 < 11` rule suppress the goodG2B FP. Naked
        // non-string buffers (raw byte arrays) are not affected
        // because the Alloca fold only triggers for
        // `isCharLikeType` / `isWideType`.
        if (ins instanceof TacInstruction.Alloca al
                && al.allocatedType() instanceof TacType.Array arr
                && arr.length() > 1   // need at least 2 slots for a NUL-terminated string
                // R424: a WIDE array is a string buffer too.  The
                // fold already recorded it with the width of its
                // element, but the condition let only the narrow
                // arrays through - so the wide table never learned a
                // wide array's capacity, and a wide copy whose
                // source is filled in another file stayed silent
                // while the narrow one was measured.
                && (isCharLikeType(arr.element()) || isWideType(arr.element()))) {
            // N-1 chars (the last slot is the NUL).
            long maxStrlen = arr.length() - 1L;
            recordNarrow(al.target(), maxStrlen, isWideType(arr.element()));
            return;
        }
        // R426: the CAST is where the element size of an ALLOCATED buffer
        // becomes known.  `wchar_t *data = (wchar_t *)alloca(400);` -
        // the allocation hands out 400 BYTES, and the length of the wide
        // string in that buffer is measured in ELEMENTS: 400 / 4 = 100.
        // Without this the wide table never learned the capacity of a wide
        // allocated buffer, so every copy whose size was the length of
        // such a buffer stayed silent - while the narrow twin of the same
        // program was measured, because its byte count IS its character
        // count.
        if (ins instanceof TacInstruction.Cast ca) {
            recordAllocatedCapacity(ca, fn);
            return;
        }
        if (!(ins instanceof TacInstruction.Call call)) {
            // R41.2: pick up the strlen of a string-literal
            // Assign so the bound follows the actual source
            // data, not the buffer size. The Alloca fold above
            // records a conservative `N-1` upper bound on the
            // buffer; the Assign fold below narrows it to the
            // literal's character count when the source is a
            // string literal TacConst. Example
            //   `char source[10+1] = "AAAAAAAAAA";`
            //   -> Assign: source_0 = "AAAAAAAAAA"
            //   -> recordNarrow(source_0, 10)
            // The follow-up OOB check then computes
            // `strlenBound(source) = min(10, 10) = 10`, which is
            // the actual string length (and the safe upper
            // bound for the dest bound = 10 in the bad case =
            // fires as TP; dest bound = 11 in the goodG2B case
            // = 10 < 11 = suppressed). Without the literal
            // fold, the bad case still fires correctly (10 >=
            // 10) but the OOB check is fragile against
            // declarations where the buffer size exceeds the
            // literal length by 1.
            if (ins instanceof TacInstruction.Assign asg
                    && asg.target() instanceof TacOperand.TacVar dst
                    && asg.source() instanceof TacOperand.TacConst cn
                    && cn.value() instanceof String lit) {
                // R433: the VALUE of a string literal is its SOURCE
                // TEXT, not its content: for a wide literal the whole
                // spelling ("L\"...\""), for a narrow one the body with
                // its escapes undecoded ("A\nB" is four characters of
                // text and three characters of string).  The length of
                // the value is therefore the length of the TEXT.
                //
                // The TYPE of a string literal is the ARRAY of its
                // characters, and the array's length is the DECODED
                // length plus the terminator - so the type says how long
                // the string is, and its element says how WIDE it is.
                // The length belongs in the table of that width: a wide
                // string's length is counted in wide characters, and
                // putting it in the narrow table answered a question
                // nobody asked while leaving the wide table with the
                // element count of the ARRAY instead.
                //
                // A type that does not say (a pointer, an unknown) falls
                // back to the old reading of the value.
                long litLen = -1L;
                boolean wide = false;
                if (cn.type() instanceof TacType.Array arr
                        && arr.length() > 0) {
                    // The terminator is not a character of the string.
                    litLen = arr.length() - 1L;
                    wide = isWideType(arr.element());
                }
                if (litLen < 0) {
                    litLen = lit.length();
                }
                if (litLen > 0) {
                    recordNarrow(dst, litLen, wide);
                }
            }
            return;
        }
        String callee = calleeName(call);
        if (callee == null) return;
        // dest = ALLOCA(n)  -- the call result is a buffer of n
        // bytes. Subsequent Cast/Assign chain inherits the
        // bound via the Assign walk in strlenBoundOf. The
        // size argument may be a literal (e.g.
        // `100*sizeof(char)` lowered to a constant 400) or a
        // symbolic value; we only record when it folds.
        if ("alloca".equals(callee) || "ALLOCA".equals(callee)) {
            if (call.target() instanceof TacOperand.TacVar dst
                    && call.arguments().size() >= 1) {
                Long n = asConstValue(call.arguments().get(0));
                if (n != null && n > 0) {
                    recordNarrow(dst, n, false);
                    // R426: keep the BYTE count as well.  For a narrow
                    // buffer the byte count IS the character count, so
                    // the narrow table already has the answer; for a
                    // WIDE buffer it does not, and the cast is what
                    // says how big one element is.
                    allocBytesByVar.put(varKey(dst), n);
                }
            }
            return;
        }
        // dest = memset(dest, c, n) -> strlen(dest) <= n
        if (isMemset(callee) && call.target() instanceof TacOperand.TacVar dst
                && call.arguments().size() >= 3) {
            Long n = asConstValue(call.arguments().get(2));
            if (n != null) {
                recordNarrow(dst, n, false);
                // R-NEW-1.1: also record on the first argument
                // (the destination pointer the caller passed
                // in) because that's the name downstream code
                // actually looks up via Assign chains. The
                // memset Call's return-value var is rarely the
                // same SSA var as the source pointer (the TAC
                // builder preserves both, e.g.
                // `call_2 = memset_0(data_1, 'A', 99)` and the
                // subsequent strcpy uses `data_1`, not
                // `call_2`). Without this, the per-call
                // tracking missed every real-world CWE-806
                // pattern that the OOB checker has to reason
                // about.
                if (call.arguments().get(0) instanceof TacOperand.TacVar dstPtr) {
                    recordNarrow(dstPtr, n, false);
                }
                // R424: a WIDE memset fills a WIDE buffer, and its
                // count is the count of ELEMENTS - the same number
                // the wide length is measured in.  The wide table
                // never learned the fact, so the size of a wide copy
                // written as `wcslen(src)` stayed unknown and the
                // wide CWE-806 family was silent.  The narrow entry
                // stays: the narrow walk is asked about wide buffers
                // too, and that answer has always been there.
                if (isWideMemset(callee)) {
                    recordNarrow(dst, n, true);
                    if (call.arguments().get(0) instanceof TacOperand.TacVar dstPtr) {
                        recordNarrow(dstPtr, n, true);
                    }
                }
            }
            return;
        }
        // dest = fgets(dest, n, fp) -> strlen(dest) <= n-1
        if (isFgets(callee) && call.target() instanceof TacOperand.TacVar dst
                && call.arguments().size() >= 2) {
            Long n = asConstValue(call.arguments().get(1));
            if (n != null && n > 0) {
                recordNarrow(dst, n - 1, false);
                // R424: the same for the wide read - `fgetws` fills a
                // wide buffer, so its count bounds the wide length.
                if (isWideFgets(callee)) {
                    recordNarrow(dst, n - 1, true);
                }
            }
            return;
        }
        // dest = strncpy(dest, src, n) / strncat / memcpy ->
        // strlen(dest) <= n
        if (isStrncpy(callee) && call.target() instanceof TacOperand.TacVar dst
                && call.arguments().size() >= 3) {
            Long n = asConstValue(call.arguments().get(2));
            if (n != null) {
                recordNarrow(dst, n, false);
            }
            return;
        }
        // dest = wcsncpy / wmemcpy -> wcslen(dest) <= n
        if (isWideStrncpy(callee) && call.target() instanceof TacOperand.TacVar dst
                && call.arguments().size() >= 3) {
            Long n = asConstValue(call.arguments().get(2));
            if (n != null) {
                recordNarrow(dst, n, true);
            }
            return;
        }
        // dest = strcpy / strcat -> strlen(dest) depends on
        // strlen(src). The single-hop Assign walk in
        // strlenBoundOf resolves the dependency.
        if (isStrcpy(callee) && call.target() instanceof TacOperand.TacVar dst
                && call.arguments().size() >= 2) {
            // Sentinel 0 = "go look at the Assign chain".
            if (!strlenByName.containsKey(dst.name())) {
                strlenByName.put(dst.name(), 0L);
            }
        }
        // dest = wcscpy / wcscat -> wcslen(dest) depends on
        // wcslen(src).
        if (isWcscpy(callee) && call.target() instanceof TacOperand.TacVar dst
                && call.arguments().size() >= 2) {
            if (!wcslenByName.containsKey(dst.name())) {
                wcslenByName.put(dst.name(), 0L);
            }
        }
    }

    private void recordNarrow(TacOperand.TacVar dst, long n, boolean wide) {
        if (n < 0) return;
        Map<String, Long> map = wide ? wcslenByName : strlenByName;
        Long current = map.get(dst.name());
        if (current == null || n < current) {
            map.put(dst.name(), n);
        }
        // R425: the same bound, under the VERSIONED identity of the
        // variable.  This is the entry the lookup asks first, and it is
        // the entry that keeps two variables of the same base name
        // apart.
        Map<String, Long> byVar = wide ? wcslenByVar : strlenByVar;
        String key = varKey(dst);
        Long currentVar = byVar.get(key);
        if (currentVar == null || n < currentVar) {
            byVar.put(key, n);
        }
    }

    /**
     * R426: the element count of an ALLOCATED buffer, when the cast tells
     * the engine how big one element is.
     *
     * <p>The allocation says BYTES, a wide length is measured in
     * ELEMENTS, and the cast is the only place that knows the element
     * size - so the element count is computed here and recorded in the
     * wide table.  That is the same table the wide {@code wmemset}
     * counts go into, because it is the same question: "how many wide
     * characters can this buffer hold".</p>
     *
     * <p>Only the VERSIONED identity gets the fact.  The base name of a
     * cast is not an identity (R425): two casts of one function share
     * it, and a shared bound is the tightest of the two - which would
     * measure one buffer with the other's size.</p>
     *
     * @param ca the cast
     * @param fn the function the cast is in
     */
    private void recordAllocatedCapacity(TacInstruction.Cast ca, TacFunction fn) {
        TacType target = ca.targetType();
        if (!(target instanceof TacType.Pointer)) return;
        TacType.Pointer pt = (TacType.Pointer) target;
        TacType pointee = pt.pointee();
        if (pointee == null || !isWideType(pointee)) return;
        int esz = ElementSizes.elementByteSize(target);
        if (esz <= 1) return;
        Long bytes = allocBytesOf(ca.source(), fn, new java.util.HashSet<>(), 0);
        if (bytes == null || bytes <= 0) return;
        long elements = bytes / esz;
        if (elements <= 0) return;
        if (ca.target() instanceof TacOperand.TacVar dst) {
            String key = varKey(dst);
            Long current = wcslenByVar.get(key);
            if (current == null || elements < current) {
                wcslenByVar.put(key, elements);
            }
        }
    }

    /**
     * R426: the byte count of the allocation a value comes from.
     *
     * <p>The walk follows the definition chain - an assignment or a cast
     * between the value and the allocation - because the cast is not
     * always applied to the allocation's result directly
     * ({@code void *p = alloca(n); wchar_t *q = (wchar_t *)p;}).</p>
     *
     * @param op      the value
     * @param fn      the function the value lives in
     * @param visited the variables the walk has already seen
     * @param depth   how deep the walk is
     * @return the byte count, or null when the value is not allocated
     */
    private Long allocBytesOf(TacOperand op, TacFunction fn,
                              java.util.Set<String> visited, int depth) {
        if (depth > MAX_WALK_DEPTH) return null;
        if (!(op instanceof TacOperand.TacVar v)) return null;
        if (!visited.add(varKey(v))) return null;
        Long known = allocBytesByVar.get(varKey(v));
        if (known != null) return known;
        if (fn == null) return null;
        TacInstruction def = findAssignDef(fn, v);
        if (def instanceof TacInstruction.Call call && isAllocaCall(call)) {
            if (call.arguments().isEmpty()) return null;
            Long n = asConstValue(call.arguments().get(0));
            if (n == null || n <= 0) return null;
            allocBytesByVar.put(varKey(v), n);
            return n;
        }
        if (def instanceof TacInstruction.Assign asg) {
            return allocBytesOf(asg.source(), fn, visited, depth + 1);
        }
        if (def instanceof TacInstruction.Cast ca) {
            return allocBytesOf(ca.source(), fn, visited, depth + 1);
        }
        return null;
    }

    /** R426: is this call an ALLOCATION on the stack? */
    private static boolean isAllocaCall(TacInstruction.Call call) {
        String name = calleeName(call);
        return "alloca".equals(name) || "ALLOCA".equals(name);
    }

    /**
     * R425: the identity of a variable inside one function - the BASE
     * name plus the SSA version.
     *
     * <p>The base name alone is not an identity: two different locals
     * of the same function can carry it, and every call result shares
     * the base name {@code call}.  The version is what tells them
     * apart, so the key is the name and the version - and NOT
     * {@code TacVar.toString()}, which adds the global version that
     * only the cross-TU numbering puts on some of the variables.</p>
     *
     * @param v the variable
     * @return the key
     */
    private static String varKey(TacOperand.TacVar v) {
        return v.name() + "_" + v.version();
    }

    private static String calleeName(TacInstruction.Call call) {
        TacOperand callee = call.function();
        if (callee instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) {
            return stripSsaSuffix(s);
        }
        if (callee instanceof TacOperand.TacVar tv) {
            return stripSsaSuffix(tv.name());
        }
        return null;
    }

    private static String stripSsaSuffix(String name) {
        int idx = name.lastIndexOf('_');
        if (idx > 0) {
            String tail = name.substring(idx + 1);
            if (!tail.isEmpty()
                    && tail.chars().allMatch(Character::isDigit)) {
                return name.substring(0, idx);
            }
        }
        return name;
    }

    private static boolean isMemset(String s) {
        return "memset".equals(s) || "wmemset".equals(s);
    }

    /** R424: the WIDE memset - it fills a wide buffer. */
    private static boolean isWideMemset(String s) {
        return "wmemset".equals(s);
    }

    /** R424: the WIDE read - `fgetws` fills a wide buffer. */
    private static boolean isWideFgets(String s) {
        return "fgetws".equals(s);
    }

    private static boolean isFgets(String s) {
        return "fgets".equals(s) || "fgetws".equals(s)
                || "gets".equals(s); // unsafe gets, but same shape
    }

    private static boolean isStrncpy(String s) {
        return "strncpy".equals(s) || "strncat".equals(s)
                || "memcpy".equals(s) || "memmove".equals(s);
    }

    private static boolean isWideStrncpy(String s) {
        return "wcsncpy".equals(s) || "wcsncat".equals(s)
                || "wmemcpy".equals(s) || "wmemmove".equals(s);
    }

    private static boolean isStrcpy(String s) {
        return "strcpy".equals(s) || "strcat".equals(s);
    }

    private static boolean isWcscpy(String s) {
        return "wcscpy".equals(s) || "wcscat".equals(s);
    }

    /** True for character-shaped types (char, unsigned char, signed
     *  char, char8_t) whose sizeBytes is 1. The Alloca fold uses
     *  this to decide whether a stack-allocated array is a
     *  string-shaped buffer worth tracking. */
    private static boolean isCharLikeType(TacType t) {
        if (t instanceof TacType.Primitive p) {
            String tag = p.tag();
            return "char".equals(tag) || "uchar".equals(tag)
                    || "schar".equals(tag) || "char8".equals(tag);
        }
        return false;
    }

    /** True for wide-character types (wchar_t, char16_t, char32_t)
     *  whose sizeBytes is 2 or 4. */
    private static boolean isWideType(TacType t) {
        if (t instanceof TacType.Primitive p) {
            String tag = p.tag();
            return "wchar".equals(tag) || "char16".equals(tag)
                    || "char32".equals(tag);
        }
        return false;
    }

    /**
     * Resolve a numeric constant from a TacOperand. The size argument
     * of memset / fgets / strncpy is usually a literal (e.g.
     * {@code 100-1}, {@code strlen(src)}), so constant-folded forms
     * like {@code 99} (the result of {@code 100-1} lowered by the TAC
     * builder) are the common shape. Returns null for symbolic
     * operands.
     */
    private Long asConstValue(TacOperand op) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Number n) return n.longValue();
            if (v instanceof Character ch) return (long) ch;
            return null;
        }
        // R-NEW-1.5: walk one hop through BinaryOp so
        //   `100-1`, `100*4`, `50+1`, `5<<3` and the like
        // fold to their constant value. The TAC builder
        // preserves these as BinaryOp(+, -, *, <<, >>, &, |)
        // instructions because the v1 constant folder
        // doesn't run on integer-typed operands. The fold
        // is exact: only fold when both operands resolve to
        // a number; bail otherwise. This unlocks the
        // ALLOCA(100*4) / memset(data, 'A', 100-1) family
        // that the OOB checker has to reason about for
        // every CWE-121/122/806 case.
        if (op instanceof TacOperand.TacVar v) {
            TacInstruction def = findAssignDef(ownerFn, v);
            if (def instanceof TacInstruction.BinaryOp bo) {
                Long l = asConstValue(bo.left());
                Long r = asConstValue(bo.right());
                if (l == null || r == null) return null;
                try {
                    return switch (bo.op()) {
                        case PLUS  -> Math.addExact(l, r);
                        case MINUS -> Math.subtractExact(l, r);
                        case MULT  -> Math.multiplyExact(l, r);
                        case DIV   -> (r == 0) ? null : l / r;
                        case MOD   -> (r == 0) ? null : l % r;
                        case SHL   -> (r >= 64) ? null : l << r;
                        case SHR   -> (r >= 64) ? null : l >>> r;
                        case BITAND -> l & r;
                        case BITOR  -> l | r;
                        case BITXOR -> l ^ r;
                        default   -> null;
                    };
                } catch (ArithmeticException e) {
                    return null;
                }
            }
            if (def instanceof TacInstruction.Cast ca) {
                // `cast_0 = (T) K` -- recurse to the source so a
                // (size_t)(100*4) cast still folds.
                return asConstValue(ca.source());
            }
        }
        return null;
    }

    /**
     * R269: the bound of a <em>merged</em> pointer.
     *
     * <p>The merged value comes from one of the incoming edges, so the
     * safe bound is the smallest one the live edges give. Only the live
     * edges count: an arm behind a constant branch condition never runs
     * and carries no value. When one live edge has no known bound the
     * merged bound is unknown as well &mdash; the merged pointer could
     * be an unbounded string.</p>
     *
     * <p>The incoming edges are other SSA versions of the same source
     * variable, so the name-based cycle guard has to be relaxed for
     * them; the depth limit keeps the walk finite.</p>
     */
    private long phiBound(TacInstruction.Phi ph, TacFunction fn,
                          java.util.Set<String> visited, int depth, boolean wide) {
        java.util.List<TacInstruction.Phi.Incoming> live =
                liveness == null ? ph.incoming() : liveness.liveIncoming(ph);
        if (live.isEmpty()) return UNKNOWN_BOUND;
        java.util.Set<String> sub = new java.util.HashSet<>(visited);
        TacOperand.TacVar target = ph.target() instanceof TacOperand.TacVar tv ? tv : null;
        if (target != null) sub.remove(target.name());
        long best = UNKNOWN_BOUND;
        boolean any = false;
        for (TacInstruction.Phi.Incoming inc : live) {
            long b = wide
                    ? wcslenBoundOf(inc.source(), fn, new java.util.HashSet<>(sub), depth + 1)
                    : strlenBoundOf(inc.source(), fn, new java.util.HashSet<>(sub), depth + 1);
            if (b == UNKNOWN_BOUND) return UNKNOWN_BOUND;
            if (!any || b < best) best = b;
            any = true;
        }
        return any ? best : UNKNOWN_BOUND;
    }

    private TacInstruction findAssignDef(TacFunction fn,
                                           TacOperand.TacVar v) {
        if (fn == null || v == null) return null;
        // R-NEW-1.1 / 1.5: also follow Cast and BinaryOp
        // instructions. The TAC builder emits
        // `cast_0 = (T) call_0` for the typical
        // `char * p = (char *)ALLOCA(N);` lowering, and
        // `binop_N = K1 OP K2` for the constant-folder
        // bypasses that show up in memset/strncpy/memcpy
        // size arguments (`100-1`, `100*4`, etc.). Without
        // recognising these as defs, the strlen-bound walk
        // dead-ends and reports UNKNOWN even though the
        // underlying value is fully resolved in the same
        // function.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign asg
                        && asg.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()) {
                    return asg;
                }
                if (ins instanceof TacInstruction.Cast ca
                        && ca.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()) {
                    return ca;
                }
                if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()) {
                    return bo;
                }
                // R269: a merge Phi defines its target like any other
                // instruction. Without this the bound walk dead-ends at
                // the merge and reports UNKNOWN, which turns the
                // Juliet goodG2B variants (whose source pointer is
                // assigned in one arm of an if/else) into false
                // positives.
                if (ins instanceof TacInstruction.Phi ph
                        && ph.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()) {
                    return ph;
                }
                // R424: a CALL can define a value too.  The walk used
                // to stop here, so every value a call produced never
                // took part in it - and the size of a copy written as
                // `strlen(src)` stayed unknown.
                if (ins instanceof TacInstruction.Call call
                        && call.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()) {
                    return call;
                }
            }
        }
        return null;
    }
}
