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

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.cg.CallSite;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.TUCatalogEntry;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.dfa.analyze.CalleeTargets;
import io.github.maijunsec.fathom.dfa.analyze.CfgLiveness;
import io.github.maijunsec.fathom.dfa.analyze.CommonKinds;
import io.github.maijunsec.fathom.dfa.analyze.ConstantReturnValues;
import io.github.maijunsec.fathom.dfa.analyze.GuardedRelease;
import io.github.maijunsec.fathom.dfa.analyze.SafeVarAnalysis;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.dfa.analyze.pointer.LostAllocations;
import io.github.maijunsec.fathom.dfa.analyze.pointer.LostAllocations.LostAllocation;
import io.github.maijunsec.fathom.dfa.analyze.pointer.MemoryOps;
import io.github.maijunsec.fathom.reporter.format.Severity;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * CWE-401 (memory leak) and CWE-404 (improper resource shutdown / release).
 *
 * <h3>Strategy (v1)</h3>
 *
 * <ol>
 *   <li>{@link #initFunction}: walk every instruction and collect
 *       (a) every {@link TacInstruction.Alloca} (C-style stack
 *       alloca, lowercase a), (b) every {@link TacInstruction.Alloc}
 *       (C++ {@code new}/{@code new[]} heap alloc, uppercase A),
 *       (c) every {@link TacInstruction.Call} whose target is an
 *       allocation entry point
 *       ({@link SinkFamilyRegistry#defaults()} "alloc" family),
 *       (d) every {@link TacInstruction.Free} / {@code delete}
 *       (acting on a TacVar), and (e) every
 *       {@link TacInstruction.Return} value (these are not leaks —
 *       the alloc is returned to the caller).</li>
 *   <li>{@link #checkFunction}: any alloc that is not freed on at
 *       least one path to function exit AND is not in the returned
 *       set is reported as {@code MEMORY_LEAK}.</li>
 *   <li>Inter-procedural propagation: any callee that takes a
 *       parameter and frees it consumes the corresponding caller
 *       allocation (the "free-on-arg" pattern).</li>
 * </ol>
 *
 * <h3>False-positive control</h3>
 *
 * <ul>
 *   <li>Returned allocs (CWE-401 good() function bodies typically
 *       {@code return p;}) are excluded via
 *       {@link #collectReturnedAddrs}.</li>
 *   <li>Global allocs (assignments to global variables) are
 *       excluded; the engine only sees per-function allocation
 *       lifetimes.</li>
 *   <li>Callees that free a parameter are summarised, so
 *       {@code p = malloc(...); func(p);} is not reported as a
 *       leak when {@code func} calls {@code free(p)}.</li>
 * </ul>
 *
 * <h3>R68 — resource.alloc / resource.free families</h3>
 *
 * <p>R68 adds the file / handle / socket allocators (open, fopen,
 * CreateFile, socket, ...) and their corresponding closers (fclose,
 * CloseHandle, closesocket, ...) to the v1 "any free matches any
 * alloc" model. This turns the Cwe404 "no free observed" cases
 * into TPs but suppresses the "wrong free" cases (fopen +
 * CloseHandle is treated as a valid pair). R68 lifts Cwe404's
 * P/R from 53.4% / 8.6% to 74.1% / 58.6% (TP 40 → 272, +232).</p>
 *
 * <h3>R69 — per-family alloc / free precision</h3>
 *
 * <p>R69 refines the v1 model with a per-allocation family tag.
 * Each alloc is now tagged with one of
 * {@code heap / file / handle / socket / none}, derived from the
 * underlying alloc call's family. Each free-family call is
 * tagged similarly. The check in {@link #checkFunction} then:</p>
 *
 * <ul>
 *   <li>Suppresses the report when the alloc is closed by a
 *       matching-family free (file ↔ file, heap ↔ heap,
 *       handle ↔ handle, socket ↔ socket);</li>
 *   <li>Reports a {@code MEMORY_LEAK} finding with a "wrong-free"
 *       message when the alloc is closed by a different-family
 *       free (file + CloseHandle, handle + fclose, etc.);</li>
 *   <li>Reports a {@code MEMORY_LEAK} finding with a "no-free"
 *       message (CWE-401) when no free is observed.</li>
 * </ul>
 *
 * <p>The R44 free-on-param summary is extended to track the set
 * of free families used by each callee, so the caller is not
 * reported when it passes an alloc to a callee that closes it
 * with a matching free family. The matching family is correctly
 * recognised as "freed".</p>
 *
 * <h3>R342 - the file family has two kinds</h3>
 *
 * <p>A file resource is not one thing.  A POSIX <em>descriptor</em>
 * (an {@code int}) comes from {@code open()} and goes back through
 * {@code close()}; a C <em>stream</em> (a {@code FILE*}) comes from
 * {@code fopen()} and goes back through {@code fclose()}.  Handing
 * one kind to the other's closer is undefined behaviour, and the
 * Juliet CWE-404 {@code open_fclose} / {@code fopen_w32_close} /
 * {@code freopen_w32_close} families are exactly that shape.
 *
 * <p>Until R342 both kinds carried the family {@code file}, so the
 * mismatched closer looked like a matching one and the whole shape
 * was silent.  The kinds are now {@code file.fd} and
 * {@code file.stream}, and the reader asks the finer families
 * first.</p>
 */
public final class MemoryLeakChecker extends DfaChecker {

    private final FactKind allocKind = CommonKinds.ALLOC;
    private final FactKind noFreeKind = CommonKinds.NO_FREE;

    /**
     * Family tag for an allocation or free. R69 tracks the
     * family per var so the check can distinguish "right
     * free" (matching family, no report) from "wrong free"
     * (mismatched family, Cwe404) and "no free" (Cwe401).
     * The string values are the family names in
     * {@code sink-families.properties}: {@code heap}, {@code
     * file}, {@code handle}, {@code socket}, or the empty
     * string for "no family" (e.g. a stack alloca).
     */
    public static final String FAMILY_HEAP = "heap";
    public static final String FAMILY_FILE = "file";
    public static final String FAMILY_HANDLE = "handle";
    public static final String FAMILY_SOCKET = "socket";
    /** R342: the file family carries TWO kinds, and they are closed
     *  by DIFFERENT functions.  A POSIX descriptor (an {@code int})
     *  comes from {@code open()} and goes back through
     *  {@code close()}; a C stream (a {@code FILE*}) comes from
     *  {@code fopen()} and goes back through {@code fclose()}.
     *  Handing a descriptor to {@code fclose()} - or a stream to
     *  {@code close()} - is undefined behaviour, and the Juliet
     *  CWE-404 {@code open_fclose} / {@code fopen_w32_close} /
     *  {@code freopen_w32_close} families are exactly that shape.
     *  Before R342 both kinds were one family, so a mismatched
     *  closer looked like a matching one and the whole shape was
     *  silent. */
    public static final String FAMILY_FILE_FD = "file.fd";
    public static final String FAMILY_FILE_STREAM = "file.stream";
    /** R119-1: pthread_mutex / pthread_rwlock / critical
     *  section family. The matching free is a
     *  {@code pthread_mutex_unlock} /
     *  {@code pthread_rwlock_unlock} /
     *  {@code LeaveCriticalSection} call. Before R119-1
     *  these allocs were registered with the checker
     *  (so the un-freed mutex was flagged as a leak) but
     *  the matching unlock was silently ignored because
     *  {@link #freeFamilyForCall} only consulted the
     *  four hard-coded families (heap / file / handle /
     *  socket). R119-1 extends the free detection to also
     *  consult the {@code resource.free} set, so a
     *  {@code pthread_mutex_lock} / {@code pthread_mutex_unlock}
     *  pair is correctly recognised as a "matched" pair
     *  and the leak is suppressed. */
    public static final String FAMILY_RESOURCE = "resource";
    public static final String FAMILY_NONE = "";

    /** Per-allocation metadata: the source instruction and the
     *  family tag of the alloc call. R69 uses the family to
     *  decide whether a free on the same var is "right" (no
     *  report), "wrong" (Cwe404 report), or whether no free
     *  is observed (Cwe401 report). R73 adds the
     *  {@code selfRealloc} flag: when the alloc var is the
     *  source of a same-named realloc call (e.g.
     *  {@code x = realloc(x, ...)}), the previous allocation
     *  may be lost if realloc returns NULL. Such an alloc
     *  must be reported as Cwe401 even if the new var has a
     *  matching free, because the original pointer has
     *  been overwritten. */
    private record AllocInfo(TacInstruction ins, String family, boolean selfRealloc) {
        AllocInfo(TacInstruction ins, String family) { this(ins, family, false); }
    }

    /**
     * R386: a free of a variable - the family it used and the
     * instruction it happened at.
     *
     * <p>The instruction is part of the fact because the leak question
     * is about PATHS: a free that happens on one path only leaves the
     * block alive on the others, and the path is what says where the
     * free happened.</p>
     *
     * <p>The class has IDENTITY equality on purpose: the instructions
     * are records, so two equal instructions are two different frees,
     * and a set that merged them would lose one of the two blocks.</p>
     */
    private static final class FreeSite {
        private final String family;
        private final TacInstruction at;
        /** R386: the base name of the value this site releases.  The
         *  release is "under a test of the value" when a branch on
         *  that value decides whether it runs, so the name is part of
         *  the fact. */
        private final String releasedName;

        FreeSite(String family, TacInstruction at, String releasedName) {
            this.family = family;
            this.at = at;
            this.releasedName = releasedName;
        }

        String family() { return family; }
        TacInstruction at() { return at; }
        String releasedName() { return releasedName; }
    }

    private final Map<TacFunction, Map<String, AllocInfo>> allocByFunction = new LinkedHashMap<>();
    /** var name → set of free families called on the var in
     *  this function. R69: a free of the matching family
     *  suppresses the report; a free of any other family
     *  still suppresses the Cwe401 leak but raises a
     *  Cwe404 wrong-free finding. */
    private final Map<TacFunction, Map<String, Set<FreeSite>>> freedByFunction = new LinkedHashMap<>();
    /** R388: the allocations of a function whose value is lost before
     *  it is released.  Computed on demand - a function whose names are
     *  all freed never needs the answer. */
    private final Map<TacFunction, List<LostAllocation>> lostByFunction =
            new HashMap<>();
    private final Map<TacFunction, Set<String>> returnedByFunction = new LinkedHashMap<>();
    /** R273: the blocks that arrive from a callee and that the caller
     *  never lets go of.  The allocation point of such a block sits in
     *  the callee; the block itself belongs to the caller. */
    private final Map<TacFunction, List<XProcLeak>> xprocLeaksByFunction =
            new LinkedHashMap<>();
    /** R273: the summary of the allocations a function hands back to
     *  its caller.  Built once per store. */
    private AllocReturnSummary allocReturnSummary;
    /** Callee name → (param name → set of free families the
     *  callee uses on the param). Built from every function
     *  in the store. R69 extended: in addition to the
     *  {@link TacInstruction.Free} (C++ delete) match, we
     *  also accept {@link TacInstruction.Call} to a free
     *  family (fclose / CloseHandle / closesocket / free /
     *  delete) with the param as the first argument. */
    private final Map<String, Map<String, Set<String>>> calleeFreesParam = new HashMap<>();
    /** R76: cross-function free summary via static
     *  globals. For each function we record
     *    (a) which file-scope static globals the
     *        function writes (with the source var's
     *        bare name), and
     *    (b) which file-scope static globals the
     *        function reads-and-then-frees (with the
     *        set of free families used).
     *  The cross-function matching at report time:
     *  fn A writes global G → calls fn B → fn B
     *  reads G and frees it. Then A's allocs are
     *  matched as freed by B, eliminating the Juliet
     *  CWE-401 45/81 false positives where
     *  goodB2G() writes the pointer to a static
     *  global and goodB2GSink() frees it. */
    private final Map<TacFunction, Map<String, String>> writesToGlobal = new HashMap<>();
    private final Map<TacFunction, Map<String, Set<String>>> readsAndFreesGlobal = new HashMap<>();
    /** Per-program set of file-scope global variable
     *  names, populated lazily. */
    private final Map<io.github.maijunsec.fathom.tac.ir.TacProgram, Set<String>> globalNamesByProgram = new HashMap<>();

    /**
     * R273: a block that a callee allocated and handed back, and that
     * the caller never frees.
     *
     * @param ins     the call that brought the block
     * @param var     the variable of the caller that holds it, or null
     *                 when the caller dropped the block
     * @param callee  the name of the callee that allocated it
     * @param family  the allocation family of the block
     */
    private record XProcLeak(TacInstruction ins, String var, String callee,
                             String family) {}

    public MemoryLeakChecker() {
        declareKinds(allocKind, noFreeKind);
    }

    @Override public String id() { return "MemoryLeak"; }
    @Override public String description() { return "CWE-401/404: memory / resource leak or wrong-family close"; }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }

    @Override public Set<FactKind> readKinds() { return Set.of(allocKind, noFreeKind); }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        // R68+R69: union the legacy `alloc` family (heap
        // allocators) with the file/handle/socket families.
        // The family-tagged sub-families (file.alloc,
        // handle.alloc, socket.alloc) carry the per-call
        // family info; the union is used to detect "is
        // this call an alloc".
        Set<String> alloc = allocFamilySet();
        // R33: stack-allocator family. Calls to alloca /
        // __builtin_alloca / ALLOCA return stack-bound memory
        // that is reclaimed when the function returns. We
        // deliberately do NOT add them to myAllocs — the
        // "no free observed" code path below would otherwise
        // still fire and report a phantom leak. Skipping
        // them at the source is the only correct option.
        Set<String> noFreeNeeded = SinkFamilyRegistry.defaults()
                .family("no-free-needed");
        Map<String, AllocInfo> myAllocs = new LinkedHashMap<>();
        Map<String, Set<FreeSite>> myFreed = new LinkedHashMap<>();
        // R342: the free families are read in ONE place - the
        // reader ({@link #freeFamilyForCall}) asks the registry
        // itself, so a family that lands in the properties file
        // is picked up by every caller of the reader at once.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Alloca a) {
                    myAllocs.putIfAbsent(a.target().name(),
                            new AllocInfo(ins, FAMILY_NONE));
                } else if (ins instanceof TacInstruction.Alloc a) {
                    // R10: C++ `new` / `new[]` lowered as
                    // TacInstruction.Alloc (uppercase-A). Without
                    // this branch the CWE-401 `new_*` family
                    // silently scores 0 TP because the lower-case
                    // Alloca match above never fires.
                    if (a.target() instanceof TacOperand.TacVar tv) {
                        myAllocs.putIfAbsent(tv.name(),
                                new AllocInfo(a, FAMILY_HEAP));
                    }
                } else if (ins instanceof TacInstruction.Call c
                        && c.target() instanceof TacOperand.TacVar dst
                        && isAllocNeedingFree(c, alloc, noFreeNeeded)) {
                    String family = allocFamilyFor(c);
                    // R119-1: pthread_mutex_lock /
                    // pthread_rwlock_*lock / EnterCriticalSection
                    // take the resource as their FIRST ARGUMENT,
                    // not as their return value. The other
                    // resource.alloc entries (CreateFile, socket,
                    // ...) return the resource; mutex / critical
                    // section acquire calls do not. To make the
                    // matching unlock / leave suppress the leak,
                    // we record the alloc under the first-arg var
                    // for the resource family specifically. This
                    // is a special-case because the resource
                    // family is the only one in the registry
                    // whose alloc functions take the resource
                    // as an argument rather than returning it.
                    if (FAMILY_RESOURCE.equals(family)
                            && !c.arguments().isEmpty()
                            && c.arguments().get(0) instanceof TacOperand.TacVar arg0) {
                        myAllocs.putIfAbsent(arg0.name(),
                                new AllocInfo(c, family));
                    } else {
                        myAllocs.putIfAbsent(dst.name(),
                                new AllocInfo(c, family));
                    }
                } else if (ins instanceof TacInstruction.Free f
                        && f.operand() instanceof TacOperand.TacVar fv) {
                    myFreed.computeIfAbsent(fv.name(), k -> new HashSet<>())
                            .add(new FreeSite(FAMILY_HEAP, ins, fv.name()));
                } else if (ins instanceof TacInstruction.Call c
                        && !c.arguments().isEmpty()) {
                    String freeFam = freeFamilyForCall(c,
                            SinkFamilyRegistry.defaults());
                    if (freeFam != null) {
                        TacOperand first = c.arguments().get(0);
                        if (first instanceof TacOperand.TacVar fv) {
                            myFreed.computeIfAbsent(fv.name(), k -> new HashSet<>())
                                    .add(new FreeSite(freeFam, c, fv.name()));
                        }
                    }
                }
            }
        }
        // Second pass: aliases. An Assign or Cast that takes a
        // known-alloc var produces a new "alloc" var.
        //   cast_0 = (T) call_0   ; call_0 is alloc → cast_0 is alloc
        //   p_0     = call_0       ; same
        //   p_0     = cast_0       ; chained
        Set<String> seen = new HashSet<>(myAllocs.keySet());
        boolean changed = true;
        while (changed) {
            changed = false;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (ins instanceof TacInstruction.Assign a
                            && a.target() instanceof TacOperand.TacVar dst
                            && a.source() instanceof TacOperand.TacVar src
                            && !seen.contains(dst.name())
                            && seen.contains(src.name())) {
                        AllocInfo prev = myAllocs.get(src.name());
                        myAllocs.putIfAbsent(dst.name(),
                                new AllocInfo(a, prev.family()));
                        seen.add(dst.name());
                        changed = true;
                    } else if (ins instanceof TacInstruction.Cast ca
                            && ca.target() instanceof TacOperand.TacVar dst
                            && ca.source() instanceof TacOperand.TacVar src
                            && !seen.contains(dst.name())
                            && seen.contains(src.name())) {
                        AllocInfo prev = myAllocs.get(src.name());
                        myAllocs.putIfAbsent(dst.name(),
                                new AllocInfo(ca, prev.family()));
                        seen.add(dst.name());
                        changed = true;
                    }
                }
            }
        }
        // R73: self-realloc detection. The Cwe401
        // `malloc_realloc_*` family writes
        //   data = malloc(N);
        //   data = realloc(data, M);  // <-- self-realloc
        // If realloc returns NULL, the original malloc'd
        // block is lost. The `data` var is overwritten
        // with NULL, and the subsequent `free(data)` only
        // frees NULL (a no-op) on the failure path. My v1
        // / R69 checker would mark the new `data` SSA
        // version as freed and report no leak, missing
        // the Cwe401 entirely.
        //
        // Detection: a realloc where the bare name of
        // the destination matches the bare name of the
        // first argument AND the source has a previous
        // (non-NULL) alloc. The bare-name match catches
        // the `x = realloc(x, ...)` shape; the
        // previous-alloc check filters out the GOOD
        // case `x = NULL; x = realloc(x, ...)` where
        // the source is a NULL literal (not a previous
        // malloc'd block).
        //
        // The TAC emits the realloc as
        //   call_N = realloc(data_0, M)
        //   cast_M = (T) call_N
        //   data_1 = cast_M
        // so the "destination" is reached by walking the
        // result through Cast and Assign hops until we
        // find a non-Cast/Assign def. The GOOD case with
        // a different var writes
        // `tmpData = realloc(data, M)` — the bare name
        // of `tmpData` differs from `data` and we
        // report no leak.
        //
        // This must run AFTER the alias closure so the
        // source var's def chain is fully visible
        // (e.g. `data_0 = cast = (T*) malloc` is
        // resolved).
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call c)) continue;
                if (!isRealloc(c)) continue;
                if (c.target() == null
                        || !(c.target() instanceof TacOperand.TacVar dst)) continue;
                if (c.arguments().isEmpty()) continue;
                if (!(c.arguments().get(0) instanceof TacOperand.TacVar src)) continue;
                String destBareName = followReallocDest(
                        fn, dst, c, new java.util.HashSet<>());
                if (destBareName == null
                        || !bareName(src.name()).equals(destBareName)) continue;
                // Walk back from `src` to find a
                // previous alloc. If the source was
                // assigned from a literal (NULL) or
                // from a non-alloc var, there is no
                // previous allocation and the realloc
                // is a fresh alloc (no leak risk).
                AllocInfo srcInfo = findSourceAlloc(
                        fn, src, new java.util.HashSet<>());
                if (srcInfo == null) continue;
                // R73b: if the source's previous def is
                // itself a realloc, this is a chain of
                // reallocs (the inner realloc acted like
                // malloc on a NULL/freed pointer and the
                // outer realloc reallocates that result).
                // The leak risk is on the INNER realloc
                // (which is the malloc-equivalent and is
                // already covered by the realloc's own
                // self-realloc check) — not on the outer
                // realloc. The GOOD Juliet
                // `char_realloc_12` goodB2G has exactly
                // this shape (two reallocs in if/else
                // branches, the second realloc's source
                // is the first realloc's result in the
                // TAC's SSA).
                if (isReallocInst(srcInfo.ins())) continue;
                if (srcInfo.selfRealloc()) continue;
                myAllocs.put(src.name(),
                        new AllocInfo(srcInfo.ins(), srcInfo.family(), true));
            }
        }
        // Aliases for `freed` are propagated backward
        // along the alias graph: an Assign / Cast from a
        // freed var (dst) means its source (src) is also
        // "freed" for lifetime purposes. R69 also
        // propagates the family set so a wrong-free alias
        // still counts as wrong-free.
        Map<String, Set<FreeSite>> freedAliases =
                closeFreedUnderAlias(fn, myFreed);
        allocByFunction.put(fn, myAllocs);
        freedByFunction.put(fn, freedAliases);
        returnedByFunction.put(fn, collectReturnedAddrs(fn));

        // R76: scan for file-scope static global writes
        // and "read global + free" patterns. The
        // matching happens later when a caller reports
        // a leak: if fn A writes global G then calls
        // fn B, and fn B reads G and frees it, A's
        // alloc is treated as freed. This recovers
        // the CWE-401 45/81 family where goodB2G()
        // pushes the pointer to a static global and
        // goodB2GSink() pops it back and frees.
        //
        // R76 status: framework in place; the
        // matching itself is blocked on the TAC layer
        // (R97) populating program.globals() with the
        // user-written `static char *` file-scope
        // variables — currently only header-declared
        // functions (malloc, free, …) are in
        // globals(). When R97 lands, this code starts
        // eliminating the 8 CWE-401 45/81 FPs out of
        // the box.
        analyzeGlobalFlows(fs, fn);

        // R273: the blocks that arrive from a callee.  A callee that
        // allocates a block and hands it back through its return value
        // gives the caller a block the caller owns.  When the caller
        // neither frees it nor lets it go, the leak belongs to the
        // caller - and the allocation point that identifies the block
        // sits in the callee, so it is the allocation point that has to
        // cross the call boundary, not the free point.
        List<XProcLeak> xprocLeaks = new ArrayList<>();
        GlobalCallGraph cg = fs.callGraph();
        if (cg != null && fs.functionId() != null) {
            if (allocReturnSummary == null
                    || allocReturnSummary.store() != fs.store()) {
                allocReturnSummary = new AllocReturnSummary(
                        fs.store(), cg, alloc, noFreeNeeded,
                        callee -> globalsForFn(fs, callee));
            }
            Set<String> globalNames = globalsForFn(fs, fn);
            for (CallSite cs : cg.callSitesFrom(fs.functionId())) {
                TacInstruction callIns = cs.callInstruction();
                if (!(callIns instanceof TacInstruction.Call c)) continue;
                TacFunction callee = fs.store().function(cs.callee()).orElse(null);
                if (callee == null) continue;
                TacInstruction site =
                        allocReturnSummary.allocSiteReturnedBy(callee);
                if (site == null) continue;
                String family = AllocReturnSummary.familyOf(site);
                if (family.equals(FAMILY_NONE)) continue;
                AllocReturnSummary.Receipt receipt =
                        allocReturnSummary.receiptAt(fn, c, globalNames);
                if (receipt.use() == AllocReturnSummary.Use.RETURNED
                        || receipt.use() == AllocReturnSummary.Use.ESCAPED) {
                    continue;
                }
                String var = receipt.use() == AllocReturnSummary.Use.STORED
                        ? receipt.var().name() : null;
                xprocLeaks.add(new XProcLeak(callIns, var, callee.name(),
                        family));
            }
        }
        xprocLeaksByFunction.put(fn, xprocLeaks);

        // Build cross-function free summary: any function that frees
        // one of its parameters is recorded under
        // calleeFreesParam[callee.name][paramName] = {families}.
        // R69: include the family of the free call so the
        // caller can check whether the callee's free matches
        // the alloc's family. R44: also resolve the
        // function-pointer callee through the Assign chain.
        //
        // Param matching: parameters are stored as bare
        // names (e.g. "data") but the IR uses SSA versions
        // (e.g. "data_0"). We accept either "paramName" or
        // "paramName_<digits>" via the same prefix-with-
        // underscore convention TaintChecker uses in
        // {@code resolvesToParam}.
        for (GlobalFunctionId fid : fs.store().allFunctionIds()) {
            TacFunction callee = fs.store().function(fid).orElse(null);
            if (callee == null) continue;
            Set<String> paramNames = new HashSet<>();
            for (TacOperand.TacVar p : callee.parameters()) paramNames.add(p.name());
            Map<String, Set<String>> freesByParam = new HashMap<>();
            for (TacBasicBlock block : callee.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (ins instanceof TacInstruction.Free f
                            && f.operand() instanceof TacOperand.TacVar v
                            && matchesParam(v, paramNames)) {
                        // Free's operand may be "data_0" or
                        // just "data" depending on whether
                        // the param was reassigned. We
                        // record under the bare param name
                        // so the caller can look up by its
                        // own var name.
                        String key = canonicalParamName(v, paramNames);
                        freesByParam.computeIfAbsent(key, k -> new HashSet<>())
                                .add(FAMILY_HEAP);
                    } else if (ins instanceof TacInstruction.Call c
                            && !c.arguments().isEmpty()) {
                        String freeFam = freeFamilyForCall(c,
                                SinkFamilyRegistry.defaults());
                        if (freeFam == null) continue;
                        TacOperand first = c.arguments().get(0);
                        if (first instanceof TacOperand.TacVar fv
                                && matchesParam(fv, paramNames)) {
                            String key = canonicalParamName(fv, paramNames);
                            freesByParam
                                    .computeIfAbsent(key, k -> new HashSet<>())
                                    .add(freeFam);
                        }
                    }
                }
            }
            if (!freesByParam.isEmpty()) {
                Map<String, Set<String>> existing = calleeFreesParam.get(callee.name());
                if (existing == null) {
                    calleeFreesParam.put(callee.name(), freesByParam);
                } else {
                    for (Map.Entry<String, Set<String>> e : freesByParam.entrySet()) {
                        existing.computeIfAbsent(e.getKey(), k -> new HashSet<>())
                                .addAll(e.getValue());
                    }
                }
            }
        }
    }

    @Override
    public void initState(DfaState s) {
        TacInstruction ins = s.instruction();
        // Annotate the source for new allocations; the actual leak
        // is reported in checkFunction.
        if (ins instanceof TacInstruction.Alloca) {
            s.annotate(allocKind);
        } else if (ins instanceof TacInstruction.Alloc) {
            // R10: C++ `new` / `new[]` (uppercase Alloc). Without
            // this branch the CWE-401 `new_*` family silently
            // scores 0 TP.
            s.annotate(allocKind);
        } else if (ins instanceof TacInstruction.Call c
                && c.target() instanceof TacOperand.TacVar) {
            Set<String> alloc = SinkFamilyRegistry.defaults().family("alloc");
            if (isAllocNeedingFree(c, alloc, SinkFamilyRegistry.defaults()
                    .family("no-free-needed"))) {
                s.annotate(allocKind);
            }
        }
    }

    /** R33: case-insensitive prefix match on the "no-free-needed"
     *  family (alloca / __builtin_alloca / ALLOCA / ...). */
    private static boolean isNoFreeNeededCall(TacInstruction.Call c,
                                              Set<String> noFreeNeeded) {
        String name = calleeOperandName(c.function());
        if (name == null) return false;
        String lower = name.toLowerCase(java.util.Locale.ROOT);
        while (lower.startsWith("_")) lower = lower.substring(1);
        for (String prefix : noFreeNeeded) {
            String p = prefix.toLowerCase(java.util.Locale.ROOT);
            while (p.startsWith("_")) p = p.substring(1);
            if (lower.equals(p) || lower.startsWith(p + "_")
                    || lower.startsWith(p)) return true;
        }
        return false;
    }

    /**
     * R69: compute the alloc family for a call by checking
     * the family-tagged {@code file.alloc / handle.alloc /
     * socket.alloc / heap.alloc} sets in order. The first
     * match wins. Returns {@link #FAMILY_HEAP} for a call
     * in the {@code alloc} family that is not in any of the
     * tagged sub-families (i.e. the legacy {@code malloc /
     * calloc / realloc / new} entries) and
     * {@link #FAMILY_NONE} for non-alloc calls (defensive
     * default; the caller should not invoke this on
     * non-alloc calls).
     */
    static String allocFamilyFor(TacInstruction.Call c) {
        SinkFamilyRegistry reg = SinkFamilyRegistry.defaults();
        String name = calleeOperandName(c.function());
        if (name == null) return FAMILY_NONE;
        String lower = name.toLowerCase(java.util.Locale.ROOT);
        while (lower.startsWith("_")) lower = lower.substring(1);
        // R342: the file family has two kinds, and the finer ones
        // are asked FIRST: a descriptor and a stream are closed by
        // different functions, so the closer's kind has to be
        // available here.
        //
        // The two kinds are matched by NAME and not by prefix: the
        // prefix matcher would read `creat` as a prefix of
        // `CreateFile` and `open` as a prefix of `OpenSCManagerA`,
        // and both of those are Windows handles.
        if (matchesKind(name, reg.family("file.fd.alloc"))) return FAMILY_FILE_FD;
        if (matchesKind(name, reg.family("file.stream.alloc"))) return FAMILY_FILE_STREAM;
        if (matchesPrefix(lower, reg.family("file.alloc"))) return FAMILY_FILE;
        if (matchesPrefix(lower, reg.family("handle.alloc"))) return FAMILY_HANDLE;
        if (matchesPrefix(lower, reg.family("socket.alloc"))) return FAMILY_SOCKET;
        if (matchesPrefix(lower, reg.family("heap.alloc"))) return FAMILY_HEAP;
        // R119-1: pthread_mutex_lock / pthread_rwlock_*lock /
        // EnterCriticalSection are in resource.alloc but
        // not in any of the file/handle/socket/heap.alloc
        // sets. Without this branch, allocFamilyFor would
        // fall through to FAMILY_HEAP, and the alloc
        // family would not match the FREE family
        // (FAMILY_RESOURCE) that R119-1 added to
        // freeFamilyForCall. The leak would still be
        // reported even when the matching unlock is
        // present. We check resource.alloc after the four
        // specific families so that pthread_mutex_lock
        // is correctly attributed to FAMILY_RESOURCE.
        if (matchesPrefix(lower, reg.family("resource.alloc"))) return FAMILY_RESOURCE;
        return FAMILY_HEAP;
    }

    /**
     * R273: the free family of a call, or null when the call frees
     * nothing.  The inter-procedural allocation summary asks this
     * question of a function it did not write, so the answer has to
     * be reachable from outside the class.
     */
    static String freeFamilyOfCall(TacInstruction.Call c) {
        return freeFamilyForCall(c, SinkFamilyRegistry.defaults());
    }

    /**
     * R69: compute the free family for a call by checking
     * the family-tagged {@code file.free / handle.free /
     * socket.free / heap.free} sets in order. Returns
     * {@code null} if the call is not a free-family call
     * (in which case the caller should not treat it as a
     * free). The first match wins, which is important when
     * a function name is in multiple families (it usually
     * isn't, but the precedence is heap → file → handle →
     * socket so that a shared helper like
     * {@code FreeEnvironmentStringsA} is treated as a
     * handle-family free).
     */
    private static String freeFamilyForCall(TacInstruction.Call c,
            SinkFamilyRegistry reg) {
        String name = calleeOperandName(c.function());
        if (name == null) return null;
        if (matchesExactOrSuffix(name, reg.family("heap.free"))) return FAMILY_HEAP;
        // R342: the two file kinds come BEFORE the coarse file
        // family, so a descriptor closed with fclose() - or a stream
        // closed with close() - is a mismatch and not a match.
        if (matchesExactOrSuffix(name, reg.family("file.fd.free"))) {
            return FAMILY_FILE_FD;
        }
        if (matchesExactOrSuffix(name, reg.family("file.stream.free"))) {
            return FAMILY_FILE_STREAM;
        }
        if (matchesExactOrSuffix(name, reg.family("file.free"))) return FAMILY_FILE;
        if (matchesExactOrSuffix(name, reg.family("handle.free"))) return FAMILY_HANDLE;
        if (matchesExactOrSuffix(name, reg.family("socket.free"))) return FAMILY_SOCKET;
        // R119-1: the resource.free set is the catch-all for
        // OS-level mutex / critical-section / lock resources.
        // Until R119-1, this was silently ignored and a
        // matched pthread_mutex_lock + pthread_mutex_unlock
        // pair was still reported as a leak. We check it
        // last because some entries in resource.free (e.g.
        // `close`, `unlink`) are also in the more specific
        // file/handle families — the first match wins to
        // preserve the existing family attribution.
        if (matchesExactOrSuffix(name, reg.family("resource.free"))) {
            return FAMILY_RESOURCE;
        }
        return null;
    }

    /**
     * Case-insensitive prefix match on a normalised callee
     * name against a family set. Used for the
     * {@code alloc.*} families where the v1 convention is
     * to strip the leading underscore and prefix-match
     * case-insensitively.
     */
    private static boolean matchesPrefix(String lowerName, Set<String> family) {
        if (family == null) return false;
        for (String prefix : family) {
            String p = prefix.toLowerCase(java.util.Locale.ROOT);
            while (p.startsWith("_")) p = p.substring(1);
            if (lowerName.startsWith(p)) return true;
        }
        return false;
    }

    /**
     * R342: the normalised name IS one of the family's names.
     *
     * <p>The leading underscore is dropped on both sides ({@code
     * _open} is the POSIX {@code open}), the case is dropped, and
     * nothing else.  A prefix match is too loose for the file
     * kinds: {@code creat} is a prefix of {@code CreateFile} and
     * {@code open} is a prefix of {@code OpenSCManagerA}, and both
     * of those are Windows handles - a prefix match turned them
     * into file descriptors and made the GOOD side of the CWE-404
     * {@code w32CreateFile_*} families report a mismatch.</p>
     */
    private static boolean matchesKind(String name, Set<String> family) {
        if (family == null) return false;
        String norm = name.toLowerCase(java.util.Locale.ROOT);
        while (norm.startsWith("_")) norm = norm.substring(1);
        for (String f : family) {
            String p = f.toLowerCase(java.util.Locale.ROOT);
            while (p.startsWith("_")) p = p.substring(1);
            if (norm.equals(p)) return true;
        }
        return false;
    }

    /** Exact-or-suffix match (callee name is the family
     *  entry exactly, or the family entry followed by
     *  {@code _<digits>}). Used for the {@code *.free}
     *  families where the v1 isFreeCall convention is
     *  exact-or-suffix case-sensitive. */
    private static boolean matchesExactOrSuffix(String name, Set<String> family) {
        if (family == null) return false;
        for (String f : family) {
            if (name.equals(f) || name.startsWith(f + "_")) return true;
        }
        return false;
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        Map<String, AllocInfo> myAllocs = allocByFunction.get(fn);
        Map<String, Set<FreeSite>> myFreed = freedByFunction.get(fn);
        Set<String> returned = returnedByFunction.get(fn);
        if (myAllocs == null) return;
        // R23: the returned set is closed forward under the
        // alias relation so that an alloc whose result passes
        // through one or more Assign / Cast hops before the
        // Return is correctly recognised as "returned, not
        // leaked". The canonical pattern is
        //   int* p = (int*) malloc(4); return p;
        // where the malloc result is `call_0`, the cast
        // produces `cast_0`, and `p_0 = cast_0` is what the
        // Return actually carries. Without this closure
        // `call_0` is reported as a leak even though the
        // underlying allocation escapes via the cast chain.
        Set<String> returnedClosed = closeReturnedUnderAlias(fn, returned);
        // R273: a file-scope variable is not a local allocation.  The
        // alias closure walks a local allocation into every variable it
        // is assigned to, and a file-scope variable that receives the
        // pointer is one of them.  Such a variable lives for the
        // lifetime of the program, so it cannot leak out of the
        // function that writes it - and the local the allocation came
        // from is reported on its own.  The class documentation has
        // promised this exclusion since R69; the code did not do it.
        Set<String> globalNames = globalsForFn(fs, fn);
        // R388: the allocations that are already reported as lost.  One
        // allocation is registered under several names - the call result,
        // the cast, the variable - and the report belongs to the
        // allocation, not to the name.
        Set<TacInstruction> reportedLosts = new HashSet<>();
        for (Map.Entry<String, AllocInfo> e : myAllocs.entrySet()) {
            String name = e.getKey();
            AllocInfo info = e.getValue();
            String allocFamily = info.family();
            if (allocFamily.equals(FAMILY_NONE)) continue; // stack alloca, no leak to report
            if (globalNames.contains(name)) continue;      // file-scope variable, not a local
            if (returnedClosed.contains(name)) continue;
            // R73: self-realloc'd allocs are always leaked
            // on the failure path of the realloc. The new
            // SSA version of the var (the realloc result)
            // may be freed on the success path, but the
            // original pointer has been overwritten with
            // NULL when realloc fails. Report the original
            // alloc as Cwe401 even if the destination has
            // a matching free. The Cwe401
            // `malloc_realloc_char_*` family follows this
            // shape; without this branch the Cwe401
            // self-realloc pattern slips through as
            // TN-to-FN.
            if (info.selfRealloc()) {
                reporter.report(new Finding(
                        Finding.Kind.MEMORY_LEAK,
                        Finding.Severity.MEDIUM,
                        "Local allocation " + name
                                + " in " + fn.name()
                                + " is overwritten by self-realloc"
                                + " (alloc family: " + allocFamily
                                + "); the original pointer is lost"
                                + " if realloc returns NULL",
                        fn, info.ins(), null, null));
                continue;
            }
            // R69: distinguish "right free" (matching
            // family), "wrong free" (mismatched family,
            // Cwe404), and "no free" (Cwe401).
            Set<FreeSite> localFreeSites = myFreed.get(name);
            Set<String> localFreeFamilies = familiesOf(localFreeSites);
            Set<String> calleeFreeFamilies =
                    passedToCalleeThatFreesParamFamilies(fn, name);
            // R76: also union the cross-function free
            // summary that goes through a file-scope
            // static global. The Juliet CWE-401 45/81
            // family writes the pointer to a static
            // global then frees it in a callee; without
            // this branch the goodB2G() path reports
            // a phantom leak because the engine only
            // sees the malloc in goodB2G() and the
            // free in goodB2GSink() with no parameter
            // connection.
            Set<String> calleeFreeViaGlobalFamilies =
                    passedToCalleeThatFreesViaGlobalFamilies(fn, name);
            Set<String> allFreeFamilies = union(
                    union(localFreeFamilies, calleeFreeFamilies),
                    calleeFreeViaGlobalFamilies);
            if (allFreeFamilies == null || allFreeFamilies.isEmpty()) {
                // Cwe401: no free observed.
                reporter.report(new Finding(
                        Finding.Kind.MEMORY_LEAK,
                        Finding.Severity.MEDIUM,
                        "Local allocation " + name
                                + " is never freed in " + fn.name()
                                + " (alloc family: " + allocFamily + ")",
                        fn, info.ins(), null, null));
                continue;
            }
            if (allFreeFamilies.contains(allocFamily)) {
                // Right free: alloc + matching-family free observed.
                //
                // R386: but the free has to be on EVERY path from the
                // allocation to the exit.  A free that happens on one
                // arm only leaves the block alive on the other one,
                // and that is the Juliet CWE-401 flow 12 family.
                //
                // R388: a name is not a value.  The name may be freed
                // and the block still leak, when the free releases
                // another value of the same name - the handle that was
                // allocated first and then overwritten by a second
                // allocation.  That is the Juliet CWE-773 flow 11
                // family.
                if (!leaksOnSomePath(fn, info.ins(), localFreeSites)) {
                    reportLostAllocations(fn, reporter, info, allocFamily,
                            reportedLosts);
                    continue;
                }
                reporter.report(new Finding(
                        Finding.Kind.MEMORY_LEAK,
                        Finding.Severity.MEDIUM,
                        "Local allocation " + name
                                + " in " + fn.name()
                                + " is not freed on every path to the exit"
                                + " (alloc family: " + allocFamily + ")",
                        fn, info.ins(), null, null));
                continue;
            }
            // Cwe404: wrong-free observed (free exists, but
            // from a non-matching family).
            String wrongFamilies = String.join(",", allFreeFamilies);
            reporter.report(new Finding(
                    Finding.Kind.MEMORY_LEAK,
                    Finding.Severity.MEDIUM,
                    "Local allocation " + name
                            + " in " + fn.name()
                            + " is freed with wrong-family function"
                            + " (alloc family: " + allocFamily
                            + ", free family: " + wrongFamilies + ")",
                    fn, info.ins(), null, null));
        }

        // R273: the blocks that arrive from a callee.  The allocation
        // point sits in the callee, but the block is the caller's: when
        // the caller neither frees it nor lets it go, the leak belongs
        // to the caller.  The free and the return are looked for over
        // the whole alias class of the variable, because the block may
        // sit in another variable of the caller by the time it is freed.
        List<XProcLeak> xproc = xprocLeaksByFunction.get(fn);
        if (xproc == null || xproc.isEmpty() || allocReturnSummary == null) {
            return;
        }
        for (XProcLeak leak : xproc) {
            if (leak.var() != null) {
                Set<String> alias = allocReturnSummary.aliasClass(fn, leak.var());
                boolean freed = false;
                for (String a : alias) {
                    if (myFreed.containsKey(a)) { freed = true; break; }
                }
                if (freed) continue;
                boolean handedBack = false;
                for (String a : alias) {
                    if (returnedClosed.contains(a)) { handedBack = true; break; }
                }
                if (handedBack) continue;
            }
            String msg = "Allocation returned by " + leak.callee()
                    + " is never freed in " + fn.name()
                    + " (alloc family: " + leak.family() + ")";
            reporter.report(new Finding(
                    Finding.Kind.MEMORY_LEAK,
                    Finding.Severity.MEDIUM,
                    msg,
                    fn, leak.ins(), null, null));
        }
    }

    /**
     * R388: the allocations of a function whose value is lost before it
     * is released.
     *
     * <p>The answer is computed once per function and kept: the reader
     * walks the whole function, and the checker asks the question only
     * for the names that are freed.</p>
     *
     * @param fn the function
     * @return the lost allocations
     */
    private List<LostAllocation> lostAllocations(TacFunction fn) {
        List<LostAllocation> cached = lostByFunction.get(fn);
        if (cached != null) return cached;
        Set<String> alloc = allocFamilySet();
        Set<String> noFreeNeeded = SinkFamilyRegistry.defaults()
                .family("no-free-needed");
        List<LostAllocation> computed = LostAllocations.lostAllocations(fn,
                c -> isAllocNeedingFree(c, alloc, noFreeNeeded),
                c -> freeFamilyForCall(c, SinkFamilyRegistry.defaults()) != null);
        lostByFunction.put(fn, computed);
        return computed;
    }

    /**
     * R388: reports an allocation whose value was overwritten before it
     * was released.
     *
     * <p>The report is only made when the NAME was freed: a name that
     * was never freed is a leak the checker reports on its own, and
     * saying it twice would be noise.  The finding belongs to the
     * allocation, so an allocation that is registered under several
     * names is reported once.</p>
     *
     * @param fn           the function
     * @param reporter     the reporter
     * @param info         the allocation the name was registered for
     * @param allocFamily  the family of the allocation
     * @param reportedLosts the allocations that are already reported
     */
    private void reportLostAllocations(TacFunction fn,
                                       FindingReporter reporter,
                                       AllocInfo info,
                                       String allocFamily,
                                       Set<TacInstruction> reportedLosts) {
        for (LostAllocation lost : lostAllocations(fn)) {
            if (reportedLosts.contains(lost.alloc())) continue;
            if (!isAllocationOf(lost, info.ins())) continue;
            reportedLosts.add(lost.alloc());
            reporter.report(new Finding(
                    Finding.Kind.MEMORY_LEAK,
                    Finding.Severity.MEDIUM,
                    "Local allocation " + lost.name()
                            + " in " + fn.name()
                            + " is overwritten before it is released"
                            + " (alloc family: " + allocFamily
                            + "); the block is lost",
                    fn, lost.alloc(), null, null));
        }
    }

    /**
     * R388: whether a registered allocation is the one that was lost.
     *
     * <p>An allocation is registered under the name of its result
     * variable and under every name the value is copied to.  The
     * registration carries the instruction that introduced the name -
     * the allocation itself for the first one, the copy for the
     * others - and both point at the same allocation.</p>
     *
     * @param lost the lost allocation
     * @param ins  the instruction the name was registered for
     * @return whether they are the same allocation
     */
    private static boolean isAllocationOf(LostAllocation lost,
                                          TacInstruction ins) {
        if (lost.alloc() == ins) return true;
        TacOperand source = MemoryOps.sourceOf(ins);
        return source instanceof TacOperand.TacVar v
                && v.toString().equals(lost.value().toString());
    }

    /**
     * R386: the arms of the function's branches that cannot run.
     *
     * <p>A branch whose condition is a call to a function of the
     * analysed program that hands back a constant has one dead arm.
     * The Juliet helpers {@code staticReturnsTrue()} and
     * {@code staticReturnsFalse()} are exactly that shape: they live
     * in the file under test, and their body is a single
     * {@code return 0;} / {@code return 1;}.  The CFG keeps both arms
     * live - the condition is a variable and not a literal - so a path
     * judgement that walks it reports a leak that never happens.</p>
     *
     * <p>The callee is looked up in the caller's own translation unit
     * first: two translation units of the corpus may each define a
     * helper of the same name, and the caller's own one is the one
     * the call reaches.</p>
     *
     * @param fn the function
     * @return the labels of the blocks that cannot run
     */
    private Set<String> deadArms(TacFunction fn) {
        Set<String> dead = new HashSet<>();
        if (fn == null) return dead;
        for (TacBasicBlock block : fn.blocks()) {
            if (block == null) continue;
            TacInstruction term = CfgLiveness.terminatorOf(block);
            if (!(term instanceof TacInstruction.Branch br)) continue;
            TacOperand cond = br.condition();
            if (!(cond instanceof TacOperand.TacVar cv)) continue;
            TacInstruction def = SafeVarAnalysis.findSingleDef(fn, cv);
            if (!(def instanceof TacInstruction.Call call)) continue;
            for (String name : CalleeTargets.resolveCalleeNames(call, fn)) {
                TacFunction callee = findCallee(fn, name);
                if (callee == null) continue;
                Long value = ConstantReturnValues.constantReturnValue(callee);
                if (value == null) continue;
                dead.add(value != 0L ? br.falseLabel() : br.trueLabel());
                break;
            }
        }
        return dead;
    }

    /**
     * The function the caller reaches under this name.
     *
     * <p>The caller's own translation unit is asked first: the corpus
     * has files that each define a helper of the same name, and the
     * caller's own one is the one the call reaches.</p>
     *
     * @param caller the calling function
     * @param name   the callee's name
     * @return the callee, or null
     */
    private TacFunction findCallee(TacFunction caller, String name) {
        if (caller == null || name == null) return null;
        io.github.maijunsec.fathom.tac.ir.TacProgram owner = fnProgram.get(caller);
        if (owner != null) {
            for (TacFunction f : owner.functions()) {
                if (name.equals(f.name())) return f;
            }
            return null;
        }
        return findFunctionByName(caller, name);
    }

    /**
     * R386: the families of a set of free sites.
     *
     * @param sites the free sites, or null
     * @return the families, or null when there is no free at all
     */
    private static Set<String> familiesOf(Set<FreeSite> sites) {
        if (sites == null || sites.isEmpty()) return null;
        Set<String> out = new HashSet<>();
        for (FreeSite s : sites) out.add(s.family());
        return out;
    }

    /**
     * R386: is there a path from the allocation to the exit of the
     * function that does NOT free the block?
     *
     * <p>The question is asked on the CFG: the walk starts at the
     * block of the allocation and must not pass a block that frees
     * the block.  When it reaches a block that ends the function, the
     * block was alive on that path.</p>
     *
     * <p>An incomplete CFG cannot answer the question, and an
     * incomplete CFG used to suppress the report - so the answer
     * stays "no" there, and the verdict does not change.</p>
     *
     * @param fn        the function
     * @param allocIns  the allocation
     * @param freeSites the local free sites of the variable
     * @return true when the block leaks on some path
     */
    private boolean leaksOnSomePath(TacFunction fn,
                                     TacInstruction allocIns,
                                     Set<FreeSite> freeSites) {
        if (freeSites == null || freeSites.isEmpty()) return false;
        CfgLiveness cfg = CfgLiveness.of(fn);
        if (!cfg.cfgClosed()) return false;
        String allocBlock = cfg.blockOf(allocIns);
        if (allocBlock == null) return false;
        Set<String> blocking = new HashSet<>();
        Map<String, Set<String>> releaseBlocksByName = new LinkedHashMap<>();
        for (FreeSite s : freeSites) {
            String b = cfg.blockOf(s.at());
            if (b == null) continue;
            blocking.add(b);
            releaseBlocksByName
                    .computeIfAbsent(s.releasedName(),
                            k -> new HashSet<>())
                    .add(b);
        }
        if (blocking.isEmpty()) return false;
        // R386: a release that runs only under a test of the value it
        // releases leaves nothing behind on the other side of that
        // test - that side is the side on which the acquisition never
        // produced anything.  The blocks on that side are blocked here
        // as well, so the walk does not mistake them for a leaking
        // path.
        for (Map.Entry<String, Set<String>> e : releaseBlocksByName.entrySet()) {
            if (e.getKey() == null) continue;
            blocking.addAll(GuardedRelease.unacquiredBlocks(
                    fn, e.getKey(), e.getValue()));
        }
        // R386: the arm of a branch whose condition is a call to a
        // function that hands back a constant cannot run - and the CFG
        // does not know it, because the condition is a variable and not
        // a literal.  A walk that takes that arm reports a leak that
        // never happens.
        blocking.addAll(deadArms(fn));
        Set<String> avoiding = cfg.reachableAvoiding(allocBlock, blocking);
        for (String label : avoiding) {
            TacBasicBlock b = cfg.blockByLabel(label);
            if (b == null) continue;
            TacInstruction term = CfgLiveness.terminatorOf(b);
            if (term instanceof TacInstruction.Return
                    || term instanceof TacInstruction.Resume) {
                return true;
            }
        }
        return false;
    }

    private static Set<String> union(Set<String> a, Set<String> b) {
        if (a == null || a.isEmpty()) return b;
        if (b == null || b.isEmpty()) return a;
        Set<String> out = new HashSet<>(a);
        out.addAll(b);
        return out;
    }

    /**
     * R69: backward alias closure over the freed map. If
     * {@code dst} is in the freed set and {@code src ← dst}
     * (i.e. {@code dst = src} or {@code dst = (T) src}),
     * then {@code src} inherits the freed set of
     * {@code dst}. This handles the canonical C
     * {@code p = (int*) malloc(4); free(p);} pattern
     * where the alloc produces {@code call_0}, the cast
     * produces {@code cast_0}, the assignment produces
     * {@code p_0}, and the free is on {@code p_0}. Without
     * the closure the {@code call_0} and {@code cast_0}
     * allocs would still be reported as leaks.
     *
     * <p>The family set is propagated alongside the closure:
     * a wrong-free on {@code p_0} (mismatched family) is
     * also a wrong-free on {@code call_0}, not a leak.
     * The closure is fixed-point via backward propagation
     * through the alias graph.</p>
     */
    private static Map<String, Set<FreeSite>> closeFreedUnderAlias(
            TacFunction fn, Map<String, Set<FreeSite>> freed) {
        Map<String, Set<FreeSite>> closed = new HashMap<>();
        for (Map.Entry<String, Set<FreeSite>> e : freed.entrySet()) {
            closed.put(e.getKey(), new HashSet<>(e.getValue()));
        }
        boolean changed = true;
        while (changed) {
            changed = false;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (ins instanceof TacInstruction.Assign a
                            && a.target() instanceof TacOperand.TacVar dst
                            && a.source() instanceof TacOperand.TacVar src
                            && closed.containsKey(dst.name())
                            && !closed.containsKey(src.name())) {
                        closed.put(src.name(), new HashSet<>(closed.get(dst.name())));
                        changed = true;
                    } else if (ins instanceof TacInstruction.Cast ca
                            && ca.target() instanceof TacOperand.TacVar dst
                            && ca.source() instanceof TacOperand.TacVar src
                            && closed.containsKey(dst.name())
                            && !closed.containsKey(src.name())) {
                        closed.put(src.name(), new HashSet<>(closed.get(dst.name())));
                        changed = true;
                    }
                }
            }
        }
        return closed;
    }

    /**
     * R23: walk the backward alias graph from every name in
     * {@code seed} and add every name reachable via one or
     * more {@link TacInstruction.Assign} /
     * {@link TacInstruction.Cast} hops. This is the dual of
     * {@link #closeFreedUnderAlias} and closes the loop for
     * the standard "allocate → cast → assign → return"
     * pattern where the alloc result and the Return's
     * payload carry different SSA names (e.g.
     * {@code call_0 = malloc(4); cast_0 = (int*)call_0;
     * p_0 = cast_0; return p_0;}). Without the closure
     * the alloc result ({@code call_0}) is reported as a
     * leak even though the underlying memory escapes via
     * the cast chain. The walk is the same direction as
     * {@link #closeFreedUnderAlias} (dst-in-closed →
     * add src) because the alloc-to-return chain flows
     * {@code src ← dst} in the IR: the destination of
     * an Assign inherits the alias of its source.
     */
    private static Set<String> closeReturnedUnderAlias(TacFunction fn, Set<String> seed) {
        if (seed == null) return Set.of();
        Set<String> closed = new HashSet<>(seed);
        boolean changed = true;
        while (changed) {
            changed = false;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (ins instanceof TacInstruction.Assign a
                            && a.target() instanceof TacOperand.TacVar dst
                            && a.source() instanceof TacOperand.TacVar src
                            && closed.contains(dst.name())
                            && !closed.contains(src.name())) {
                        closed.add(src.name());
                        changed = true;
                    } else if (ins instanceof TacInstruction.Cast ca
                            && ca.target() instanceof TacOperand.TacVar dst
                            && ca.source() instanceof TacOperand.TacVar src
                            && closed.contains(dst.name())
                            && !closed.contains(src.name())) {
                        closed.add(src.name());
                        changed = true;
                    }
                }
            }
        }
        return closed;
    }

    private boolean passedToCalleeThatFreesParam(TacFunction fn, String varName) {
        return passedToCalleeThatFreesParamFamilies(fn, varName) != null;
    }

    /**
     * R76: cross-function free summary via file-scope
     * static globals. If {@code fn} writes a global
     * {@code G} with the value of {@code varName} and
     * later calls a function that reads {@code G} and
     * frees it, return the set of free families used
     * by that callee.
     *
     * <p>Without this, the Juliet CWE-401 45 family
     * (static global data flow) reports a leak in
     * {@code goodB2G} even though {@code goodB2GSink}
     * does free the pointer — the engine only sees
     * the alloc in {@code goodB2G} and the free in
     * {@code goodB2GSink} in two separate functions
     * with no parameter connection.</p>
     */
    private Set<String> passedToCalleeThatFreesViaGlobalFamilies(
            TacFunction fn, String varName) {
        Map<String, String> writes = writesToGlobal.get(fn);
        if (writes == null || writes.isEmpty()) return null;
        Set<String> allocAliases = computeAliasClass(fn, allocByFunction.get(fn), varName);
        if (allocAliases == null) return null;
        // Collect every (global, sourceVar) where sourceVar
        // aliases the alloc.
        Map<String, String> matchingGlobals = new HashMap<>();
        for (Map.Entry<String, String> e : writes.entrySet()) {
            String g = e.getKey();
            String src = e.getValue();
            if (src == null) continue;
            if (allocAliases.contains(src)
                    || allocAliases.contains(bareName(src))
                    || bareName(src).equals(varName)) {
                matchingGlobals.put(g, src);
            }
        }
        if (matchingGlobals.isEmpty()) return null;
        // For every Call in fn, look up the callee and
        // see whether the callee reads+freed any of the
        // matching globals.
        Set<String> out = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call c)) continue;
                for (String calleeName : resolveCalleeNames(c, fn)) {
                    if (calleeName == null) continue;
                    // Find the callee's TAC function by name.
                    TacFunction callee = findFunctionByName(fn, calleeName);
                    if (callee == null) continue;
                    Map<String, Set<String>> reads =
                            readsAndFreesGlobal.get(callee);
                    if (reads == null) continue;
                    for (String g : matchingGlobals.keySet()) {
                        Set<String> fams = reads.get(g);
                        if (fams == null) continue;
                        if (out == null) out = new HashSet<>();
                        out.addAll(fams);
                    }
                }
            }
        }
        return out;
    }

    /** Resolve a callee name (as a bare string) to the
     *  corresponding {@link TacFunction} in the
     *  store, by walking the entry's function list.
     *  Returns {@code null} if the name can't be
     *  resolved (function pointer, external function,
     *  etc.). */
    private TacFunction findFunctionByName(TacFunction caller, String name) {
        if (caller == null) return null;
        GlobalTACStore store = callerStore.get(caller);
        if (store == null) return null;
        for (TUCatalogEntry e : store.allTUs()) {
            for (TacFunction f : e.program().functions()) {
                if (name.equals(f.name())) return f;
            }
        }
        return null;
    }

    /** R76: scan a single function for the two
     *  cross-global free patterns:
     *  (a) {@code <global> = <local>} (write)
     *  (b) {@code <local> = <global>; ...; free(<local>)}
     *      (read + free)
     *  Records the result in
     *  {@link #writesToGlobal} /
     *  {@link #readsAndFreesGlobal}. */
    private void analyzeGlobalFlows(
            DfaFunctionState fs, TacFunction fn) {
        // Lazy: build the global-name set from the
        // program that owns this function.
        Set<String> globals = globalsForFn(fs, fn);
        if (globals == null || globals.isEmpty()) return;
        Map<String, String> writes = new HashMap<>();
        Map<String, Set<String>> readsFrees = new HashMap<>();
        // For tracking "which local var came from which
        // global", keyed by the local var's SSA name.
        Map<String, String> lastReadFromGlobal = new HashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign a) {
                    TacOperand dst = a.target();
                    TacOperand src = a.source();
                    if (dst instanceof TacOperand.TacVar d
                            && globals.contains(d.name())) {
                        // (a) write to global.
                        if (src instanceof TacOperand.TacVar s) {
                            writes.put(d.name(), s.name());
                        } else if (src instanceof TacOperand.TacConst) {
                            writes.put(d.name(), null);
                        }
                        lastReadFromGlobal.remove(d.name());
                    } else if (src instanceof TacOperand.TacVar s
                            && globals.contains(s.name())
                            && dst instanceof TacOperand.TacVar d) {
                        // (b) read from global into local.
                        lastReadFromGlobal.put(d.name(), s.name());
                    }
                } else if (ins instanceof TacInstruction.Free f) {
                    if (f.operand() instanceof TacOperand.TacVar v) {
                        String g = lastReadFromGlobal.get(v.name());
                        if (g == null) g = lastReadFromGlobal.get(bareName(v.name()));
                        if (g != null) {
                            readsFrees.computeIfAbsent(g, k -> new HashSet<>())
                                    .add(FAMILY_HEAP);
                        }
                    }
                } else if (ins instanceof TacInstruction.Call c
                        && !c.arguments().isEmpty()) {
                    String freeFam = freeFamilyForCall(c,
                            SinkFamilyRegistry.defaults());
                    if (freeFam == null) continue;
                    TacOperand first = c.arguments().get(0);
                    if (first instanceof TacOperand.TacVar v) {
                        String g = lastReadFromGlobal.get(v.name());
                        if (g == null) g = lastReadFromGlobal.get(bareName(v.name()));
                        if (g != null) {
                            readsFrees.computeIfAbsent(g, k -> new HashSet<>())
                                    .add(freeFam);
                        }
                    }
                }
            }
        }
        if (!writes.isEmpty()) writesToGlobal.put(fn, writes);
        if (!readsFrees.isEmpty()) readsAndFreesGlobal.put(fn, readsFrees);
    }

    /** Cache the per-program set of file-scope global
     *  variable names. Keyed by program. */
    private Set<String> globalsForFn(DfaFunctionState fs, TacFunction fn) {
        if (callerStore.get(fn) == null) callerStore.put(fn, fs.store());
        // R78: use only the globals of the TU that owns
        // this function. Walking every TU in the store
        // (which the earlier R78 union-rewrite did)
        // leaks the user-written static globals from
        // sibling TUs into this function's view, which
        // inflates Cwe415 / Cwe401 cross-TU family-split
        // FPs (R80 evidence: +42 FPs on JulietTestRunnerCwe415).
        // The Cwe-401 45/81 family is a *single*-TU
        // pattern; the per-TU filter is correct for
        // both single-TU and family-split cases.
        io.github.maijunsec.fathom.tac.ir.TacProgram owner = fnProgram.get(fn);
        if (owner == null) {
            // Resolve which program owns `fn` by walking
            // the store once.
            for (TUCatalogEntry e : fs.store().allTUs()) {
                io.github.maijunsec.fathom.tac.ir.TacProgram p = e.program();
                for (TacFunction f : p.functions()) {
                    fnProgram.put(f, p);
                }
            }
            owner = fnProgram.get(fn);
        }
        if (owner == null) return Set.of();
        Set<String> names = globalNamesByProgram.get(owner);
        if (names == null) {
            names = new HashSet<>();
            for (io.github.maijunsec.fathom.tac.ir.TacProgram.GlobalVariable g : owner.globals()) {
                names.add(g.name());
            }
            globalNamesByProgram.put(owner, names);
        }
        return names;
    }

    /** Cache from a function to the {@link io.github.maijunsec.fathom.tac.ir.TacProgram}
     *  that owns it. Populated lazily by
     *  {@link #globalsForFn}. */
    private final Map<TacFunction, io.github.maijunsec.fathom.tac.ir.TacProgram> fnProgram = new HashMap<>();

    /** Map from a function back to the store that
     *  contains it. Populated lazily by
     *  {@link #globalsForFn}. */
    private final Map<TacFunction, GlobalTACStore> callerStore = new HashMap<>();

    /**
     * R69: returns the union of free families used by every
     * callee in {@code fn} that frees a parameter that is
     * an alias of {@code varName}, or {@code null} if no
     * such callee exists. The caller can then check whether
     * the alloc family is in the returned set (right free),
     * absent (no free), or has overlapping but non-matching
     * entries (wrong free).
     *
     * <p>R69: the R44 walk only matched the call-site arg
     * against the alloc by exact bare-name equality, which
     * worked for the v1 C++ delete case ({@code p = new X;
     * func(p); delete p;}) but missed the Cwe404 case
     * ({@code call_0 = fopen(...); data = call_0;
     * goodB2G1Sink(data); fclose(data_0);}) because the
     * call-site arg is an alias of the alloc (data ≠
     * call_0) and the callee frees the param under its
     * own name. The fix: precompute the alias class of
     * every var in {@code myAllocs} (i.e. the connected
     * component in the Assign/Cast graph) and accept any
     * call-site arg that lands in the alloc's class.</p>
     */
    private Set<String> passedToCalleeThatFreesParamFamilies(
            TacFunction fn, String varName) {
        Map<String, AllocInfo> myAllocs = allocByFunction.get(fn);
        if (myAllocs == null) return null;
        Set<String> allocAliases = computeAliasClass(fn, myAllocs, varName);
        if (allocAliases == null) return null;
        Set<String> out = null;
        // Look for any Call within this function whose target
        // name has a free-param summary that matches the
        // alloc's alias class.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c) {
                    // R44: resolve the callee through the
                    // function-pointer Assign chain so
                    // `funcPtr(data)` where
                    // `funcPtr = goodB2GSink` matches
                    // calleeFreesParam[goodB2GSink] =
                    // {data}. Without the resolution the
                    // call site sees callee = "funcPtr"
                    // (a TacVar) and the lookup fails,
                    // reporting the alloc as leaked even
                    // though the callee frees the param.
                    // The walk is bounded to a few hops
                    // to avoid runaway on a function
                    // pointer that aliases another
                    // function pointer.
                    for (String calleeName : resolveCalleeNames(c, fn)) {
                        if (calleeName == null) continue;
                        Map<String, Set<String>> frees =
                                calleeFreesParam.get(calleeName);
                        if (frees == null) continue;
                        // For each arg in the call, check if
                        // it is an alias of the alloc. If
                        // yes, the call passes the alloc to
                        // the callee, and the callee's free
                        // family for the corresponding param
                        // applies.
                        for (TacOperand arg : c.arguments()) {
                            if (!(arg instanceof TacOperand.TacVar tv)) continue;
                            String argName = tv.name();
                            // Strip SSA version: the arg's
                            // bare name (or with a numeric
                            // suffix) might match the
                            // alloc's alias.
                            String argBare = bareName(argName);
                            if (!allocAliases.contains(argBare)
                                    && !allocAliases.contains(argName)) continue;
                            // The arg is the alloc (or an
                            // alias). Find the callee's
                            // matching free family. The
                            // callee records frees by the
                            // param's bare name, which we
                            // need to match against the
                            // arg's name.
                            Set<String> fams = frees.get(argBare);
                            if (fams == null) fams = frees.get(argName);
                            if (fams == null) {
                                // Try prefix match
                                for (Map.Entry<String, Set<String>> e : frees.entrySet()) {
                                    if (argBare.startsWith(e.getKey() + "_")
                                            || argName.startsWith(e.getKey() + "_")) {
                                        fams = e.getValue();
                                        break;
                                    }
                                }
                            }
                            if (fams == null) continue;
                            if (out == null) out = new HashSet<>();
                            out.addAll(fams);
                        }
                    }
                }
            }
        }
        return out;
    }

    /**
     * R69: compute the connected component of var names in
     * the Assign / Cast graph that includes {@code varName}.
     * Two vars are in the same class iff one is the source
     * of an Assign or Cast whose target is the other (in
     * either direction). The result is the set of bare
     * names in the class; SSA versions are stripped.
     *
     * <p>Used by
     * {@link #passedToCalleeThatFreesParamFamilies} to
     * recognise that a call-site arg is an alias of the
     * alloc even when the names differ ({@code call_0} vs
     * {@code data}).</p>
     */
    private static Set<String> computeAliasClass(
            TacFunction fn, Map<String, AllocInfo> myAllocs, String varName) {
        // The alloc var must itself be in myAllocs (after
        // the R23 alias closure, all aliases of an alloc
        // are in the map). If not, return null (defensive).
        if (!myAllocs.containsKey(varName)) {
            // Try with stripped SSA suffix
            String bare = bareName(varName);
            if (!myAllocs.containsKey(bare)) return null;
        }
        // Build the adjacency on demand: for each var, the
        // vars that share an Assign / Cast with it.
        Set<String> visited = new HashSet<>();
        Deque<String> work = new ArrayDeque<>();
        work.add(varName);
        work.add(bareName(varName));
        while (!work.isEmpty()) {
            String cur = work.poll();
            if (!visited.add(cur)) continue;
            // Find all Assign / Cast that touch `cur`
            // (as source or target).
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    TacOperand.TacVar dst = null;
                    TacOperand.TacVar src = null;
                    if (ins instanceof TacInstruction.Assign a) {
                        if (a.target() instanceof TacOperand.TacVar tv) dst = tv;
                        if (a.source() instanceof TacOperand.TacVar tv) src = tv;
                    } else if (ins instanceof TacInstruction.Cast ca) {
                        if (ca.target() instanceof TacOperand.TacVar tv) dst = tv;
                        if (ca.source() instanceof TacOperand.TacVar tv) src = tv;
                    }
                    if (dst == null || src == null) continue;
                    String dstBare = bareName(dst.name());
                    String srcBare = bareName(src.name());
                    if (dstBare.equals(cur) && !visited.contains(srcBare)) {
                        work.add(srcBare);
                    }
                    if (srcBare.equals(cur) && !visited.contains(dstBare)) {
                        work.add(dstBare);
                    }
                }
            }
        }
        return visited;
    }

    /** Strip a trailing {@code _<digits>} SSA suffix from
     *  a var name. {@code data_0} → {@code data},
     *  {@code data} → {@code data}, {@code call_123} →
     *  {@code call}. Used to match SSA-suffixed names
     *  against bare param names. */
    private static String bareName(String name) {
        int idx = name.lastIndexOf('_');
        if (idx > 0) {
            String tail = name.substring(idx + 1);
            if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                return name.substring(0, idx);
            }
        }
        return name;
    }

    /**
     * R44: resolve the set of possible callee names for
     * {@code call}. Returns the empty set if the call has
     * no callable target. The set can have more than one
     * entry when a function pointer aliases multiple
     * targets across the function (rare in Juliet but
     * possible in real C).
     *
     * <p>Path A — direct call (callee is a TacConst
     * string): a single-element set with the literal
     * callee name.</p>
     *
     * <p>Path B — function pointer (callee is a TacVar):
     * walk the Assign chain looking for
     * {@code funcPtr = <function-name>}. The source of
     * the Assign is a TacConst (the function name) when
     * the C source is
     * {@code void (*funcPtr)(int) = someFunc;} or
     * {@code funcPtr = someFunc;}. We follow up to N=4
     * hops to handle rename chains like
     * {@code funcPtr = tmp; tmp = someFunc;}.</p>
     */
    private static java.util.Set<String> resolveCalleeNames(
            TacInstruction.Call c, TacFunction fn) {
        // R294: the resolution moved to CalleeTargets, where the
        // allocator checker can use it too - a call through a function
        // pointer is invisible to every cross-function view that does
        // not resolve the pointer first.
        return CalleeTargets.resolveCalleeNames(c, fn);
    }

    private static String calleeOperandName(TacOperand calleeOp) {
        return CalleeTargets.operandName(calleeOp);
    }

    /**
     * R69: does the var {@code v} match any parameter in
     * {@code paramNames}? Uses the same prefix-with-underscore
     * convention TaintChecker uses in
     * {@code resolvesToParam}: the var's name is either the
     * bare param name (e.g. "data") or the bare name
     * followed by {@code _<digits>} (e.g. "data_0").
     */
    private static boolean matchesParam(TacOperand.TacVar v,
                                        Set<String> paramNames) {
        String n = v.name();
        if (paramNames.contains(n)) return true;
        for (String p : paramNames) {
            if (n.startsWith(p + "_")) return true;
        }
        return false;
    }

    /**
     * R69: return the bare param name that {@code v}
     * resolves to. Used to key the
     * {@code calleeFreesParam} map under a stable name so
     * the caller can look up by its own var name. The bare
     * name is whichever member of {@code paramNames} is a
     * prefix of {@code v.name()}.
     */
    private static String canonicalParamName(TacOperand.TacVar v,
                                              Set<String> paramNames) {
        String n = v.name();
        if (paramNames.contains(n)) return n;
        for (String p : paramNames) {
            if (n.startsWith(p + "_")) return p;
        }
        return n;
    }

    /**
     * R385: is this call an allocation that NEEDS a free?
     *
     * <p>One reader for the shape.  A call is an allocation that needs
     * a free when it is in the {@code alloc} family and NOT in the
     * {@code no-free-needed} family - a stack allocation is reclaimed
     * when the frame returns, so it is never a leak.</p>
     *
     * <p>The checker asked that question in two places and the
     * returned-block summary asked only half of it: a stack allocation
     * that a callee handed back was taken for a heap block, and the
     * caller was reported for leaking it.</p>
     */
    static boolean isAllocNeedingFree(TacInstruction.Call c,
                                      Set<String> alloc,
                                      Set<String> noFreeNeeded) {
        return isAllocCall(c, alloc) && !isNoFreeNeededCall(c, noFreeNeeded);
    }

    /**
     * R388: the calls that allocate a block that has to be released.
     *
     * <p>The union of the {@code alloc} family with the
     * {@code resource.alloc} family: the family-tagged sub-families
     * ({@code file.alloc}, {@code handle.alloc}, {@code socket.alloc})
     * carry the per-call family info, and the union is what answers
     * "is this call an allocation".</p>
     *
     * @return the names of the allocating calls
     */
    private static Set<String> allocFamilySet() {
        Set<String> alloc = SinkFamilyRegistry.defaults().family("alloc");
        Set<String> resourceAlloc = SinkFamilyRegistry.defaults()
                .family("resource.alloc");
        if (resourceAlloc != null && !resourceAlloc.isEmpty()) {
            alloc = new HashSet<>(alloc);
            alloc.addAll(resourceAlloc);
        }
        return alloc;
    }

    static boolean isAllocCall(TacInstruction.Call c, Set<String> alloc) {
        String name = calleeOperandName(c.function());
        if (name == null) return false;
        // R15: case-insensitive prefix match. The C/C++ IR
        // builder preserves the original case of macro-
        // preserved callee names, and the Juliet harness uses
        // e.g. `realloc` (lowercase) as the C runtime
        // spelling, but a future C++ test might lower `new`
        // through a macro that emits uppercase variants. We
        // normalise both sides to lower case to be safe.
        String lower = name.toLowerCase(java.util.Locale.ROOT);
        while (lower.startsWith("_")) lower = lower.substring(1);
        for (String prefix : alloc) {
            String p = prefix.toLowerCase(java.util.Locale.ROOT);
            while (p.startsWith("_")) p = p.substring(1);
            if (lower.startsWith(p)) return true;
        }
        return false;
    }

    /**
     * R73: detect a {@code realloc} call by callee name.
     * The realloc family is special: it takes ownership of
     * the source pointer and returns a new pointer that may
     * be the same as the source (on success) or NULL (on
     * failure). The {@code x = realloc(x, ...)} self-
     * assignment is a leak risk on the failure path, see
     * {@code isAllocCall} for the related self-realloc
     * detection in {@code initFunction}.
     */
    private static boolean isRealloc(TacInstruction.Call c) {
        String name = calleeOperandName(c.function());
        if (name == null) return false;
        String lower = name.toLowerCase(java.util.Locale.ROOT);
        while (lower.startsWith("_")) lower = lower.substring(1);
        return lower.startsWith("realloc");
    }

    /** R73b: like {@link #isRealloc} but on a generic
     *  instruction. Used to filter chain-of-reallocs
     *  (the inner realloc's AllocInfo is itself a
     *  realloc, so flagging the outer realloc as
     *  self-realloc would double-count). */
    private static boolean isReallocInst(TacInstruction ins) {
        if (!(ins instanceof TacInstruction.Call c)) return false;
        return isRealloc(c);
    }

    /**
     * R73: walk forward from the realloc's result through
     * Cast and Assign hops to find the user-visible
     * destination. Returns the bare name of that var, or
     * {@code null} if the chain is broken (e.g. the
     * realloc result is used as an argument to another
     * call). The {@code visited} set bounds the walk.
     *
     * <p>The TAC emits the C source {@code x = realloc(x, M)}
     * as</p>
     * <pre>
     *   call_N = realloc(x_0, M)
     *   cast_M = (T) call_N
     *   x_1    = cast_M            // the user-visible dest
     * </pre>
     * so a single Cast hop followed by an Assign into the
     * named var is the common shape. The GOOD case writes
     * {@code tmpData = realloc(x, M)} — the Assign's target
     * is {@code tmpData}, a different bare name than
     * {@code x}. The walk follows the <em>uses</em> of
     * {@code start} (which is the realloc's result) as a
     * source operand, not its def. The bare-name
     * comparison is done by the caller on the returned
     * bare name vs. the source's bare name.</p>
     */
    private static String followReallocDest(
            TacFunction fn, TacOperand.TacVar start,
            TacInstruction.Call origin, java.util.Set<String> visited) {
        // Forward walk: from `start` (the Call's target
        // SSA var) to the user-visible destination. We
        // search for any instruction where `start` is
        // used as a *source* (RHS) operand, then take
        // the *target* (LHS) of that instruction as the
        // next step.
        if (start == null) return null;
        String key = start.name() + "#" + start.version();
        if (!visited.add(key)) return null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins == origin) continue; // skip the realloc call itself
                TacOperand.TacVar userDest = null;
                boolean isAssign = false;
                if (ins instanceof TacInstruction.Cast) {
                    TacInstruction.Cast ca =
                            (TacInstruction.Cast) ins;
                    if (operandIsVar(ca.source(), start)
                            && ca.target() instanceof TacOperand.TacVar cdst) {
                        // Cast result; recurse.
                        return followReallocDest(fn, cdst, origin, visited);
                    }
                } else if (ins instanceof TacInstruction.Assign) {
                    TacInstruction.Assign asg =
                            (TacInstruction.Assign) ins;
                    if (operandIsVar(asg.source(), start)
                            && asg.target() instanceof TacOperand.TacVar adst) {
                        // Assign: this is the
                        // user-visible destination.
                        return bareName(adst.name());
                    }
                } else if (ins instanceof TacInstruction.GetElementPtr) {
                    TacInstruction.GetElementPtr gep =
                            (TacInstruction.GetElementPtr) ins;
                    // GEP chains are not common on the
                    // realloc result; treat as a dead end.
                    for (TacOperand op : gep.indices()) {
                        if (operandIsVar(op, start)) return null;
                    }
                    if (operandIsVar(gep.base(), start)) return null;
                } else if (ins instanceof TacInstruction.Call) {
                    TacInstruction.Call other = (TacInstruction.Call) ins;
                    for (TacOperand arg : other.arguments()) {
                        if (operandIsVar(arg, start)) return null;
                    }
                }
            }
        }
        return null;
    }

    private static boolean operandIsVar(TacOperand op, TacOperand.TacVar v) {
        if (op instanceof TacOperand.TacVar tv) {
            return tv.name().equals(v.name()) && tv.version() == v.version();
        }
        return false;
    }

    /**
     * R73: walk back from a var's def chain to find a
     * previous heap allocation. Returns the {@link
     * AllocInfo} of the first alloc encountered, or
     * {@code null} if the var was assigned from a
     * literal (NULL) or from a non-alloc var.
     *
     * <p>The C source {@code data = NULL; data = realloc(data, M);}
     * lowers to</p>
     * <pre>
     *   data_0 = 0                // Assign TacConst 0
     *   data_1 = realloc(data_0, M)  // realloc's first arg is data_0
     * </pre>
     * Walking back from `data_0` finds the Assign with a
     * TacConst source (not an alloc), so we return null
     * and the self-realloc detection does NOT fire. This
     * filters the GOOD `realloc` first-alloc case.
     *
     * <p>The BAD C source {@code data = malloc(N); data = realloc(data, M);}
     * lowers to</p>
     * <pre>
     *   data_0 = cast_0 = (T*) malloc(N)   // alias closure → data_0 is alloc
     *   data_1 = realloc(data_0, M)
     * </pre>
     * Walking back from `data_0` finds the cast chain
     * leading to the malloc Call (which IS an alloc).
     * We return the malloc's AllocInfo and the
     * self-realloc detection fires.</p>
     */
    private static AllocInfo findSourceAlloc(
            TacFunction fn, TacOperand.TacVar start,
            java.util.Set<String> visited) {
        if (start == null) return null;
        String key = start.name() + "_" + start.version();
        if (!visited.add(key)) return null;
        // Look for the def of `start` (the
        // Assign / Cast / Call that produces this var).
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar insDst = null;
                if (ins instanceof TacInstruction.Assign asg
                        && asg.target() instanceof TacOperand.TacVar adst
                        && adst.name().equals(start.name())
                        && adst.version() == start.version()) {
                    insDst = adst;
                    // The Assign's source might be:
                    // - TacConst (NULL): not an alloc
                    // - TacVar: recurse
                    TacOperand src = asg.source();
                    if (src instanceof TacOperand.TacConst) return null;
                    if (src instanceof TacOperand.TacVar) {
                        TacOperand.TacVar srcVar = (TacOperand.TacVar) src;
                        return findSourceAlloc(fn, srcVar, visited);
                    }
                    return null;
                } else if (ins instanceof TacInstruction.Cast ca
                        && ca.target() instanceof TacOperand.TacVar cdst
                        && cdst.name().equals(start.name())
                        && cdst.version() == start.version()) {
                    insDst = cdst;
                    TacOperand src = ca.source();
                    if (src instanceof TacOperand.TacConst) return null;
                    if (src instanceof TacOperand.TacVar) {
                        TacOperand.TacVar srcVar = (TacOperand.TacVar) src;
                        return findSourceAlloc(fn, srcVar, visited);
                    }
                    return null;
                } else if (ins instanceof TacInstruction.Call ca
                        && ca.target() instanceof TacOperand.TacVar cdst
                        && cdst.name().equals(start.name())
                        && cdst.version() == start.version()) {
                    // Direct Call def: this is an alloc.
                    // We don't need to look up the
                    // AllocInfo here — return a synthetic
                    // marker that triggers selfRealloc.
                    // (We can't easily look up the info
                    // because myAllocs is keyed by bare
                    // name and the dest is `call_N`.)
                    return new AllocInfo(ca, FAMILY_HEAP);
                }
            }
        }
        return null;
    }

    private static Set<String> collectReturnedAddrs(TacFunction fn) {
        Set<String> out = new HashSet<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Return r
                        && r.value() instanceof TacOperand.TacVar v) {
                    // Walk the def-use chain: any Alloc / Call-alloc
                    // that produces `v` (or any Assign into v from
                    // another TacVar) is "returned".
                    for (TacBasicBlock b2 : fn.blocks()) {
                        for (TacInstruction i2 : b2.instructions()) {
                            TacOperand.TacVar dst = null;
                            TacOperand src = null;
                            if (i2 instanceof TacInstruction.Assign a) {
                                dst = a.target() instanceof TacOperand.TacVar
                                        ? (TacOperand.TacVar) a.target() : null;
                                src = a.source();
                            } else if (i2 instanceof TacInstruction.Cast ca) {
                                dst = ca.target() instanceof TacOperand.TacVar
                                        ? (TacOperand.TacVar) ca.target() : null;
                                src = ca.source();
                            } else if (i2 instanceof TacInstruction.Alloca al) {
                                dst = al.target();
                            } else if (i2 instanceof TacInstruction.Call ca
                                    && ca.target() instanceof TacOperand.TacVar) {
                                dst = (TacOperand.TacVar) ca.target();
                            }
                            if (dst != null && dst.name().equals(v.name())
                                    && dst.version() == v.version()) {
                                out.add(dst.name());
                                if (src instanceof TacOperand.TacVar sv) {
                                    out.add(sv.name());
                                }
                            }
                        }
                    }
                }
            }
        }
        return out;
    }
}
