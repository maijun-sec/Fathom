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

import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.ReferenceWrites;
import io.github.maijunsec.fathom.dfa.cg.CallSite;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.checkers.util.ParamUtil;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * CWE-457: use of uninitialized variable.
 *
 * <p>v2 (R8): recognise {@code Call(malloc)}, {@code Alloca}, and
 * {@code Assign}/{@code Cast} chains as initialisation sources.
 * The v1 path only treated {@code Store} as an initialisation,
 * which caused Juliet CWE-457 to report 0 TP, because Juliet
 * uses {@code malloc()} and stack arrays, not bare stores.</p>
 *
 * <p>v2 recognises four additional initialisation patterns:</p>
 * <ol>
 *   <li>{@code Call(dst = malloc(args))} — the alloc family
 *       initialises {@code dst}.</li>
 *   <li>{@code Call(dst = fread/fgets/recv/read/scanf)} — an
 *       output-buffer source.</li>
 *   <li>{@code Alloca(dst)} — the stack array is in scope
 *       from its allocation onward.</li>
 *   <li>{@code Assign/Cast(dst, src)} — initialisation
 *       propagates from {@code src}. Depth-limited.</li>
 * </ol>
 *
 * <p>Implementation note: we use traditional {@code instanceof}
 * + casts instead of pattern bindings of the form
 * {@code instanceof Foo f} for some nested cases, because
 * JDK 25's {@code javac --release 17} only supports
 * unconditional pattern bindings when the static type is
 * wider than the target type. {@code Alloca.target()} already
 * returns {@code TacOperand.TacVar} (no narrowing required),
 * so a direct cast is both clear and compatible.</p>
 *
 * <h2>R614: per-function index</h2>
 * <p>Until R614 this checker answered every "is this variable
 * initialised?" question by re-scanning the <em>whole</em> function
 * body, and the answer itself recursed through the definition
 * chain. On synthetic corpora (Juliet) the functions are small
 * enough for that to be harmless, but on real code it was fatal:
 * the end-to-end scan of zlib burned 330 s of CPU without emitting a
 * single finding (the SARIF file stayed empty) because a single
 * {@code initState} question cost O(instructions) body scans times
 * the depth cap of 10.</p>
 *
 * <p>R614 builds one {@link FnIndex} per function &mdash; a definition
 * map, an aggregate-consumer set, and the initialisation-evidence
 * graph &mdash; and answers every question from it in O(1). The
 * evidence graph is resolved by a shortest-path search whose weight
 * is the depth cost of each edge (one unit for a {@code Cast} /
 * {@code Assign} source, two for a merge incoming value &mdash; the
 * same accounting the old recursion did); a variable counts as
 * initialised when its distance to the nearest base case is within
 * {@link #MAX_INIT_CHAIN_DEPTH}. This is exactly what the recursive
 * formulation computed, so the R614 rewrite changes no verdicts
 * &mdash; only the cost of reaching them.</p>
 *
 * <h2>R447: the storage duration decides</h2>
 * <p>Pattern 2 (the call-argument pattern) used to ask "is the
 * argument <em>pointer-like</em>?".  That was a proxy for the
 * question it really meant to ask &mdash; "is this a local this
 * function owns, and did the function ever give it a value?" &mdash;
 * and the proxy was wrong in both directions.</p>
 *
 * <p>Wrong the first way: a <em>scalar</em> local that is never
 * written ({@code int x; use(x);}) is not pointer-like, so it was
 * never reported.  That is Juliet's CWE-457 {@code int} /
 * {@code long} / {@code int64_t} / {@code double} family - a local
 * of a scalar type that is read before it is written - and the whole
 * family was silent.</p>
 *
 * <p>Wrong the second way: a file-scope pointer ({@code char *g;
 * use(g);}) <em>is</em> pointer-like, so it was reported - although a
 * file-scope object has static storage duration and is therefore
 * zero-initialised, and reading it is defined behaviour.  A block
 * scope {@code static} pointer had the same problem.</p>
 *
 * <p>The real discriminator is the storage duration the front end
 * records for the declaration (R369's {@code localStorage()}): only
 * an <em>automatic</em> local can be uninitialised.  A file-scope
 * object and a block-scope {@code static} are zero-initialised, and
 * a parameter is initialised by the caller (the R174 C-ABI rule).</p>
 *
 * <p>The storage duration has a SECOND source, because a TAC that was
 * built by hand has no declaration table: the {@code Alloca} carries
 * the duration as a flag, and a slot that is not static is automatic.
 * The canonical CWE-457 shape - the promotion pass leaves a slot and
 * the UNINIT sentinel behind - is exactly such a TAC, and it has to
 * keep firing.</p>
 */
public class UninitializedReadChecker extends DfaChecker {

    private final FactKind uninitKind =
            FactKind.builder("Uninit")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();

    public UninitializedReadChecker() {
        declareKinds(uninitKind);
    }

    @Override public String id() { return "UninitRead"; }
    @Override public String description() {
        return "CWE-457: use of uninitialized variable";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }

    @Override public Set<FactKind> readKinds() { return Set.of(uninitKind); }

    @Override
    public void initFunction(DfaFunctionState fs) {
        // R614: build the per-function index once, here, so that the
        // per-instruction questions answered in initState are O(1).
        //
        // The pre-R614 code deferred this to "lazily inside
        // hasNoPriorInit" on the grounds that "functions are small
        // enough that a linear scan is cheaper than a cache". That
        // assumption only held for the synthetic corpora; on zlib a
        // single question cost O(instructions) body scans times the
        // depth cap of 10, and the whole scan produced nothing in
        // 330 s.
        indexOf(fs);
    }

    // ──────────────── R614: per-function index ────────────────

    /** R614: scratch key under which the per-function index is cached. */
    private static final String INDEX_KEY = "UninitRead.index";

    /**
     * R614: how many depth units a definition chain may spend before the
     * variable counts as uninitialised.
     *
     * <p>This is the pre-R614 recursion depth cap, kept verbatim so
     * that the R614 rewrite produces the same verdicts: the old code
     * answered "initialised" exactly when a chain led from the
     * variable to a base case within this budget.</p>
     *
     * <p>The budget is spent unevenly, and the R614 rewrite has to
     * reproduce that: a {@code Cast} / {@code Assign} edge costs one
     * unit (the old code recursed with {@code depth + 1}), but a
     * {@code Phi} / {@code LoopPhi} edge costs <em>two</em> (the old
     * code called {@code anyIncomingInitialised(depth + 1)}, which in
     * turn recursed with {@code depth + 1}). A uniform hop count
     * would therefore disagree with the old code on a chain of six
     * or more merges.</p>
     */
    private static final int MAX_INIT_CHAIN_DEPTH = 10;

    /**
     * R614: depth cost of a {@code Cast} / {@code Assign} edge.
     */
    private static final int EDGE_COST_DIRECT = 1;

    /**
     * R614: depth cost of a {@code Phi} / {@code LoopPhi} edge.
     */
    private static final int EDGE_COST_MERGE = 2;

    /**
     * R614: the facts about one function that the uninitialised-read
     * analysis needs, computed once and then read many times.
     */
    private static final class FnIndex {

        /** Variable name &rarr; the instruction that defines it. */
        final Map<String, TacInstruction> defByName = new HashMap<>();

        /**
         * Names consumed as an aggregate: the {@code aggregate} of an
         * {@code ExtractValue} or the {@code base} of a
         * {@code MemberLoad}. Used as the "is this a struct / array
         * read?" heuristic.
         */
        final Set<String> aggregateConsumers = new HashSet<>();

        /**
         * Root variable &rarr; the field indices written by an
         * {@code InsertValue} on that root. Used by the field-sensitive
         * CWE-457 check.
         */
        final Map<TacOperand.TacVar, Set<Integer>> insertedFields = new HashMap<>();

        /**
         * Variable name &rarr; the names it derives its value from
         * (the source of a {@code Cast} / {@code Assign}, or the
         * incoming values of a {@code Phi} / {@code LoopPhi}), each
         * with the depth cost of that edge.
         */
        final Map<String, Map<String, Integer>> sources = new HashMap<>();

        /**
         * The variables proven initialised: those whose definition
         * chain reaches a base case within the
         * {@link #MAX_INIT_CHAIN_DEPTH} depth budget.
         */
        final Set<String> initialized = new HashSet<>();

        /**
         * R447: the locals this function hands to a callee that writes
         * THROUGH the reference parameter the argument is bound to.
         *
         * <p>The write lands in the caller's object, so the value the
         * caller reads afterwards is the callee's business, not the
         * caller's: a local that a callee may have written is not a
         * local the caller can call uninitialised.</p>
         */
        final Set<String> writtenThrough = new HashSet<>();
    }

    /**
     * R614: the per-function index, built on first use and cached on
     * the function state.
     */
    private static FnIndex indexOf(DfaFunctionState fs) {
        return fs.scratch(INDEX_KEY, FnIndex.class, () -> buildIndex(fs));
    }

    /**
     * R614: build the per-function index.
     *
     * <p>Three passes:</p>
     * <ol>
     *   <li>the definition map (first definition per name, matching the
     *       scan order the old {@code findDefinition} used), the
     *       aggregate-consumer set, and the initialisation evidence
     *       (base cases + definition-chain edges);</li>
     *   <li>the field-write map, which needs the definition map to
     *       resolve a variable's root;</li>
     *   <li>the breadth-first search that turns the evidence graph
     *       into the set of initialised variables.</li>
     * </ol>
     */
    private static FnIndex buildIndex(DfaFunctionState fs) {
        return buildIndex(fs.function(), fs);
    }

    /**
     * R447: the index of a function that has no call graph to consult
     * (the equivalence test's hook builds one on its own).
     */
    private static FnIndex buildIndex(TacFunction fn) {
        return buildIndex(fn, null);
    }

    /**
     * R447: the call sites of the function being indexed, by
     * instruction.
     *
     * <p>The call graph is the ONE resolver of "which function does
     * this call reach", and the checker has to agree with it: a
     * call-graph-wide name lookup would answer a different question
     * than the one the rest of the engine asks.</p>
     */
    private static Map<TacInstruction, List<CallSite>> callSitesOf(
            DfaFunctionState fs) {
        Map<TacInstruction, List<CallSite>> out = new HashMap<>();
        if (fs == null || fs.callGraph() == null) return out;
        for (CallSite site : fs.callGraph().callSitesFrom(fs.functionId())) {
            TacInstruction ins = site.callInstruction();
            if (ins == null) continue;
            out.computeIfAbsent(ins, k -> new ArrayList<>()).add(site);
        }
        return out;
    }

    /**
     * R447: does the callee of {@code c} write through the reference
     * parameter that {@code c}'s argument at {@code argIndex} is bound
     * to?
     *
     * <p>The binding is by POSITION: the argument at index i is the
     * callee's formal parameter i.  The callee's statement about itself
     * ({@link ReferenceWrites}) says whether that parameter is written
     * through.</p>
     *
     * <p>A callee the program does not contain - a library function, an
     * unresolved indirect call - is taken to take its arguments BY
     * VALUE: the C ABI passes them by value, and a C++ reference
     * parameter needs a function of the program, which the program
     * would then contain.  So an unknown callee cannot write through
     * the caller's variable, and the caller's variable stays
     * uninitialised.</p>
     */
    private static boolean calleeWritesThrough(DfaFunctionState fs,
                                                Map<TacInstruction, List<CallSite>> sites,
                                                TacInstruction.Call c,
                                                int argIndex) {
        if (fs == null || sites == null) return false;
        List<CallSite> at = sites.get(c);
        if (at == null) return false;
        for (CallSite site : at) {
            for (GlobalFunctionId id : site.candidates()) {
                TacFunction callee = fs.store().function(id).orElse(null);
                if (callee == null) continue;
                if (ReferenceWrites.writesThrough(callee, argIndex)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * R614: build the per-function index.
     *
     * @param fn the function
     * @param fs the function's state, or null when there is no call
     *           graph to consult
     */
    private static FnIndex buildIndex(TacFunction fn,
                                      DfaFunctionState fs) {
        FnIndex idx = new FnIndex();
        Map<TacInstruction, List<CallSite>> sites = callSitesOf(fs);
        Set<String> alloc = SinkFamilyRegistry.defaults().family("alloc");

        Set<String> baseCases = new HashSet<>();
        Set<String> allocaNames = new HashSet<>();
        Set<String> uninitSentinels = new HashSet<>();
        List<TacInstruction.InsertValue> inserts = new ArrayList<>();

        // R237: the receiver of a member function is initialised by the
        // caller, exactly like a parameter.  It is not one of the
        // declared parameters - the arguments are bound to those by
        // position - so the rule that skips the parameters has to be
        // extended to it, or every read of a member of `this` would be
        // reported as a read of an uninitialised object.
        TacOperand.TacVar receiver = fn.receiverParameter();
        if (receiver != null) {
            baseCases.add(receiver.name());
        }

        // R238: the objects that `new` allocated.  A member call on one
        // of them is the constructor, and the constructor is what fills
        // the object in - so a member of it is not an uninitialised
        // read.  Without this, every read of a member of a freshly
        // allocated object was reported as a read of an uninitialised
        // object, because the object lives in memory now and the read
        // goes through it.
        Set<String> allocated = new HashSet<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Alloc al) {
                    allocated.add(((TacOperand.TacVar) al.target()).name());
                }
            }
        }

        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                // Definition map: the first instruction that targets a
                // name wins, exactly like the old linear findDefinition.
                TacOperand target = insTarget(ins);
                if (target instanceof TacOperand.TacVar tv) {
                    idx.defByName.putIfAbsent(tv.name(), ins);
                }
                // Aggregate consumers.
                if (ins instanceof TacInstruction.ExtractValue ev
                        && ev.aggregate() instanceof TacOperand.TacVar av) {
                    idx.aggregateConsumers.add(av.name());
                }
                if (ins instanceof TacInstruction.MemberLoad ml
                        && ml.base() instanceof TacOperand.TacVar bv) {
                    idx.aggregateConsumers.add(bv.name());
                }
                // An explicit write initialises the variable.
                if (ins instanceof TacInstruction.Store st
                        && st.address() instanceof TacOperand.TacVar sv) {
                    baseCases.add(sv.name());
                }
                // A stack slot exists; it only counts as an
                // initialisation when the variable is never assigned
                // the UNINIT sentinel afterwards.
                if (ins instanceof TacInstruction.Alloca a) {
                    allocaNames.add(a.target().name());
                }
                // malloc / calloc / ... and the output-buffer sources
                // initialise their result variable.
                if (ins instanceof TacInstruction.Call c
                        && c.target() instanceof TacOperand.TacVar dst) {
                    String callee = calleeNameOf(c.function());
                    if (matchesAnyPrefix(callee, alloc) || isOutputBufferSource(callee)) {
                        baseCases.add(dst.name());
                    }
                }
                // R238: a member call works on the object the receiver
                // names.  When that object is one `new` allocated, the
                // call is the constructor - and the constructor is what
                // initialises the object.
                if (ins instanceof TacInstruction.Call c
                        && c.receiver() instanceof TacOperand.TacVar rv
                        && allocated.contains(rv.name())) {
                    baseCases.add(rv.name());
                }
                // R447: the callee may write THROUGH a reference
                // parameter, and that write lands in the caller's
                // object.  The argument at position i is the callee's
                // formal parameter i.
                if (ins instanceof TacInstruction.Call c) {
                    List<TacOperand> args = c.arguments();
                    for (int i = 0; i < args.size(); i++) {
                        if (!(args.get(i) instanceof TacOperand.TacVar av)) {
                            continue;
                        }
                        if (calleeWritesThrough(fs, sites, c, i)) {
                            idx.writtenThrough.add(av.name());
                        }
                    }
                }
                // Cast / Assign: a constant initialiser, or a value
                // derived from another variable.
                if (ins instanceof TacInstruction.Cast ca
                        && ca.target() instanceof TacOperand.TacVar cd) {
                    if (ca.source() instanceof TacOperand.TacConst tc) {
                        if (tc.value() != TacOperand.TacConst.UNINIT) {
                            baseCases.add(cd.name());
                        }
                    } else if (ca.source() instanceof TacOperand.TacVar cs) {
                        addSource(idx, cd.name(), cs.name(), EDGE_COST_DIRECT);
                    }
                }
                if (ins instanceof TacInstruction.Assign asg
                        && asg.target() instanceof TacOperand.TacVar ad) {
                    if (asg.source() instanceof TacOperand.TacConst tc) {
                        if (tc.value() == TacOperand.TacConst.UNINIT) {
                            uninitSentinels.add(ad.name());
                        } else {
                            baseCases.add(ad.name());
                        }
                    } else if (asg.source() instanceof TacOperand.TacVar as) {
                        addSource(idx, ad.name(), as.name(), EDGE_COST_DIRECT);
                    }
                }
                // A merge inherits from its incoming values.
                if (ins instanceof TacInstruction.Phi ph
                        && ph.target() instanceof TacOperand.TacVar pd) {
                    addIncoming(idx, pd.name(), ph.incoming());
                }
                if (ins instanceof TacInstruction.LoopPhi lp
                        && lp.target() instanceof TacOperand.TacVar ld) {
                    addIncoming(idx, ld.name(), lp.incoming());
                }
                if (ins instanceof TacInstruction.InsertValue iv) {
                    inserts.add(iv);
                }
            }
        }

        // An Alloca without an UNINIT sentinel counts as an
        // initialisation; the old code returned "initialised" for it.
        for (String name : allocaNames) {
            if (!uninitSentinels.contains(name)) {
                baseCases.add(name);
            }
        }

        // Pass 2: the field-write map. Needs the definition map to
        // resolve a variable's root.
        for (TacInstruction.InsertValue iv : inserts) {
            if (iv.indices() == null || iv.indices().isEmpty()) continue;
            if (!(iv.aggregate() instanceof TacOperand.TacVar ivAgg)) continue;
            TacOperand.TacVar root = findVarRoot(idx, ivAgg);
            if (root == null) continue;
            idx.insertedFields
               .computeIfAbsent(root, k -> new HashSet<>())
               .add(iv.indices().get(0));
        }

        // Pass 3: resolve the evidence graph.
        //
        // Reverse edges: source name -> the names derived from it,
        // each with the depth cost of that edge.
        Map<String, Map<String, Integer>> edgeCost = new HashMap<>();
        for (Map.Entry<String, Map<String, Integer>> e : idx.sources.entrySet()) {
            for (Map.Entry<String, Integer> s : e.getValue().entrySet()) {
                edgeCost.computeIfAbsent(s.getKey(), k -> new HashMap<>())
                        .put(e.getKey(), s.getValue());
            }
        }
        idx.initialized.addAll(resolveReachable(baseCases, edgeCost));
        return idx;
    }

    /**
     * The names whose definition chain reaches one of the base cases
     * within the depth budget.
     *
     * <p>Shortest path from every variable to its nearest base case,
     * where the path weight is the depth cost of the edges. The
     * weights are 1 (a Cast / Assign source) and 2 (a merge
     * incoming value), so a bucketed Dijkstra over the depth budget
     * is exact and cheap.</p>
     */
    private static Set<String> resolveReachable(Set<String> baseCases,
                                                Map<String, Map<String, Integer>> edgeCost) {
        Map<String, Integer> distance = new HashMap<>();
        List<List<String>> buckets = new ArrayList<>();
        for (int i = 0; i <= MAX_INIT_CHAIN_DEPTH; i++) {
            buckets.add(new ArrayList<>());
        }
        for (String b : baseCases) {
            if (distance.putIfAbsent(b, 0) == null) {
                buckets.get(0).add(b);
            }
        }
        for (int d = 0; d <= MAX_INIT_CHAIN_DEPTH; d++) {
            for (String s : buckets.get(d)) {
                Integer known = distance.get(s);
                if (known == null || known != d) continue; // stale entry
                Map<String, Integer> back = edgeCost.get(s);
                if (back == null) continue;
                for (Map.Entry<String, Integer> e : back.entrySet()) {
                    int nd = d + e.getValue();
                    if (nd > MAX_INIT_CHAIN_DEPTH) continue;
                    Integer old = distance.get(e.getKey());
                    if (old == null || nd < old) {
                        distance.put(e.getKey(), nd);
                        buckets.get(nd).add(e.getKey());
                    }
                }
            }
        }
        return distance.keySet();
    }

    /**
     * R614: record that {@code derived} takes its value from
     * {@code source}, at the given depth cost.
     */
    private static void addSource(FnIndex idx, String derived, String source,
                                  int cost) {
        idx.sources.computeIfAbsent(derived, k -> new HashMap<>())
                  .merge(source, cost, Math::min);
    }

    /**
     * R614: record the incoming values of a merge.
     *
     * <p>A merge edge costs two depth units, not one: the pre-R614
     * recursion reached the incoming value through two nested
     * {@code depth + 1} steps.</p>
     */
    private static void addIncoming(FnIndex idx, String target,
                                    List<TacInstruction.Phi.Incoming> incoming) {
        if (incoming == null) return;
        for (TacInstruction.Phi.Incoming inc : incoming) {
            if (inc.source() instanceof TacOperand.TacVar src) {
                addSource(idx, target, src.name(), EDGE_COST_MERGE);
            }
        }
    }

    @Override
    public void checkState(DfaState s, FindingReporter reporter) {
        if (!s.hasAnnotation(uninitKind)) return;
        TacInstruction ins = s.instruction();
        String descr;
        if (ins instanceof TacInstruction.Load ld) {
            descr = "load from uninitialized local: " + ld.address();
        } else if (ins instanceof TacInstruction.Call c) {
            descr = "call passes uninitialized local to " + calleeNameOf(c.function());
        } else if (ins instanceof TacInstruction.MemberLoad ml) {
            descr = "member load from uninitialized local: " + ml.base();
        } else if (ins instanceof TacInstruction.ExtractValue ev) {
            descr = "field access on uninitialized local: " + ev.aggregate();
        } else {
            descr = "use of uninitialized value";
        }
        reporter.report(new Finding(
                Finding.Kind.UNINITIALISED_READ,
                defaultSeverity(),
                descr,
                s.functionState().function(), ins, null, null,
                findingRuleId()));
    }

    @Override
    public void initState(DfaState s) {
        TacInstruction ins = s.instruction();
        // R614: one per-function index, built once and cached on the
        // function state. Every question below is answered from it, so
        // the cost of initState no longer grows with the size of the
        // function body.
        FnIndex index = indexOf(s.functionState());
        // Pattern 1: load from an uninitialized address.
        if (ins instanceof TacInstruction.Load ld
                && ld.address() instanceof TacOperand.TacVar tv) {
            // R174 (2026-08-01): function parameters are
            // always initialised in the C ABI sense — the
            // caller passes a value (or, for the no-arg
            // case, the callee declares `int x;` style
            // which is *its* responsibility, not this
            // Load's). Recognising this lets us drop
            // 100+ FPs on zlib's struct-pointer params
            // (e.g. `zi_0` in inflate.c, `s_0` in deflate.c)
            // without losing the CWE-457 bad pattern
            // (Load of a *local* that's never stored).
            if (isParameter(s.functionState().function(), tv)) {
                return; // function param: always defined at the Load site
            }
            // R88D-3 (2026-07-23): field-sensitive skip
            // for struct-field reads. The CWE-457
            // struct_array_* family
            //   data[i].intOne = i;
            //   printIntLine(data[i].intOne);
            // lowers to Load(GEP) on both sides. The Load
            // of a GEP that targets a struct / array field
            // is fine for field-level tracking; the
            // field-sensitive ExtractValue check (Pattern
            // 4) is the right place to flag field uninit.
            // Without this, every struct field access
            // produces a spurious "load from uninitialised
            // gep" finding and the field-sensitive fix in
            // Pattern 4 never runs.
            //
            // Primitive types (int, double, char, ...) read
            // the whole value via the Load; for those, the
            // Load is the actual read site and we still
            // need to fire when the underlying Alloca has
            // never been stored to. The split:
            //   * Load of a struct / array (ExtractValue
            //     follows) → don't fire here, let Pattern
            //     4 do the field-level check.
            //   * Load of a primitive (no ExtractValue)
            //     → fire if the underlying Alloca has no
            //     prior Store.
            if (isLoadOfStructOrArray(index, ld)) {
                return; // let Pattern 4 do the field check
            }
            // R174 (2026-08-01): GEP-on-init-base skip.
            // `int x = arr[i]` where `arr` is a function
            // param lowers to Load(gep_0, ...); the
            // gep_0 result inherits `arr`'s init status
            // (the address, not the pointee, is what's
            // being read). Without this, every `arr[i]`
            // read in zlib triggers an uninit FP.
            if (isGepOnInit(index, s.functionState().function(), tv, 0)) {
                return; // GEP result of an init base: defined
            }
            if (hasNoPriorInit(index, tv)) {
                s.annotate(uninitKind);
            }
            return;
        }
        // Pattern 2 (R8): call a function whose first argument
        // is an uninitialized pointer. Juliet's
        // `printLine(data)` (where `data` is a local never
        // written) is the canonical CWE-457 bad pattern; it
        // lowers to `Call(printLine, data)`, where the first
        // pointer-typed argument is `data`.
        //
        // R174 (2026-08-01): skip function parameters.
        // `fprintf(file, ...)` and `free(p)` and `strcpy(dst,
        // src)` are the dominant zlib false-positive
        // patterns: zlib calls a library function passing
        // a struct-pointer param (file, state, window) that
        // is initialised at the call site. The previous
        // code flagged the param as uninit because the
        // param has no Alloca / no Store / no
        // Call(malloc) in the callee (the param is
        // initialised by the *caller*, which is outside
        // the callee's lexical view). Recognising params
        // as initialised by ABI cuts ~150 zlib FPs while
        // preserving the CWE-457 canonical bad pattern
        // (a *local* `data` that's never written is
        // still uninit because it's not in the param
        // list).
        //
        // R447: the question is no longer "is the argument
        // pointer-like?" but "is it a local with automatic
        // storage that this function never initialises?" -
        // see {@link #isUninitialisedLocal} and the class
        // comment.
        if (ins instanceof TacInstruction.Call c) {
            TacOperand first = c.arguments().isEmpty() ? null : c.arguments().get(0);
            if (first instanceof TacOperand.TacVar fv
                    && isUninitialisedLocal(s.functionState().function(),
                            index, fv)) {
                s.annotate(uninitKind);
            }
        }
        // Pattern 3 (R6): member-load from an uninitialized
        // struct/aggregate. Juliet's
        //   twoIntsStruct data;
        //   printIntLine(data.intOne);
        // lowers to `MemberLoad(target, data, "intOne")`,
        // whose base is the never-written local `data`.
        // Without this pattern the CWE-457 single-struct
        // family (struct_01..18 / 31..65b) silently scores
        // 0 TP.
        if (ins instanceof TacInstruction.MemberLoad ml) {
            TacOperand base = ml.base();
            if (base instanceof TacOperand.TacVar bv) {
                if (hasNoPriorInit(index, bv)) {
                    s.annotate(uninitKind);
                }
            }
        }
        // Pattern 4 (R6): extract-value from an uninitialized
        // aggregate. The IR builder lowers `data.intOne` to
        // `ExtractValue(target, data, idx)` on some code paths
        // instead of `MemberLoad` — both forms are covered.
        //
        // R88D-3 (2026-07-23): field-sensitive check before
        // reporting. The CWE-457 struct_array_partial_init
        // goodG2B body
        //   twoIntsStruct data[10];
        //   for (i=0; i<10; i++) {
        //       data[i].intOne = i;
        //       data[i].intTwo = i;
        //   }
        //   for (i=0; i<10; i++) {
        //       printIntLine(data[i].intOne);  // FP without
        //                                       // field check
        //   }
        // lowers to a `Load → ExtractValue(0) → Call` chain
        // and the v1 R6 check reports every `intOne` read
        // as uninit (because the aggregate is the result of
        // an untracked Load). The v1 R6 didn't track struct
        // field writes, so even though the for-loop writes
        // to field 0 via `Load → InsertValue(0) → Nop`, the
        // checker never saw the field as initialised. The
        // R88D-3 fix scans the function for any
        // {@code InsertValue} whose first index matches the
        // field being read AND whose aggregate's def chain
        // leads back to the same root variable as the
        // ExtractValue's aggregate. If a match is found,
        // the field is initialised at every reachable path
        // (we don't attempt to model loop bounds; the
        // CWE-457 struct_array_partial_init bad pattern
        // that writes only a prefix is a known FN cost of
        // this field-sensitive relaxation).
        //
        // R174 (2026-08-01): function parameters are
        // always initialised (C ABI); zlib's struct-pointer
        // params (`zi_0`, `s_0`, `log_0`, `in_0`) are the
        // canonical case. The R88D-3 field-sensitive walk
        // still has to consider the aggregate's root init
        // status; the previous code reported the field as
        // uninit because the Load of a parameter from the
        // stack frame's "no Alloca, no Store" case falls
        // into the uninit branch of {@code hasNoPriorInit}.
        if (ins instanceof TacInstruction.ExtractValue ev) {
            TacOperand agg = ev.aggregate();
            if (agg instanceof TacOperand.TacVar av) {
                if (isParameter(s.functionState().function(), av)) {
                    return; // function param: aggregate is always defined
                }
                // R607: `p->x` now lowers to `Load(p)` followed by
                // `ExtractValue(load_result, [i])`, so the aggregate
                // is the loaded struct value rather than the pointer
                // parameter. The R174 rule ("a function parameter is
                // always initialised — C ABI") still applies: look
                // through the Load and suppress when its address is a
                // parameter.
                if (isLoadOfParameter(index, s.functionState().function(), av)) {
                    return; // struct-pointer param: pointee is defined by contract
                }
                if (hasNoPriorInit(index, av)) {
                    if (isStructFieldInitializedInFunction(
                            index, av,
                            ev.indices())) {
                        // field was written in this function.
                    } else {
                        s.annotate(uninitKind);
                    }
                }
            }
        }
    }

    /**
     * R607: is {@code v} the result of a {@code Load} whose address is a
     * function parameter? That is the shape {@code p->field} now lowers
     * to, and the R174 "parameters are always initialised" rule applies
     * to the pointee as well.
     */
    private static boolean isLoadOfParameter(FnIndex index, TacFunction fn,
                                            TacOperand.TacVar v) {
        TacInstruction def = index.defByName.get(v.name());
        if (!(def instanceof TacInstruction.Load ld)) return false;
        if (!(ld.address() instanceof TacOperand.TacVar addr)) return false;
        return isParameter(fn, addr);
    }

    /**
     * R88D-3: was any field in {@code indices} written to a
     * struct loaded from the same root as {@code aggregate}?
     * Walks the def chain of {@code aggregate} to find the
     * underlying alloca/var, then scans the function for an
     * {@code InsertValue} instruction whose first index
     * matches any index in {@code indices} and whose
     * aggregate's def chain also leads to the same root.
     *
     * <p>This is intentionally permissive: any matching
     * {@code InsertValue} in the function (in any block,
     * under any control flow) suppresses the uninit
     * finding. The CWE-457 partial_init bad case (which
     * writes only a prefix of an array via a bounded loop)
     * is a known FN cost of this relaxation &mdash; we
     * don't model loop bounds, so the prefix-writes are
     * indistinguishable from the full-writes. The
     * trade-off is documented in the R88D-3 doc.</p>
     */
    private static boolean isStructFieldInitializedInFunction(
            FnIndex index, TacOperand.TacVar aggregate,
            List<Integer> indices) {
        if (indices == null || indices.isEmpty()) return false;
        TacOperand.TacVar aggRoot = findVarRoot(index, aggregate);
        if (aggRoot == null) return false;
        Set<Integer> written = index.insertedFields.get(aggRoot);
        if (written == null) return false;
        for (Integer i : indices) {
            if (written.contains(i)) return true;
        }
        return false;
    }

    /**
     * Walk back through Load / GetElementPtr / Assign /
     * Cast / MemberLoad / InsertValue to find the original
     * local that produced this value. Returns the
     * {@link TacOperand} whose def is an
     * {@link TacInstruction.Alloca} (or the terminal var
     * if the chain didn't resolve). Used by
     * {@link #isStructFieldInitializedInFunction} to match
     * the read and write sides of a struct field access.
     *
     * <p>For {@code InsertValue} the "value" operand is
     * the new field content (often a literal index var
     * in the Cwe-457 loop pattern), and the "aggregate"
     * is the struct being modified. The aggregate is
     * the side that carries the load-from-memory chain,
     * so we follow the aggregate.</p>
     */
    private static TacOperand.TacVar findVarRoot(
            FnIndex index, TacOperand.TacVar start) {
        if (start == null) return null;
        java.util.Set<String> visited = new java.util.HashSet<>();
        TacOperand.TacVar v = start;
        while (v != null && !visited.contains(v.name())) {
            visited.add(v.name());
            TacInstruction def = index.defByName.get(v.name());
            if (def == null) return v;
            if (def instanceof TacInstruction.Load ld
                    && ld.address() instanceof TacOperand.TacVar addr) {
                v = addr;
            } else if (def instanceof TacInstruction.GetElementPtr gep
                    && gep.base() instanceof TacOperand.TacVar base) {
                v = base;
            } else if (def instanceof TacInstruction.Assign a
                    && a.source() instanceof TacOperand.TacVar src) {
                v = src;
            } else if (def instanceof TacInstruction.Cast c
                    && c.source() instanceof TacOperand.TacVar src) {
                v = src;
            } else if (def instanceof TacInstruction.MemberLoad ml
                    && ml.base() instanceof TacOperand.TacVar base) {
                v = base;
            } else if (def instanceof TacInstruction.InsertValue iv
                    && iv.aggregate() instanceof TacOperand.TacVar agg) {
                // Follow the struct being modified, not the
                // value being inserted (the value is often
                // the loop index var and unrelated to the
                // root identity of the struct).
                v = agg;
            } else {
                return v;
            }
        }
        return v;
    }

    /**
     * R614: the single instruction whose {@code target()} equals
     * {@code v} is no longer looked up by scanning the body &mdash; it
     * is {@code FnIndex.defByName}, built once per function. The old
     * lookup matched by name only (without the SSA version), because
     * the def chain of the Juliet CWE-457 patterns stays within a
     * single SSA version of the local; the index keeps that
     * name-only matching.
     */

    private static TacOperand insTarget(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) return a.target();
        if (ins instanceof TacInstruction.BinaryOp b) return b.target();
        if (ins instanceof TacInstruction.UnaryOp u) return u.target();
        if (ins instanceof TacInstruction.Cast c) return c.target();
        if (ins instanceof TacInstruction.Load l) return l.target();
        if (ins instanceof TacInstruction.Alloca a) return a.target();
        if (ins instanceof TacInstruction.GetElementPtr g) return g.target();
        if (ins instanceof TacInstruction.ExtractValue e) return e.target();
        if (ins instanceof TacInstruction.InsertValue i) return i.target();
        if (ins instanceof TacInstruction.MemberLoad m) return m.target();
        if (ins instanceof TacInstruction.ArrayLoad al) return al.target();
        // R607: the merge Phi (R607 F2) and the loop-header LoopPhi
        // both DEFINE their target. Without them here,
        // {@code findDefinition} could not find the definition of a
        // merged variable, so the def chain stopped at the merge and
        // the variable looked like it had no definition at all.
        if (ins instanceof TacInstruction.Phi p) return p.target();
        if (ins instanceof TacInstruction.LoopPhi lp) return lp.target();
        return null;
    }

    /**
     * R88D-3 (2026-07-23): is {@code ld} a Load of a struct
     * or array? Heuristic: the Load's address type is
     * {@link io.github.maijunsec.fathom.tac.ir.TacType.Array} (e.g. for
     * {@code data[i]} where {@code data} is an array) or
     * the next user is an {@link TacInstruction.ExtractValue}
     * (e.g. for {@code data[i].intOne}). For primitive
     * reads (int / double / char scalars, no
     * ExtractValue consumer), returns false &mdash; the
     * Load is the read site and Pattern 1 still fires
     * when the underlying storage is uninitialised.
     */
    private static boolean isLoadOfStructOrArray(
            FnIndex index, TacInstruction.Load ld) {
        // Address-type heuristic: an Array / Pointer / Struct
        // address is a struct/array read.
        if (ld.address() instanceof TacOperand.TacVar addr) {
            io.github.maijunsec.fathom.tac.ir.TacType t = addr.type();
            if (t instanceof io.github.maijunsec.fathom.tac.ir.TacType.Array
                    || t instanceof io.github.maijunsec.fathom.tac.ir.TacType.Struct) {
                return true;
            }
        }
        // Use-site heuristic: the Load's result is later
        // consumed by an ExtractValue. R614: the consumer set is
        // precomputed per function, so this is a lookup instead of a
        // second scan of the whole body.
        TacOperand.TacVar target = ld.target() instanceof TacOperand.TacVar tv ? tv : null;
        if (target == null) return false;
        return index.aggregateConsumers.contains(target.name());
    }

    /**
     * R447: is {@code v} a local with automatic storage that this
     * function declares and never initialises?
     *
     * <p>Four facts decide it, and all four are in the IR:</p>
     * <ol>
     *   <li>a <em>parameter</em> is initialised by the caller (the
     *       R174 C-ABI rule) - so a parameter is never an
     *       uninitialised read;</li>
     *   <li>the <em>storage duration</em> the front end recorded for
     *       the declaration (R369's {@code localStorage()}) says
     *       whether the object is zero-initialised before the
     *       function starts.  Only an automatic local is; a
     *       file-scope object and a block-scope {@code static} are,
     *       and reading either is defined behaviour;</li>
     *   <li>the R296 {@code globalRefs()} table says whether the name
     *       denotes a <em>file-scope</em> object: a variable the
     *       function declares itself is never in it, so a hit there
     *       means the read is not of a local at all.  It is kept
     *       because it is the fact that says "the read is of a
     *       LOCAL", and the two vocabularies have to agree on which
     *       object a name denotes;</li>
     *   <li>the function's own <em>initialisation evidence</em>
     *       (R614's {@code FnIndex}) says whether the function ever
     *       gave the variable a value.</li>
     * </ol>
     */
    private static boolean isUninitialisedLocal(TacFunction fn,
                                                FnIndex index,
                                                TacOperand.TacVar v) {
        if (isParameter(fn, v)) return false;
        if (!hasAutomaticStorage(fn, index, v)) return false;
        if (fn.globalRefOf(v) != null) return false;
        // R447: a callee that writes THROUGH a reference parameter
        // writes the caller's object, so the value the caller reads
        // afterwards is not the caller's to judge.
        if (index.writtenThrough.contains(v.name())) return false;
        return hasNoPriorInit(index, v);
    }

    /**
     * R447: does {@code v} live in AUTOMATIC storage?
     *
     * <p>Two sources say so, and the first one that knows wins:</p>
     * <ol>
     *   <li>the front end's statement about the DECLARATION (R369's
     *       {@code localStorage()}): a block-scope {@code static} is
     *       not automatic, and a plain local is;</li>
     *   <li>the STACK SLOT: an {@code Alloca} carries the storage
     *       duration as a flag, and a slot that is not static is
     *       automatic.  This second source matters because a TAC that
     *       was built BY HAND - a test that pins a shape without a
     *       front end - has no declaration table at all, and the
     *       canonical CWE-457 shape
     *       ({@code char *data; printLine(data);} lowered by the
     *       promotion pass into a slot plus the UNINIT sentinel) is
     *       exactly such a TAC.</li>
     * </ol>
     *
     * <p>A name the declaration table does not know and that has no slot
     * is not automatic: "I do not know" has to stay "I do not know".</p>
     */
    private static boolean hasAutomaticStorage(TacFunction fn, FnIndex index,
                                               TacOperand.TacVar v) {
        TacFunction.StorageDuration storage = fn.localStorage().get(v.name());
        if (storage != null) {
            return storage == TacFunction.StorageDuration.AUTOMATIC;
        }
        TacInstruction def = index.defByName.get(v.name());
        return def instanceof TacInstruction.Alloca al && !al.staticLocal();
    }

    /**
     * R174 (2026-08-01): is {@code v} one of the function's
     * formal parameters? Function parameters are always
     * initialised by the C ABI — the caller passes a value
     * (or, for a struct/pointer param, a pointer to
     * caller-initialised storage). Recognising this lets
     * the uninit check skip ~250 zlib FPs (struct-pointer
     * params like {@code zi_0}, {@code s_0}, {@code log_0})
     * while still flagging local {@code int x;} style
     * uninit.
     *
     * <p>Name-only match: the SSA-versioned name
     * ({@code foo_0}) and the bare name ({@code foo}) are
     * checked. The CWE-457 canonical bad pattern writes
     * to a *local* of the same name as a param, but the
     * local is a different SSA version; matching by
     * name means we'd over-skip. The fix: match the
     * bare name plus the SSA version ({@code _0}
     * suffix). If the param is {@code foo_0} and the
     * local is {@code foo_1}, we don't skip.</p>
     */
    private static boolean isParameter(TacFunction fn, TacOperand.TacVar v) {
        // R176 follow-up: delegated to {@link ParamUtil#isParameterByFullName}
        // (shared with IntegerOverflow / Cwe476 / ReturnStackAddr).
        // Note: this checker requires a FULL-NAME match (no SSA
        // version stripping) because a param foo_0 must NOT
        // match a local foo_1 of the same logical name. See
        // ParamUtil javadoc for the rationale.
        return ParamUtil.isParameterByFullName(fn, v);
    }

    /**
     * R174 (2026-08-01): is {@code v} a GEP result whose base
     * is initialised? GEP ({@code &local.field} or
     * {@code &arr[i]}) inherits its base's init status:
     * if the base is a stack slot (function param or
     * Alloca-without-Store) the GEP result is well-defined
     * — the value is the address, not the pointee.
     * {@link #hasNoPriorInit} is called on the Load's
     * address operand, which for {@code int x = arr[i]}
     * is the GEP result {@code gep_0}; without this skip
     * we flag every {@code arr[i]} read as a use of
     * uninitialised memory even though {@code arr} is a
     * fully-initialised function param.
     *
     * <p>Implementation: walk back through any chain of
     * {@code GetElementPtr} instructions to the
     * underlying base, then defer to
     * {@link #hasNoPriorInit}. If the base is init, the
     * GEP result is init (the address, not the pointee,
     * is what's being read by a Load on a GEP result).
     * The "address-of" semantics here is the same
     * reasoning that makes the {@code &} operator in C
     * well-defined on any lvalue.</p>
     */
    private static boolean isGepOnInit(FnIndex index, TacFunction fn,
                                       TacOperand.TacVar v, int depth) {
        if (depth > 5) return false;  // chain cap — same as chase
        TacInstruction def = index.defByName.get(v.name());
        if (def == null) {
            // No def in this function: the var is a
            // function parameter (C ABI initialised). GEP
            // on a param is the &param+offset idiom — the
            // result is well-defined regardless of the
            // pointee's contents. This is the
            // `int x = arr[i]` zlib pattern, where
            // `arr` is a function param and `arr[i]`
            // lowers to `Load(gep(arr, i))`.
            return isParameter(fn, v);
        }
        if (def instanceof TacInstruction.GetElementPtr gep
                && gep.base() instanceof TacOperand.TacVar base) {
            // Recurse to the ultimate base of the GEP chain.
            if (isGepOnInit(index, fn, base, depth + 1)) return true;
            // Then check the base's own init status.
            return !hasNoPriorInit(index, base);
        }
        // GEP base resolved to a non-GEP def: that def's
        // init status determines the GEP result's.
        return !hasNoPriorInit(index, v);
    }

    /**
     * R614: is {@code v} free of any initialisation evidence?
     *
     * <p>The pre-R614 implementation answered this by scanning the
     * whole function body and then recursing through the definition
     * chain, with a hard depth cap of {@link #MAX_INIT_CHAIN_DEPTH}.
     * Unrolling that recursion shows it computed exactly one thing:
     * "does a definition chain lead from {@code v} to a base case
     * within the depth budget?" &mdash; a base case being an explicit
     * store, an allocating call, an output-buffer call, a constant
     * initialiser, or a stack slot that is never assigned the UNINIT
     * sentinel.</p>
     *
     * <p>R614 answers the same question from the precomputed
     * {@link FnIndex}: the breadth-first search in
     * {@link #buildIndex} measured the hop distance from every
     * variable to its nearest base case, and a variable is
     * initialised exactly when that distance is within the cap. The
     * verdicts are therefore identical; only the cost differs
     * (O(1) instead of O(instructions &times; depth) per question,
     * and the recursion &mdash; which on a cyclic CFG re-entered the
     * same variables over and over until the depth cap stopped it
     * &mdash; is gone entirely).</p>
     */
    private static boolean hasNoPriorInit(FnIndex index, TacOperand.TacVar v) {
        return !index.initialized.contains(v.name());
    }

    /**
     * R614: package-private hook for the equivalence test.
     *
     * <p>Returns the names of the variables the per-function index
     * proves initialised &mdash; the exact question the pre-R614
     * recursive formulation answered. The R614 test compares this
     * against a verbatim transcription of the old algorithm to prove
     * the rewrite changed no verdicts.</p>
     */
    static Set<String> initialisedNamesForTest(TacFunction fn) {
        return Set.copyOf(buildIndex(fn).initialized);
    }

    private static String calleeNameOf(TacOperand calleeOp) {
        if (calleeOp instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) {
            return s;
        }
        if (calleeOp instanceof TacOperand.TacVar tv) {
            String name = tv.name();
            int idx = name.lastIndexOf('_');
            if (idx > 0) {
                String tail = name.substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    return name.substring(0, idx);
                }
            }
            return name;
        }
        return null;
    }

    private static boolean matchesAnyPrefix(String name, Set<String> family) {
        if (name == null || family == null) return false;
        for (String prefix : family) {
            if (name.equals(prefix) || name.startsWith(prefix + "_")) return true;
        }
        return false;
    }

    /**
     * Output-buffer sources: APIs that write to the first
     * pointer argument.
     */
    private static boolean isOutputBufferSource(String calleeName) {
        if (calleeName == null) return false;
        return calleeName.equals("fread")
                || calleeName.equals("fgets")
                || calleeName.equals("recv")
                || calleeName.equals("read")
                || calleeName.equals("scanf")
                || calleeName.equals("sscanf")
                || calleeName.equals("fscanf")
                || calleeName.equals("recvfrom")
                || calleeName.equals("recvmsg")
                || calleeName.equals("readv")
                || calleeName.startsWith("recv_")
                || calleeName.startsWith("read_")
                || calleeName.startsWith("WSARecv");
    }
}

