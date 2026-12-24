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
package io.github.maijunsec.fathom.dfa.cg;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

import io.github.maijunsec.fathom.dfa.analyze.MemberCalls;
import io.github.maijunsec.fathom.dfa.analyze.ParamReads;

import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;

/**
 * Builds a {@link GlobalCallGraph} from a {@link GlobalTACStore}.
 *
 * <h2>Construction phases</h2>
 * <ol>
 *   <li><b>Walk every TU</b> &mdash; for each {@link TacFunction} in
 *       every {@link TUCatalogEntry}, scan every basic block. For each
 *       {@link TacInstruction.Call} /
 *       {@link TacInstruction.Invoke} /
 *       {@link TacInstruction.VariadicCall}, emit one
 *       {@link CallSite}.</li>
 *   <li><b>Resolve callees</b> &mdash; a {@code TacConst} callee is
 *       a direct call ({@code namespace = "inline", symbol = name});
 *       a {@code TacVar} callee is indirect
 *       ({@code namespace = "indirect", symbol = varName}).</li>
 *   <li><b>Materialize</b> &mdash; hand the call-site list to
 *       {@link ImmutableGlobalCallGraph}, which in a single pass
 *       budgets the forward/reverse maps, RPO, SCCs, entry points,
 *       and stats.</li>
 * </ol>
 *
 * <h2>Reuse</h2>
 * The builder is single-shot: it doesn't mutate the store, and the
 * produced graph is independent of any subsequent {@code register()}
 * calls on the store. To pick up more TUs after a build, call
 * {@link #build()} again for a fresh graph.
 */
public final class GlobalCallGraphBuilder {

    private final GlobalTACStore store;
    private final Set<GlobalFunctionId> extraNodes = new LinkedHashSet<>();
    /** Synthetic call sites injected by the test driver (or by future
     *  cross-TU analysis). They live alongside the real
     *  {@code Call}/{@code Invoke}/{@code VariadicCall} sites and
     *  are merged into the graph in {@link #build()}. */
    private final List<CallSite> syntheticSites = new ArrayList<>();
    /** R87B: classifier that recognises well-known C / C++ standard
     *  library functions. Calls to those names are tagged
     *  {@link CallSite.Kind#LIBRARY} and excluded from the closed
     *  graph's node set so the dataflow worklist doesn't analyse
     *  unmodelled printf / fopen / malloc bodies. */
    private final LibraryCallClassifier libraryClassifier = new LibraryCallClassifier();
    /** R87B: when {@code true}, calls to library functions are
     *  tagged {@link CallSite.Kind#LIBRARY} instead of the legacy
     *  INDIRECT / DIRECT-with-phantom-id behaviour. Default
     *  {@code false} so the R86 baseline (276 dfa unit tests, 35-CWE
     *  Juliet) keeps passing. */
    private boolean libraryClassificationEnabled = false;

    /** R261: the plug-in that decides which functions a call site can
     *  reach. Null means "exactly one callee per call site", which is
     *  the behaviour every measurement so far was taken against. A
     *  resolver only widens {@link CallSite#candidates()}; the graph's
     *  edges keep pointing at the selected callee, so a resolver
     *  cannot change the existing traversal. */
    private CallTargetResolver targetResolver;

    /** R261: when true, the graph's edges follow the candidate sets
     *  instead of the selected callee. Off by default: without a
     *  resolver the two are the same, and a resolver that widens the
     *  edges changes what an analysis reaches. */
    private boolean candidateEdges = false;

    public GlobalCallGraphBuilder(GlobalTACStore store) {
        this.store = Objects.requireNonNull(store, "store");
    }

    /** R261: install a resolver that decides which functions a call
     *  site can reach (a class-hierarchy dispatch, a reachability-driven
     *  dispatch, a points-to-driven dispatch). Without one the builder
     *  behaves exactly as before R261: one callee per call site, and
     *  the candidate set is that one callee. Returns {@code this}. */
    public GlobalCallGraphBuilder withTargetResolver(CallTargetResolver resolver) {
        this.targetResolver = resolver;
        return this;
    }

    /** R261: the resolver in use, or null. */
    public CallTargetResolver targetResolver() {
        return targetResolver;
    }

    /** R261: let the graph's edges follow the candidate sets.
     *
     * <p>With this on, the traversals (the reachable set, the reverse
     * postorder, the strongly connected components) reach every
     * function a call can reach, so an analysis sees the body of an
     * override it may run. With it off, the edges follow the selected
     * callee and the wider set is available through
     * {@link GlobalCallGraph#candidateCalleesOf} alone. Returns
     * {@code this}.</p>
     */
    public GlobalCallGraphBuilder withCandidateEdges(boolean enable) {
        this.candidateEdges = enable;
        return this;
    }

    /** R87B: expose the library classifier so callers can extend it
     *  (e.g. with project-specific helpers that should be treated
     *  as opaque library code). */
    public LibraryCallClassifier libraryClassifier() { return libraryClassifier; }

    /** R87B: toggle library-call classification. When on, calls to
     *  standard library functions are tagged
     *  {@link CallSite.Kind#LIBRARY} instead of the legacy indirect
     *  / direct-with-phantom-id behaviour. Returns {@code this}. */
    public GlobalCallGraphBuilder withLibraryClassification(boolean enable) {
        this.libraryClassificationEnabled = enable;
        return this;
    }

    /**
     * Register an extra node that the store doesn't know about (e.g. a
     * synthetic entry point or a C++ vtable slot). Returns {@code this}
     * for chaining.
     */
    public GlobalCallGraphBuilder addExtraNode(GlobalFunctionId id) {
        extraNodes.add(Objects.requireNonNull(id, "id"));
        return this;
    }

    /**
     * Inject a synthetic call edge between two functions. The
     * {@code caller} and {@code callee} ids can be any
     * {@link GlobalFunctionId}; the callee doesn't have to already be
     * in the store &mdash; it will be added to the node set
     * automatically. The edge carries no real
     * {@code TacInstruction.Call} (it doesn't exist in the underlying
     * IR); it's used to model external harness calls and
     * cross-TU entry-point wiring.
     *
     * <p>Nodes reachable from an external caller should be added
     * explicitly so the dataflow worklist can reach them; this is the
     * standard virtual-call resolution pattern (resolve via the class
     * hierarchy, or fall back to a conservative over-approximation
     * via the indirect-call family).</p>
     */
    public GlobalCallGraphBuilder addSyntheticCallSite(GlobalFunctionId caller,
                                                       GlobalFunctionId callee,
                                                       CallSite.Kind kind) {
        Objects.requireNonNull(caller, "caller");
        Objects.requireNonNull(callee, "callee");
        Objects.requireNonNull(kind, "kind");
        syntheticSites.add(new CallSite(caller, callee, null, kind));
        // Also ensure both endpoints show up as nodes so the
        // closed graph is well-formed.
        extraNodes.add(caller);
        extraNodes.add(callee);
        return this;
    }

    /**
     * Build the graph. Allocates O(V + E) memory: one record per
     * Call/Invoke/VariadicCall instruction, plus four edge maps,
     * RPO/SCC scratch state, and the stats value.
     */
    public GlobalCallGraph build() {
        // 1. Registration-ordered node list
        List<GlobalFunctionId> nodes = collectNodes();
        // 2. Call sites, in (TU, function, block, instruction) order
        List<CallSite> sites = new ArrayList<>(collectCallSites(nodes));
        // 2a. Append synthetic sites registered through
        //     addSyntheticCallSite(); the same merge logic below
        //     will pull their endpoints into the new node list.
        sites.addAll(syntheticSites);
        // 3. The IR may emit indirect calls (callee is a TacVar
        // holding a loaded function pointer). These callee ids
        // live in the "indirect" namespace and don't belong to the
        // store, so we add them to the node list now to keep the
        // graph closed.
        Set<GlobalFunctionId> newCallees = new LinkedHashSet<>();
        for (CallSite s : sites) {
            if (!nodes.contains(s.callee())) newCallees.add(s.callee());
        }
        if (!newCallees.isEmpty()) {
            List<GlobalFunctionId> merged = new ArrayList<>(nodes.size() + newCallees.size());
            merged.addAll(nodes);
            merged.addAll(newCallees);
            nodes = merged;
        }
        // 4. Hand off to the immutable implementation
        return new ImmutableGlobalCallGraph(store, nodes, sites, candidateEdges);
    }

    /** Test-visible: collect every function id the store knows about,
     *  plus any
     *  {@link #addExtraNode(GlobalFunctionId) extra node}. */
    List<GlobalFunctionId> collectNodes() {
        // Use the in-memory-style set: every (file, name) the store
        // exposes, in the order allFunctionIds() reports them. The
        // store's allFunctionIds() is already a Set; LinkedHashSet
        // gives us stable iteration.
        Set<GlobalFunctionId> nodes = new LinkedHashSet<>(store.allFunctionIds());
        nodes.addAll(extraNodes);
        return new ArrayList<>(nodes);
    }

    /** Visible for testing: walk every function, emit one
     *  {@link CallSite} per Call/Invoke/VariadicCall. */
    List<CallSite> collectCallSites(List<GlobalFunctionId> nodes) {
        // We iterate by canonical id (i.e. {@code store.allFunctionIds()}),
        // not by raw TU contents. The store deduplicates identical
        // function bodies across TUs (see InMemoryGlobalTACStore's
        // content-hash dedup) and re-uses the first-seen
        // {@code (file, name)} id as the canonical one. Iterating by
        // canonical id guarantees the caller's id matches the keys the
        // graph will be built from; iterating by raw {@code (file, name)}
        // would mismatch the second TU of any deduped function.
        Set<GlobalFunctionId> nodeSet = new LinkedHashSet<>(nodes);
        // R89-5: build the mangled-name secondary index. The key is
        // the bare-name mangled form
        // ({@code "foo(int, char*)"}), the value is the list of
        // GlobalFunctionIds whose TacFunction's
        // {@link TacFunction#mangledName()} starts with
        // {@code "foo(int, char*)"} — the qualified prefix is
        // intentionally not part of the index key because the IR
        // call site only carries the bare callee name and the
        // argument types; the namespace is disambiguated by
        // the {@code file:sourceFile} prefix on the id. The list
        // (rather than single id) lets multiple overloads
        // coexist; the resolver picks the first match (see
        // {@link #resolveByMangledName}).
        java.util.Map<String, java.util.List<GlobalFunctionId>> mangledIndex
                = buildMangledIndex();
        // R261: name -> the ids of every function with that name. The
        // resolver needs the whole set (a member call can reach an
        // override), and looking it up per call site would be O(F)
        // each time. Built once per graph.
        java.util.Map<String, java.util.List<GlobalFunctionId>> nameIndex =
                buildNameIndex(nodes);
        // R261: the merged class hierarchy. Only built when a
        // resolver is installed; without one there is nothing to
        // dispatch on and the walk would be wasted work.
        ClassHierarchyIndex hierarchy = targetResolver == null
                ? null : ClassHierarchyIndex.of(store);
        List<CallSite> out = new ArrayList<>();
        for (GlobalFunctionId caller : store.allFunctionIds()) {
            TacFunction fn = store.function(caller).orElse(null);
            if (fn == null) continue;
            // R348: what produced each variable of this function, so
            // a member call that goes through a member READ can be
            // named.  The map is per function - two functions can
            // share a variable name and define it differently.
            Map<String, TacInstruction> producers = ParamReads.producerMap(fn);
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (ins instanceof TacInstruction.Call c) {
                        addCallSite(caller, c.function(), ins,
                                MemberCalls.of(c, producers),
                                nodeSet, nameIndex,
                                hierarchy, out);
                        if (ins instanceof TacInstruction.Call cc) {
                            addMangledNameFallback(caller, cc, nodeSet,
                                    mangledIndex, nameIndex, hierarchy, out);
                        }
                    } else if (ins instanceof TacInstruction.Invoke iv) {
                        addCallSite(caller, iv.function(), ins, null,
                                nodeSet, nameIndex, hierarchy, out);
                    } else if (ins instanceof TacInstruction.VariadicCall vc) {
                        addCallSite(caller, vc.function(), ins, null,
                                nodeSet, nameIndex, hierarchy, out);
                    }
                }
            }
        }
        return out;
    }

    /**
     * R89-5: build the secondary index from the store. For every
     * function in the store, compute its
     * {@link TacFunction#mangledName()} and project it down to
     * the bare-name form (drop the namespace prefix and the
     * trailing {@code "::"}) so the key matches what a call
     * site (which has no qualified context) would produce.
     * The value is the list of GlobalFunctionIds; multiple
     * ids with the same mangled name are common in Juliet
     * (e.g. {@code badSink} exists in every family stem
     * with the same {@code (char*)} signature).
     */
    private java.util.Map<String, java.util.List<GlobalFunctionId>> buildMangledIndex() {
        java.util.Map<String, java.util.List<GlobalFunctionId>> idx =
                new java.util.LinkedHashMap<>();
        for (GlobalFunctionId fid : store.allFunctionIds()) {
            TacFunction fn = store.function(fid).orElse(null);
            if (fn == null) continue;
            String mangled = fn.mangledName();
            // Project qualifiedName(...) down to bareName(...).
            // The qualified name is "ns::foo", the mangled
            // name is "ns::foo(int, char*)". The bare
            // form is "foo(int, char*)". Find the
            // first '(' and take the substring before it
            // as the bare name to replace.
            int paren = mangled.indexOf('(');
            if (paren < 0) continue;
            String bareName = fn.name();
            String bareKey = bareName + mangled.substring(paren);
            idx.computeIfAbsent(bareKey, k -> new java.util.ArrayList<>())
                    .add(fid);
        }
        return idx;
    }

    /**
     * R89-5: if the primary {@link #addCallSite} resolution
     * did not find a real match (the bare-name lookup
     * returned null), try the mangled-name index. This
     * path is the cross-TU overload disambiguator: when
     * multiple functions share the same bare leaf name
     * but have different parameter types, the IR callee
     * operand is the same bare string in every case, so
     * the bare-name lookup is ambiguous. The mangled-name
     * lookup, driven by the call's argument types, picks
     * the right overload. If the primary path already
     * resolved the call, this method is a no-op.
     *
     * <p>The fallback emits a
     * {@link CallSite.Kind#DIRECT} site at the matched
     * overload's id. If the index has no match, no site
     * is added (the primary path's phantom call stays as
     * the only site for that call instruction).</p>
     */
    private void addMangledNameFallback(
            GlobalFunctionId caller,
            TacInstruction.Call c,
            Set<GlobalFunctionId> nodeSet,
            java.util.Map<String, java.util.List<GlobalFunctionId>> mangledIndex,
            java.util.Map<String, java.util.List<GlobalFunctionId>> nameIndex,
            ClassHierarchyIndex hierarchy,
            List<CallSite> sink) {
        TacOperand calleeOp = c.function();
        if (!(calleeOp instanceof TacOperand.TacConst tc)) return;
        Object v = tc.value();
        if (!(v instanceof String s) || s.isBlank()) return;
        // The primary path already tried the bare-name
        // lookup. If it succeeded, the call site's
        // existing entry in `sink` already points at the
        // right id. We only act when the primary path
        // would have fallen back to the phantom
        // ("inline", s) id, which means the bare-name
        // lookup found nothing. We detect that by
        // checking whether the most recent sink entry
        // for this exact call instruction points at a
        // phantom; if not, the primary path already
        // resolved the call.
        if (!sink.isEmpty()) {
            CallSite last = sink.get(sink.size() - 1);
            if (last.callInstruction() == c
                    && !last.callee().symbol().equals(s)) {
                return;
            }
            if (last.callInstruction() == c
                    && last.callee().symbol().equals(s)) {
                // primary path produced a phantom
                // (bare-name miss). Try the mangled index.
                String expected = mangledKeyForCall(s, c);
                GlobalFunctionId resolved =
                        resolveByMangledName(expected, mangledIndex);
                if (resolved != null) {
                    // Replace the phantom with the
                    // resolved overload. The kind
                    // upgrades from DIRECT (with phantom
                    // id) to DIRECT (with real id); the
                    // call instruction is the same.
                    // R261: the candidate set is rebuilt
                    // for the resolved callee, so a
                    // dispatch still sees its overrides.
                    sink.set(sink.size() - 1,
                            site(caller, resolved, s, c,
                                    CallSite.Kind.DIRECT,
                                    nameIndex, hierarchy));
                }
            }
        }
    }

    /**
     * Resolve a callee operand to a {@link CallSite} and append to
     * {@code sink}. Skips empty / blank callee names (they almost
     * always come from mis-lowered variadic placeholders and would
     * pollute the graph with garbage nodes).
     *
     * <h3>Callee resolution</h3>
     *
     * <p><b>Direct calls</b> (callee is a {@code TacConst} holding a
     * non-blank string) get id {@code ("inline", name)}. If a real
     * function with the same symbol exists in the store, the call is
     * redirected to the real function's id. This collapses
     * "call target" and "function definition" into one graph node
     * &mdash; which is what a global SAST call graph wants.</p>
     *
     * <p><b>Indirect calls</b> (callee is a {@code TacVar}) get id
     * {@code ("indirect", varName)}. This TAC builder skips the
     * explicit {@code Load} for function pointers: a call like
     * {@code return callee();} lowers to {@code Call func = callee_0}
     * where {@code callee_0} is an undeclared SSA var. To recover the
     * real callee, we use a name-based heuristic: if a real function
     * with the same symbol exists, the call is treated as direct. The
     * result still carries {@code Kind.DIRECT} so the call-site
     * classification is honest about how it was resolved.</p>
     *
     * <p>If no real function matches, the indirect id is kept as a
     * phantom call target (e.g. for assembly-level calls, library
     * callbacks, or function pointers the heuristic can't reach).</p>
     */
    private void addCallSite(GlobalFunctionId caller,
                             TacOperand calleeOp,
                             TacInstruction callInsn,
                             MemberCalls.MemberCall member,
                             Set<GlobalFunctionId> nodeSet,
                             java.util.Map<String, java.util.List<GlobalFunctionId>> nameIndex,
                             ClassHierarchyIndex hierarchy,
                             List<CallSite> sink) {
        if (calleeOp instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof String s && !s.isBlank()) {
                // R87B: if the name is a known library function
                // (printf, fopen, malloc, ...) and library
                // classification is enabled, tag the call as
                // LIBRARY and skip the indirect-id fabrication.
                if (libraryClassificationEnabled
                        && libraryClassifier.isLibrary(s)) {
                    sink.add(new CallSite(caller,
                            new GlobalFunctionId("library", s),
                            callInsn,
                            CallSite.Kind.LIBRARY));
                    return;
                }
                GlobalFunctionId proposed = new GlobalFunctionId("inline", s);
                GlobalFunctionId resolved = resolveToRealFunction(s, nodeSet);
                sink.add(site(caller,
                        resolved != null ? resolved : proposed,
                        s, callInsn, CallSite.Kind.DIRECT,
                        nameIndex, hierarchy));
            }
        } else if (calleeOp instanceof TacOperand.TacVar v) {
            // Heuristic: name-based indirect-call resolution. The TAC
            // builder doesn't emit explicit Loads for function
            // pointers, so the var's base name is the best hint we
            // have. If a real function with that name exists, the
            // call is direct; otherwise we keep the indirect id.
            String calleeName = v.name();
            // R348: a member call that the front end lowered through
            // a member READ calls through a placeholder variable, so
            // the variable's own name ("field") names no function and
            // the edge reaches nothing - the C++ virtual dispatch
            // boundary breaks the cross-function chain.  The member
            // READ names the method, so the call is named by it.
            //
            // The R88A-1 lowering has the method name as the callee
            // already, and it takes the TacConst branch above - so
            // this only changes the older lowering.
            if (member != null) {
                calleeName = member.memberName();
            }
            // R87B: a function-pointer operand whose name happens
            // to match a library function is a real library call.
            if (libraryClassificationEnabled
                    && libraryClassifier.isLibrary(calleeName)) {
                sink.add(new CallSite(caller,
                        new GlobalFunctionId("library", calleeName),
                        callInsn,
                        CallSite.Kind.LIBRARY));
                return;
            }
            GlobalFunctionId resolved = resolveToRealFunction(calleeName, nodeSet);
            if (resolved != null) {
                sink.add(site(caller, resolved, calleeName, callInsn,
                        CallSite.Kind.DIRECT, nameIndex, hierarchy));
            } else {
                sink.add(new CallSite(caller,
                        new GlobalFunctionId("indirect", calleeName),
                        callInsn,
                        CallSite.Kind.INDIRECT));
            }
        }
        // any other operand kind is ignored on purpose: the IR may
        // grow new call flavors, and silently dropping unknown callee
        // shapes is safer than synthesising fake ids.
    }

    /**
     * R261: build a call site, widening its candidate set when a
     * resolver is installed.
     *
     * <p>Without a resolver this is exactly the old shape: one
     * callee, one candidate. With one, the resolver may name a
     * different callee (the builder's leaf-name lookup cannot see
     * past {@code method} to {@code Base::method}) and may add the
     * candidates the call can reach.</p>
     *
     * <p>The candidate set is always a superset of the callee the
     * edge points at, so a consumer of the candidate set never sees
     * a target the edge does not know about.</p>
     */
    private CallSite site(GlobalFunctionId caller,
                          GlobalFunctionId selected,
                          String calleeName,
                          TacInstruction callInsn,
                          CallSite.Kind kind,
                          java.util.Map<String, java.util.List<GlobalFunctionId>> nameIndex,
                          ClassHierarchyIndex hierarchy) {
        if (targetResolver == null || hierarchy == null) {
            return new CallSite(caller, selected, callInsn, kind);
        }
        java.util.List<GlobalFunctionId> sameName =
                nameIndex.get(calleeName);
        if (sameName == null || sameName.isEmpty()) {
            sameName = java.util.List.of(selected);
        }
        java.util.List<GlobalFunctionId> candidates;
        GlobalFunctionId chosen = selected;
        try {
            CallTargetResolver.Resolution resolution = targetResolver.resolve(
                    new CallTargetResolver.Request(
                            caller, callInsn, calleeName, selected, sameName, hierarchy));
            if (resolution == null) {
                return new CallSite(caller, selected, callInsn, kind);
            }
            if (resolution.selected() != null) {
                chosen = resolution.selected();
            }
            candidates = resolution.candidates();
        } catch (RuntimeException e) {
            // A resolver that trips over one call site must not take
            // the whole graph down; the single-target site is still a
            // correct (if narrower) answer.
            return new CallSite(caller, selected, callInsn, kind);
        }
        if (candidates == null || candidates.isEmpty()
                || !candidates.contains(chosen)) {
            return new CallSite(caller, chosen, callInsn, kind);
        }
        return new CallSite(caller, chosen, candidates, callInsn, kind);
    }

    /**
     * R261: index the program by function name. The value is every
     * function id whose symbol equals the name, in registration order.
     *
     * <p>A function is indexed under its qualified symbol
     * ({@code "C::method"}) <em>and</em> under its bare leaf name
     * ({@code "method"}), because the IR names a callee by the leaf
     * only: the call site says {@code method}, and the definition
     * says {@code C::method}. Without the leaf entry the resolver
     * would never see the members of a class.</p>
     */
    private static java.util.Map<String, java.util.List<GlobalFunctionId>>
            buildNameIndex(List<GlobalFunctionId> nodes) {
        java.util.Map<String, java.util.List<GlobalFunctionId>> idx =
                new java.util.LinkedHashMap<>();
        for (GlobalFunctionId fid : nodes) {
            idx.computeIfAbsent(fid.symbol(), k -> new java.util.ArrayList<>())
                    .add(fid);
            String symbol = fid.symbol();
            int lastColon = symbol.lastIndexOf("::");
            if (lastColon >= 0 && lastColon + 2 < symbol.length()) {
                String leaf = symbol.substring(lastColon + 2);
                idx.computeIfAbsent(leaf, k -> new java.util.ArrayList<>())
                        .add(fid);
            }
        }
        return idx;
    }

    /** Look up a real function id by symbol. Returns null if no match. */
    private static GlobalFunctionId resolveToRealFunction(String symbol,
                                                          Set<GlobalFunctionId> nodeSet) {
        if (symbol == null) return null;
        // R87B: support qualified names. C/C++ compilers see
        // `CWE23_..._bad::bad` written into the AST's
        // IASTIdExpression, but TAC lowers the call operand to the
        // function's unqualified name when the namespace is a
        // C-style name suffix. Strip the prefix and try both
        // qualified and unqualified forms so cross-TU calls into
        // the Juliet namespace land on the right node.
        for (GlobalFunctionId real : nodeSet) {
            if (real.symbol().equals(symbol)) return real;
        }
        // C++ scope resolution: 'NS::func' -> 'func'.
        int lastColon = symbol.lastIndexOf("::");
        if (lastColon >= 0 && lastColon + 2 < symbol.length()) {
            String tail = symbol.substring(lastColon + 2);
            for (GlobalFunctionId real : nodeSet) {
                if (real.symbol().equals(tail)) return real;
            }
        }
        return null;
    }

    /**
     * R89-5: extract the argument types from a call instruction.
     * Each {@link TacOperand} carries a {@link TacType} (for
     * {@link TacOperand.TacVar}) or may be null (for
     * {@link TacOperand.TacConst} literals without an inferred
     * type). The result is a list of types in call-order, with
     * {@code null} for untyped positions.
     */
    private static java.util.List<TacType> argTypesOf(TacInstruction.Call c) {
        java.util.List<TacType> out = new java.util.ArrayList<>();
        for (TacOperand arg : c.arguments()) {
            if (arg instanceof TacOperand.TacVar tv) {
                out.add(tv.type());
            } else if (arg instanceof TacOperand.TacConst tc) {
                out.add(tc.type());
            } else {
                out.add(null);
            }
        }
        return out;
    }

    /**
     * R89-5: build the bare-name mangled key for a call site.
     * The IR carries the callee name as a bare string (e.g.
     * {@code "foo"}); combining it with the argument types
     * gives a stable overload key, e.g. {@code "foo(int, char*)"}.
     * Uses {@link TacFunction#computeMangledName(String, java.util.List)}
     * for the format so the key matches what
     * {@link TacFunction#mangledName()} produces for the
     * corresponding definition.
     */
    private static String mangledKeyForCall(String bareCallee,
                                            TacInstruction.Call c) {
        return TacFunction.computeMangledNameForCall(bareCallee, argTypesOf(c));
    }

    /**
     * R89-5: look up a real function id by mangled name. Used
     * as a fallback when the bare-name lookup in
     * {@link #resolveToRealFunction} is ambiguous (multiple
     * overloads with the same leaf name) or fails entirely
     * (the IR lowered the call to a bare leaf but the
     * target's namespace context is unknown at the call
     * site). The index is keyed by the bare-name mangled form
     * ({@code "foo(int, char*)"}) so a call to
     * {@code foo(someInt, someStr)} from any TU matches the
     * {@code foo(int, char*)} definition regardless of the
     * caller's namespace. The cross-TU disambiguation still
     * goes through the {@code file:sourceFile} prefix on
     * the {@link GlobalFunctionId}; the mangled key just
     * fixes which definition within that namespace (or
     * across namespaces) is the right overload.
     *
     * <p>Returns the first match. When the index has
     * multiple entries with the same mangled name (e.g.
     * two definitions in the same TU with identical
     * parameter types), the call-graph records both as
     * callers of the canonical id, which is conservative:
     * the dataflow analysis sees both possible call
     * targets.</p>
     */
    private static GlobalFunctionId resolveByMangledName(
            String expectedMangled, java.util.Map<String,
            java.util.List<GlobalFunctionId>> mangledIndex) {
        java.util.List<GlobalFunctionId> matches = mangledIndex.get(expectedMangled);
        if (matches == null || matches.isEmpty()) return null;
        return matches.get(0);
    }

    // (No reflective access needed: every concrete call-shape is
    // exhaustively handled by the if/else chain above.)

    /** Convenience: build, print one-line stats, return the graph. */
    public GlobalCallGraph buildAndPrintStats() {
        GlobalCallGraph g = build();
        System.out.println("  call-graph " + g.stats());
        return g;
    }

    // ────────────── backward compatibility ──────────────
    //
    // The legacy {@code inter.CallGraph} class is a thin read-only
    // wrapper around {@code store.callGraph()}. It is now a strict
    // subset of {@link GlobalCallGraph}, but is kept for source
    // compatibility with any external caller that uses it.

    /**
     * Adapt this builder's store to the legacy {@link CallGraph}
     * wrapper. Equivalent to {@code new CallGraph(store)} but
     * documents the relationship.
     */
    public CallGraph asLegacyWrapper() {
        return new CallGraph(store);
    }

    /**
     * Quick map view used by tests and the legacy wrapper: caller id
     * &rarr; distinct callee id set, in registration order. Equivalent to
     * {@code new ImmutableGlobalCallGraph(...).calleesOf(id)} for
     * every id, but computed in a single pass.
     */
    public Map<GlobalFunctionId, Set<GlobalFunctionId>> buildForwardMap() {
        List<GlobalFunctionId> nodes = collectNodes();
        List<CallSite> sites = collectCallSites(nodes);
        Map<GlobalFunctionId, Set<GlobalFunctionId>> out = new LinkedHashMap<>();
        for (GlobalFunctionId n : nodes) out.put(n, new LinkedHashSet<>());
        for (CallSite s : sites) out.get(s.caller()).add(s.callee());
        return out;
    }
}
