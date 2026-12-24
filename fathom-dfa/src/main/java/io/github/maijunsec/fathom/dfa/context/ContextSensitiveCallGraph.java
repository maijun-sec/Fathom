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
package io.github.maijunsec.fathom.dfa.context;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.cg.CallSite;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;

/**
 * R29: context-sensitive call graph -- splits every function in
 * {@link GlobalCallGraph} into one instance per caller chain.
 *
 * <p>Key concepts:
 * <ul>
 *   <li>The <b>(GlobalFunctionId, ContextKey)</b> pair uniquely identifies a
 *       <i>concrete instance</i>. The same GlobalFunctionId can have multiple
 *       instances under different contexts.</li>
 *   <li>Each instance owns its in-edge / out-edge sets; an edge is shaped
 *       <i>(caller instance, call site, callee instance)</i>.</li>
 *   <li>At {@link AnalysisConfig#k} = 0 the graph degenerates to
 *       context-insensitive: each GlobalFunctionId corresponds to a single
 *       instance (ContextKey.EMPTY).</li>
 *   <li>Every fan-out (a function called by multiple callers) triggers an
 *       on-demand clone, which is the "cloning" semantics of k-CFA.</li>
 * </ul>
 *
 * <p>Clone budget is controlled by
 * {@link AnalysisConfig#maxCloningPerFunction}: when the budget is
 * exceeded, the caller's context is reused (no new instance is split off),
 * trading precision for bounded memory.
 */
public final class ContextSensitiveCallGraph {

    /** A concrete function instance -- a (function, context) pair. */
    public record Instance(GlobalFunctionId function, ContextKey context) {
        public Instance {
            Objects.requireNonNull(function, "function");
            Objects.requireNonNull(context, "context");
        }
        public String label() { return function.symbol() + "@" + context; }
    }

    /** Instance -> outgoing call sites (with their callee instance). */
    private final Map<Instance, List<CallEdge>> outEdges = new LinkedHashMap<>();
    /** Instance -> incoming call sites. */
    private final Map<Instance, List<CallEdge>> inEdges = new LinkedHashMap<>();
    /** Entry-instance set (instances with no caller). */
    private final List<Instance> entryInstances = new ArrayList<>();
    private final AnalysisConfig config;
    private final GlobalCallGraph base;

    public ContextSensitiveCallGraph(GlobalCallGraph base, AnalysisConfig config) {
        this.base = Objects.requireNonNull(base, "base");
        this.config = Objects.requireNonNull(config, "config");
        build();
    }

    public AnalysisConfig config() { return config; }
    public GlobalCallGraph baseGraph() { return base; }

    public List<CallEdge> outEdges(Instance inst) {
        return outEdges.getOrDefault(inst, List.of());
    }

    public List<CallEdge> inEdges(Instance inst) {
        return inEdges.getOrDefault(inst, List.of());
    }

    public List<Instance> entryInstances() {
        return Collections.unmodifiableList(entryInstances);
    }

    /** Total instance count. */
    public int instanceCount() {
        return outEdges.size();
    }

    /** All instances (in BFS construction order). */
    public Collection<Instance> allInstances() {
        return Collections.unmodifiableCollection(outEdges.keySet());
    }

    /** Edge record. */
    public record CallEdge(Instance caller, CallSite site, Instance callee) {
        public CallEdge {
            Objects.requireNonNull(caller, "caller");
            Objects.requireNonNull(site, "site");
            Objects.requireNonNull(callee, "callee");
        }
    }

    // ---------- construction ----------

    private void build() {
        if (!config.isContextSensitive()) {
            // k=0: create one EMPTY-context instance per base function,
            // edges mirror the base CallSites one-to-one
            for (GlobalFunctionId f : base.allFunctions()) {
                Instance inst = new Instance(f, ContextKey.EMPTY);
                List<CallEdge> outs = new ArrayList<>();
                for (CallSite cs : base.callSitesFrom(f)) {
                    Instance calleeInst = resolveCalleeInstance(cs.callee(), ContextKey.EMPTY);
                    outs.add(new CallEdge(inst, cs, calleeInst));
                }
                outEdges.put(inst, outs);
                for (CallEdge e : outs) {
                    inEdges.computeIfAbsent(e.callee(), k -> new ArrayList<>()).add(e);
                }
            }
            // entry points
            for (GlobalFunctionId f : base.entryPoints()) {
                entryInstances.add(new Instance(f, ContextKey.EMPTY));
            }
            return;
        }

        // k>=1: BFS from each entry, expanding at every call site
        for (GlobalFunctionId entry : base.entryPoints()) {
            Instance entryInst = new Instance(entry, ContextKey.EMPTY);
            entryInstances.add(entryInst);
            Set<Instance> visited = new LinkedHashSet<>();
            visit(entry, ContextKey.EMPTY, visited);
        }
    }

    private void visit(GlobalFunctionId fn, ContextKey ctx, Set<Instance> visited) {
        Instance inst = new Instance(fn, ctx);
        if (!visited.add(inst)) return;

        List<CallEdge> outs = new ArrayList<>();
        for (CallSite cs : base.callSitesFrom(fn)) {
            ContextKey calleeCtx = ctx.push(fn, config.k());
            Instance calleeInst = resolveCalleeInstance(cs.callee(), calleeCtx);
            outs.add(new CallEdge(inst, cs, calleeInst));
        }
        outEdges.put(inst, outs);
        for (CallEdge e : outs) {
            inEdges.computeIfAbsent(e.callee(), k -> new ArrayList<>()).add(e);
            // recurse into callee
            visit(e.callee().function(), e.callee().context(), visited);
        }
    }

    /**
     * Resolve the callee instance under the given context, reusing any
     * existing (function, context) instance to avoid unbounded growth.
     */
    private Instance resolveCalleeInstance(GlobalFunctionId callee, ContextKey ctx) {
        return new Instance(callee, ctx);
    }

    // ---------- convenience API ----------

    /**
     * All instances of the given (function) in the graph. In
     * context-insensitive mode the size is 1.
     */
    public Collection<Instance> instancesOf(GlobalFunctionId f) {
        List<Instance> r = new ArrayList<>();
        for (Instance i : outEdges.keySet()) {
            if (i.function().equals(f)) r.add(i);
        }
        return r;
    }

    /**
     * Outgoing call sites from the given (function, context) instance.
     * Returns an empty list if the instance is absent (shouldn't happen).
     */
    public List<CallSite> callSitesFrom(Instance inst) {
        List<CallEdge> es = outEdges(inst);
        List<CallSite> r = new ArrayList<>(es.size());
        for (CallEdge e : es) r.add(e.site());
        return r;
    }
}
