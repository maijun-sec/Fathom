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
package io.github.maijunsec.fathom.dfa.analyze.pointer;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.CfgLiveness;
import io.github.maijunsec.fathom.dfa.analyze.SafeVarAnalysis;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.dfa.cg.CallSite;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R315: the releases of the file-scope objects of a program, and the
 * order they happen in.
 *
 * <h3>Why a program-level reader</h3>
 *
 * <p>A file-scope object has one storage for the whole program, so
 * its release state has to be program-wide too.  The per-function
 * list the double-free checker keeps cannot see that: two functions
 * of two translation units each hold a copy of the state, and each
 * copy says "released once" - so a global released in both units
 * looked released exactly once.  R314 fixed the <em>count</em> with a
 * program-wide table, but the table was filled in the order the
 * analysis happened to visit the functions, and the finding landed on
 * whichever release was visited second.  That order is not the
 * program's order, so the finding could land on the <em>first</em>
 * release of a pair.</p>
 *
 * <p>This class is the program-level reader: it collects every
 * release of every file-scope object, and it answers the question
 * the checker needs - <em>which of two releases happens first</em>.</p>
 *
 * <h3>What a release releases</h3>
 *
 * <p>Two releases of one object are a double free only when they
 * release <em>the same object</em>.  The table answers that with two
 * flags per release:</p>
 * <ul>
 *   <li>{@code fresh} - the function allocated the object it releases.
 *       The allocation is the last assignment to the variable before
 *       the release, and no release of the variable happened between
 *       the two, so the object the release gives back is the one the
 *       allocation produced.  A release that is <em>not</em> fresh
 *       releases the object the variable held on entry.</li>
 *   <li>{@code nulled} - the function set the variable to NULL before
 *       the release, so the release gives back NULL, which the C
 *       standard defines as a no-op.</li>
 * </ul>
 *
 * <p>The two flags make the two directions of a pair different, and
 * that is the point:</p>
 * <ul>
 *   <li>two <em>fresh</em> releases are two different objects, so they
 *       are never a double free - whatever the order;</li>
 *   <li>a <em>fresh</em> release and an inherited one are the same
 *       object only when the fresh one happens first: the inherited
 *       release then gives back the block the allocation produced;</li>
 *   <li>two <em>inherited</em> releases give back the same object
 *       whichever order they happen in - so the defect exists, and
 *       only the landing site depends on the order.</li>
 * </ul>
 *
 * <h3>How the order is decided</h3>
 *
 * <p>Three sources, in this order:</p>
 * <ol>
 *   <li><b>the same function</b> - the instruction order;</li>
 *   <li><b>the call graph</b> - when one of the two functions can
 *       reach the other, the release that sits before the call
 *       happens first, and the one that sits after it happens
 *       second;</li>
 *   <li><b>a common caller</b> - when one function calls both, the
 *       order of the two call sites decides, and the two call sites
 *       can also be mutually exclusive, in which case the two
 *       releases can never both happen.</li>
 * </ol>
 *
 * <p>R316 adds a fourth: the two release functions need not have a
 * common caller at all.  The program may reach them through two
 * chains that meet further up - a driver that calls a helper which
 * calls the first release function, and another helper which calls
 * the second one - and the place where the chains meet decides the
 * order in the same way a common caller does.  Without it the order
 * of such a pair was undecided, and the finding landed on whichever
 * of the two the tie-break picked - which is the alphabetical order
 * of their names, not the order of the program.</p>
 *
 * <p>When none of the three says anything, the order is
 * {@link Order#UNKNOWN}.  An unknown order is not a licence to
 * report: the checker asks the object identity first, and only a pair
 * that can be the same object is reported.</p>
 */
public final class FileScopeReleases {

    /**
     * One release of a file-scope object.
     *
     * @param function   the function the release happens in
     * @param at         the instruction the release happens at
     * @param index      the instruction's index in the function
     * @param globalName the source name of the file-scope variable
     * @param scopeKey   the scope key of that variable
     * @param fresh      the release gives back an object this function
     *                   allocated
     * @param nulled     the release gives back NULL
     */
    public record Release(GlobalFunctionId function,
                          TacInstruction at,
                          int index,
                          String globalName,
                          String scopeKey,
                          boolean fresh,
                          boolean nulled) { }

    /**
     * How two releases of one object relate.
     */
    public enum Order {
        /** The first release happens before the second one. */
        EARLIER,
        /** The second release happens before the first one. */
        LATER,
        /** The two releases can never both happen. */
        EXCLUSIVE,
        /** Nothing in the program says which of the two happens first. */
        UNKNOWN
    }

    private final GlobalTACStore store;
    private final GlobalCallGraph cg;
    private final GlobalVarScopes scopes;

    /** The scope key of an object to its releases. */
    private final Map<String, List<Release>> byScope = new LinkedHashMap<>();

    /** The instruction index of every function of the store. */
    private final Map<GlobalFunctionId, Map<TacInstruction, Integer>> indexByFunction =
            new HashMap<>();

    /** The CFG reader of every function the ordering had to look at. */
    private final Map<GlobalFunctionId, CfgLiveness> cfgByFunction = new HashMap<>();

    /** The parameters every callee releases, built once per callee. */
    private final Map<GlobalFunctionId, Map<Integer, MemoryOps.Level>> freedParamsCache =
            new HashMap<>();

    /**
     * R316: how far the search for a common ancestor goes.
     *
     * <p>The callers of a caller are usually the whole program, and a
     * chain that long says little about the order of two releases: the
     * place where the chains meet is so far up that the two calls it
     * makes are rarely the only ones that reach the releases.</p>
     */
    private static final int MAX_ANCESTOR_DEPTH = 6;

    /**
     * R317: how many functions one ancestor search may collect.
     *
     * <p>The search is breadth-first, so the functions it keeps are the
     * <em>closest</em> ones - and the closest ones are the ones the
     * order question is about.  A function that is called by half the
     * program therefore costs a bounded amount of memory and time, and
     * the price is that the order of such a pair stays undecided: the
     * search gives up rather than answer with what it did not
     * explore.</p>
     */
    private static final int MAX_ANCESTORS = 512;

    /**
     * R317: how many ancestor maps are kept.
     *
     * <p>The maps are the whole program's memory bound of this class:
     * each one holds up to {@link #MAX_ANCESTORS} functions.  Past
     * this many the maps are computed and thrown away instead of
     * being kept, so a program with a very large number of release
     * sites does not turn the cache into the dominant memory
     * consumer.</p>
     */
    private static final int MAX_ANCESTOR_CACHE = 1024;

    /**
     * R316: the distance of every function that reaches a function.
     *
     * <p>Keyed by the function that is reached; the value maps every
     * function that reaches it to the number of calls it takes.  The
     * map is bounded - see {@link #MAX_ANCESTORS}.</p>
     */
    private final Map<GlobalFunctionId, Map<GlobalFunctionId, Integer>> ancestorCache =
            new HashMap<>();

    private FileScopeReleases(GlobalTACStore store, GlobalCallGraph cg,
            GlobalVarScopes scopes) {
        this.store = store;
        this.cg = cg;
        this.scopes = scopes;
    }

    /**
     * Build the table of the releases of the file-scope objects of a
     * program.
     *
     * <p>The table is built once per program: the release state of a
     * file-scope object is a property of the program, not of the
     * function the analysis happens to be walking.</p>
     *
     * <p>R318: the scope keys come from the caller, because they are
     * a property of the program too, and the run's shared holder keeps
     * one copy of them - so the table does not build a second one.
     * There is no overload that builds its own: a program-wide table
     * that is built twice is the duplication this round removes.</p>
     */
    public static FileScopeReleases of(GlobalTACStore store, GlobalCallGraph cg,
            GlobalVarScopes scopes) {
        FileScopeReleases out = new FileScopeReleases(store, cg, scopes);
        out.build();
        return out;
    }

    /**
     * The releases of one file-scope object, in the order they were
     * found.
     */
    public List<Release> releasesOf(String scopeKey) {
        if (scopeKey == null) return List.of();
        List<Release> out = byScope.get(scopeKey);
        return out == null ? List.of() : out;
    }

    // ─── the table ────────────────────────────────────────────────────

    /** One release site of one function, before it is described. */
    private record Site(int index, TacInstruction at) { }

    private void build() {
        Set<String> alloc = SinkFamilyRegistry.defaults().family("alloc");
        for (GlobalFunctionId fid : store.allFunctionIds()) {
            TacFunction fn = store.function(fid).orElse(null);
            if (fn == null) continue;
            String file = StorageScopes.fileOf(fid);
            Map<String, List<Site>> sites = releaseSites(fid, fn, file);
            for (Map.Entry<String, List<Site>> entry : sites.entrySet()) {
                String gname = entry.getKey();
                String scopeKey = scopes.keyOfInFile(gname, file);
                if (scopeKey == null) continue;
                for (Site site : entry.getValue()) {
                    Release release = describe(fid, fn, gname, scopeKey, site,
                            entry.getValue(), alloc);
                    byScope.computeIfAbsent(scopeKey, k -> new ArrayList<>())
                            .add(release);
                }
            }
        }
    }

    /**
     * The release sites of one function, by the file-scope variable
     * they release.
     *
     * <p>Two shapes of release: a direct one - a {@code free} of the
     * variable itself - and a mediated one, where a callee releases
     * the caller's variable.  The mediated one has two levels: a
     * callee that releases its parameter releases the caller's
     * variable, and a callee that releases {@code *param} releases
     * what the caller's variable points at - one level deeper, and
     * the object is the same one the direct release would give
     * back.</p>
     */
    private Map<String, List<Site>> releaseSites(GlobalFunctionId fid,
            TacFunction fn, String file) {
        Map<String, List<Site>> out = new LinkedHashMap<>();
        Map<TacInstruction, Integer> index = indexOf(fid, fn);
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar released = MemoryOps.freeOperandOf(ins);
                if (released != null) {
                    String gname = fn.globalRefOf(released);
                    if (gname != null) {
                        Integer i = index.get(ins);
                        if (i != null) {
                            out.computeIfAbsent(gname, k -> new ArrayList<>())
                                    .add(new Site(i, ins));
                        }
                    }
                }
            }
        }
        for (CallSite cs : cg.callSitesFrom(fid)) {
            TacInstruction callIns = cs.callInstruction();
            if (callIns == null) continue;
            TacFunction callee = store.function(cs.callee()).orElse(null);
            if (callee == null || callee == fn) continue;
            Map<Integer, MemoryOps.Level> freed = freedParamsOf(cs.callee(), callee);
            if (freed.isEmpty()) continue;
            List<TacOperand> args = MemoryOps.argumentsOf(callIns);
            for (Map.Entry<Integer, MemoryOps.Level> param : freed.entrySet()) {
                int i = param.getKey();
                if (i >= args.size()) continue;
                TacOperand arg = args.get(i);
                String gname = null;
                if (param.getValue() == MemoryOps.Level.DIRECT) {
                    if (arg instanceof TacOperand.TacVar v) {
                        gname = fn.globalRefOf(v);
                    }
                } else {
                    TacOperand.AddressOf addr = TacAddresses.addressOf(arg);
                    if (addr != null && addr.designatesNamedObject()
                            && refersToGlobal(fn, addr.baseName())) {
                        gname = addr.baseName();
                    }
                }
                if (gname == null) continue;
                Integer at = index.get(callIns);
                if (at == null) continue;
                out.computeIfAbsent(gname, k -> new ArrayList<>())
                        .add(new Site(at, callIns));
            }
        }
        return out;
    }

    /**
     * Whether a function refers to a file-scope variable of that name.
     *
     * <p>The IR's address-of operand carries the source name and
     * nothing else, so a mediated release of {@code &g} can only be
     * tied to the file-scope {@code g} by the name.  The function's
     * own table of the file-scope variables it uses is what makes the
     * name a file-scope one rather than a local that shadows it.</p>
     */
    private static boolean refersToGlobal(TacFunction fn, String name) {
        if (fn == null || name == null) return false;
        return fn.globalRefs().containsValue(name);
    }

    /**
     * Describe one release site: what object does it give back?
     *
     * <p>The last assignment to the variable that can reach the
     * release decides.  An allocation makes the release
     * <em>fresh</em> - unless a release of the variable happened
     * between the allocation and this release, in which case the
     * allocation was already given back and this release gives back
     * the object the variable held on entry.  A NULL makes the
     * release a release of NULL.</p>
     */
    private Release describe(GlobalFunctionId fid, TacFunction fn, String gname,
            String scopeKey, Site site, List<Site> allSites, Set<String> alloc) {
        Map<TacInstruction, Integer> index = indexOf(fid, fn);
        TacInstruction lastAssign = null;
        int lastIndex = -1;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                Integer i = index.get(ins);
                if (i == null || i >= site.index()) continue;
                TacOperand target = MemoryOps.targetOf(ins);
                if (!(target instanceof TacOperand.TacVar tv)) continue;
                if (!gname.equals(fn.globalRefOf(tv))) continue;
                if (!reaches(fid, fn, ins, site.at())) continue;
                lastAssign = ins;
                lastIndex = i;
            }
        }
        boolean fresh = false;
        boolean nulled = false;
        if (lastAssign != null) {
            TacOperand source = MemoryOps.sourceOf(lastAssign);
            if (MemoryOps.isAllocationSource(fn, source, alloc)) {
                boolean releasedSince = false;
                for (Site other : allSites) {
                    if (other.index() > lastIndex && other.index() < site.index()) {
                        releasedSince = true;
                        break;
                    }
                }
                fresh = !releasedSince;
            } else if (isNullSource(fn, source)) {
                nulled = true;
            }
        }
        return new Release(fid, site.at(), site.index(), gname, scopeKey,
                fresh, nulled);
    }

    /**
     * Whether a value is the null pointer.
     *
     * <p>The null literal, and a cast of it - {@code g = (void *)0}
     * lowers to a cast of the constant.</p>
     */
    private static boolean isNullSource(TacFunction fn, TacOperand source) {
        if (source == null) return false;
        // R326: the shared reader already sees through a cast and a
        // copy, so the private copy of that rule goes away.
        if (SafeVarAnalysis.isNullLiteral(fn, source)) return true;
        return false;
    }

    // ─── the order ────────────────────────────────────────────────────

    /**
     * How two releases of one object relate in the program's order.
     *
     * <p>R317: every question here is answered with the <em>ancestors</em>
     * of the function that is reached - the functions that reach it, and
     * how many calls it takes.  The earlier version asked the other way
     * round, once per callee: "can this callee reach the target?".  Each
     * of those questions needs the callee's own forward reachability,
     * and a program has many callees - so the answers were cached, and
     * the cache grew with the product of the two.  The ancestor table
     * answers all of them at once: a callee reaches the target exactly
     * when the callee is in the target's ancestor table.</p>
     */
    public Order orderOf(Release a, Release b) {
        if (a == null || b == null) return Order.UNKNOWN;
        if (a.function().equals(b.function())) {
            return a.index() < b.index() ? Order.EARLIER : Order.LATER;
        }
        Map<GlobalFunctionId, Integer> ancestorsOfB = ancestorDistances(b.function());
        Order viaReach = orderByReach(a, b, ancestorsOfB);
        if (viaReach != Order.UNKNOWN) return viaReach;
        // The other direction: the answer the reach rule gives is the
        // order of the second one relative to the first, so it has to
        // be turned around.
        Map<GlobalFunctionId, Integer> ancestorsOfA = ancestorDistances(a.function());
        viaReach = orderByReach(b, a, ancestorsOfA);
        if (viaReach != Order.UNKNOWN) {
            return viaReach == Order.EARLIER ? Order.LATER : Order.EARLIER;
        }
        return orderByCommonCaller(a, b, ancestorsOfA, ancestorsOfB);
    }

    /**
     * The order of two releases when the first one's function can
     * reach the second one's.
     *
     * <p>The first edge of the path decides: the release that sits
     * before the call happens before the whole call, and the release
     * that sits after it happens after the call - and the callee's
     * release happens <em>inside</em> the call.  When the function
     * calls the callee more than once, the two answers can disagree,
     * and then the order is not decided.</p>
     *
     * @param ancestorsOfTo the functions that reach the second one
     */
    private Order orderByReach(Release from, Release to,
            Map<GlobalFunctionId, Integer> ancestorsOfTo) {
        if (!ancestorsOfTo.containsKey(from.function())) {
            return Order.UNKNOWN;
        }
        Boolean earlier = null;
        for (CallSite cs : cg.callSitesFrom(from.function())) {
            TacInstruction callIns = cs.callInstruction();
            if (callIns == null) continue;
            if (!reachesTarget(cs.callee(), to.function(), ancestorsOfTo)) continue;
            Integer i = indexIn(from.function(), callIns);
            if (i == null) continue;
            if (from.index() == i) continue;   // the release IS the call
            boolean e = from.index() < i;
            if (earlier == null) {
                earlier = e;
            } else if (earlier != e) {
                return Order.UNKNOWN;
            }
        }
        if (earlier == null) return Order.UNKNOWN;
        return earlier ? Order.EARLIER : Order.LATER;
    }

    /**
     * The order of two releases when one function reaches both.
     *
     * <p>Two ways, and the direct one comes first because it is the
     * sharper: a function that calls both of them says which call
     * happens first.  When there is no such function, the program may
     * still reach the two releases through two chains that meet
     * further up - and then the place where they meet says the
     * order.</p>
     */
    private Order orderByCommonCaller(Release a, Release b,
            Map<GlobalFunctionId, Integer> ancestorsOfA,
            Map<GlobalFunctionId, Integer> ancestorsOfB) {
        Order direct = orderByDirectCommonCaller(a, b);
        if (direct != Order.UNKNOWN) return direct;
        return orderByCommonAncestor(a, b, ancestorsOfA, ancestorsOfB);
    }

    /**
     * R315: the order of two releases when one function calls both.
     *
     * <p>The release of a function happens during the call to it, so
     * the order of the two call sites in the common caller is the
     * order of the two releases.  The two call sites can also sit in
     * branches that never both run, in which case the two releases
     * can never both happen.</p>
     */
    private Order orderByDirectCommonCaller(Release a, Release b) {
        Set<GlobalFunctionId> callersA = cg.callersOf(a.function());
        Set<GlobalFunctionId> callersB = cg.callersOf(b.function());
        List<GlobalFunctionId> common = new ArrayList<>(callersA);
        common.retainAll(callersB);
        if (common.isEmpty()) return Order.UNKNOWN;
        common.sort(Comparator
                .comparing((GlobalFunctionId f) -> f.symbol())
                .thenComparing(f -> f.namespace()));
        List<Order> verdicts = new ArrayList<>();
        for (GlobalFunctionId caller : common) {
            Order verdict = orderInCommonCaller(caller,
                    callIndexesIn(caller, a.function()),
                    callIndexesIn(caller, b.function()));
            if (verdict != Order.UNKNOWN) verdicts.add(verdict);
        }
        return combine(verdicts);
    }

    /**
     * R316: the order of two releases whose functions have no common
     * caller.
     *
     * <p>The program may reach the two release functions through two
     * chains that meet further up: a driver that calls a helper which
     * calls the first release function, and another helper which calls
     * the second one.  The place where the chains meet is a function
     * that reaches both, and the order of its two call sites is the
     * order of the two releases.</p>
     *
     * <p>Only the <em>closest</em> such function is asked.  A function
     * further up sees the two chains through wider doors - it may
     * call the same helper twice, or reach one release through two
     * different paths - and what it says about the order is weaker.
     * The closest one is the one that sees the two releases as two
     * separate calls.</p>
     */
    private Order orderByCommonAncestor(Release a, Release b,
            Map<GlobalFunctionId, Integer> ancestorsOfA,
            Map<GlobalFunctionId, Integer> ancestorsOfB) {
        List<GlobalFunctionId> common =
                commonAncestors(a.function(), b.function(), ancestorsOfA, ancestorsOfB);
        if (common.isEmpty()) return Order.UNKNOWN;
        List<Order> verdicts = new ArrayList<>();
        for (GlobalFunctionId caller : common) {
            Order verdict = orderInCommonCaller(caller,
                    callIndexesLeadingTo(caller, a.function(), ancestorsOfA),
                    callIndexesLeadingTo(caller, b.function(), ancestorsOfB));
            if (verdict != Order.UNKNOWN) verdicts.add(verdict);
        }
        return combine(verdicts);
    }

    /**
     * The closest functions that reach both of two functions.
     *
     * <p>The distance of a function is how many calls it takes to
     * reach the seed; the closest common ancestor is the one whose
     * distance is the smallest on the deeper side.  The search stops
     * a few levels up: a chain that long is not a shape a program
     * usually has, and the answer it gives is weak anyway.</p>
     */
    private List<GlobalFunctionId> commonAncestors(GlobalFunctionId a,
            GlobalFunctionId b,
            Map<GlobalFunctionId, Integer> da,
            Map<GlobalFunctionId, Integer> db) {
        int best = Integer.MAX_VALUE;
        for (Map.Entry<GlobalFunctionId, Integer> e : da.entrySet()) {
            Integer other = db.get(e.getKey());
            if (other == null) continue;
            if (e.getKey().equals(a) || e.getKey().equals(b)) continue;
            best = Math.min(best, Math.max(e.getValue(), other));
        }
        if (best == Integer.MAX_VALUE) return List.of();
        List<GlobalFunctionId> out = new ArrayList<>();
        for (Map.Entry<GlobalFunctionId, Integer> e : da.entrySet()) {
            Integer other = db.get(e.getKey());
            if (other == null) continue;
            if (e.getKey().equals(a) || e.getKey().equals(b)) continue;
            if (Math.max(e.getValue(), other) == best) out.add(e.getKey());
        }
        out.sort(Comparator
                .comparing((GlobalFunctionId f) -> f.symbol())
                .thenComparing(f -> f.namespace()));
        return out;
    }

    /**
     * R316: the answers of several places that were asked the same
     * question.
     *
     * <p>They have to agree: two places that disagree leave the order
     * undecided.  The exception is the exclusive answer - "the two
     * can never both happen" - which only counts when every place
     * says it.</p>
     */
    private static Order combine(List<Order> verdicts) {
        if (verdicts.isEmpty()) return Order.UNKNOWN;
        boolean onlyExclusive = true;
        Order single = null;
        for (Order v : verdicts) {
            if (v != Order.EXCLUSIVE) onlyExclusive = false;
            if (v == Order.EXCLUSIVE) continue;
            if (single == null) {
                single = v;
            } else if (single != v) {
                return Order.UNKNOWN;
            }
        }
        if (onlyExclusive) return Order.EXCLUSIVE;
        return single == null ? Order.UNKNOWN : single;
    }

    /**
     * The order of two releases in one common caller.
     *
     * @param ia the indexes of the call sites that reach the first one
     * @param ib the indexes of the call sites that reach the second one
     */
    private Order orderInCommonCaller(GlobalFunctionId caller,
            List<Integer> ia, List<Integer> ib) {
        if (ia.isEmpty() || ib.isEmpty()) return Order.UNKNOWN;
        if (allMutuallyExclusive(caller, ia, ib)) return Order.EXCLUSIVE;
        int maxA = Collections.max(ia);
        int minA = Collections.min(ia);
        int maxB = Collections.max(ib);
        int minB = Collections.min(ib);
        if (maxA < minB) return Order.EARLIER;
        if (maxB < minA) return Order.LATER;
        return Order.UNKNOWN;
    }

    /**
     * The indexes of the call sites of one function in another.
     */
    private List<Integer> callIndexesIn(GlobalFunctionId caller,
            GlobalFunctionId callee) {
        List<Integer> out = new ArrayList<>();
        for (CallSite cs : cg.callSitesFrom(caller)) {
            if (!cs.callee().equals(callee)) continue;
            TacInstruction callIns = cs.callInstruction();
            if (callIns == null) continue;
            Integer i = indexIn(caller, callIns);
            if (i != null) out.add(i);
        }
        Collections.sort(out);
        return out;
    }

    /**
     * R316: the indexes of the call sites of one function from which
     * another one can be reached.
     *
     * <p>The call does not have to be the call of the target itself:
     * a driver that calls a helper which calls the target reaches it
     * through that call, and the release happens inside it.</p>
     *
     * <p>R317: the question "can this callee reach the target?" is
     * answered with the target's <em>ancestor</em> table, not with the
     * callee's own forward reachability.  The second way needs one
     * whole-program reachability set per callee, and a program has
     * many callees - so the answers were cached and the cache grew with
     * the product of the two.  The ancestor table is one set per
     * target, and it answers every callee at once.</p>
     *
     * @param ancestorsOfTarget the functions that reach the target
     */
    private List<Integer> callIndexesLeadingTo(GlobalFunctionId caller,
            GlobalFunctionId target,
            Map<GlobalFunctionId, Integer> ancestorsOfTarget) {
        List<Integer> out = new ArrayList<>();
        for (CallSite cs : cg.callSitesFrom(caller)) {
            TacInstruction callIns = cs.callInstruction();
            if (callIns == null) continue;
            if (!reachesTarget(cs.callee(), target, ancestorsOfTarget)) continue;
            Integer i = indexIn(caller, callIns);
            if (i != null) out.add(i);
        }
        Collections.sort(out);
        return out;
    }

    /**
     * R317: whether a callee can reach the target.
     *
     * <p>The callee reaches the target when the target is the callee
     * itself, or when the callee is one of the functions that reach
     * the target.</p>
     */
    private static boolean reachesTarget(GlobalFunctionId callee,
            GlobalFunctionId target,
            Map<GlobalFunctionId, Integer> ancestorsOfTarget) {
        if (callee.equals(target)) return true;
        return ancestorsOfTarget.containsKey(callee);
    }

    /**
     * R316: the distance of every function that reaches a function.
     *
     * <p>The distance is the number of calls it takes, so the seed
     * itself is at distance zero and its callers at distance one.  The
     * search stops a few levels up: the callers of a caller are
     * usually the whole program, and a chain that long says little
     * about the order of two releases.</p>
     *
     * <p>R317: the search is bounded in the number of functions it
     * collects as well.  It is breadth-first, so the functions it
     * keeps are the closest ones - and the closest ones are the ones
     * the order question is about.  What the search did not explore is
     * simply not in the table, and a question the truncated table
     * cannot answer stays undecided: the order of such a pair falls
     * back to the checker's deterministic tie-break, which is a
     * tie-break and not a wrong answer.</p>
     */
    private Map<GlobalFunctionId, Integer> ancestorDistances(GlobalFunctionId seed) {
        Map<GlobalFunctionId, Integer> cached = ancestorCache.get(seed);
        if (cached != null) return cached;
        Map<GlobalFunctionId, Integer> out = new LinkedHashMap<>();
        out.put(seed, 0);
        List<GlobalFunctionId> frontier = new ArrayList<>();
        frontier.add(seed);
        for (int depth = 1;
                depth <= MAX_ANCESTOR_DEPTH && !frontier.isEmpty(); depth++) {
            List<GlobalFunctionId> next = new ArrayList<>();
            for (GlobalFunctionId f : frontier) {
                for (GlobalFunctionId caller : cg.callersOf(f)) {
                    if (out.containsKey(caller)) continue;
                    if (out.size() >= MAX_ANCESTORS) return out;   // bounded
                    out.put(caller, depth);
                    next.add(caller);
                }
            }
            frontier = next;
        }
        // The cache is this class's memory bound: one table per
        // release function, each of them bounded.  Past the cap the
        // table is computed and thrown away rather than kept.
        if (ancestorCache.size() < MAX_ANCESTOR_CACHE) {
            ancestorCache.put(seed, out);
        }
        return out;
    }

    /**
     * Whether every pair of call sites sits in branches that never
     * both run.
     */
    private boolean allMutuallyExclusive(GlobalFunctionId caller,
            List<Integer> ia, List<Integer> ib) {
        TacFunction fn = store.function(caller).orElse(null);
        if (fn == null) return false;
        CfgLiveness cfg = cfgOf(caller, fn);
        if (cfg == null) return false;
        for (int x : ia) {
            TacInstruction insx = instructionAt(caller, x);
            if (insx == null) return false;
            for (int y : ib) {
                TacInstruction insy = instructionAt(caller, y);
                if (insy == null) return false;
                if (!cfg.mutuallyExclusive(cfg.blockOf(insx), cfg.blockOf(insy))) {
                    return false;
                }
            }
        }
        return true;
    }

    // ─── the small readers ────────────────────────────────────────────

    /**
     * The instruction index of every instruction of a function.
     *
     * <p>An identity map, not a linked one: the instruction records
     * compare by value, so two equal instructions - the nops, two
     * identical calls - would share a key and the later one would
     * overwrite the earlier one's index.</p>
     */
    private Map<TacInstruction, Integer> indexOf(GlobalFunctionId fid,
            TacFunction fn) {
        Map<TacInstruction, Integer> out =
                indexByFunction.computeIfAbsent(fid, k -> {
                    Map<TacInstruction, Integer> map = new IdentityHashMap<>();
                    int i = 0;
                    for (TacBasicBlock block : fn.blocks()) {
                        for (TacInstruction ins : block.instructions()) {
                            map.put(ins, i++);
                        }
                    }
                    return map;
                });
        return out;
    }

    /** The index of an instruction of a function, or null. */
    private Integer indexIn(GlobalFunctionId fid, TacInstruction ins) {
        TacFunction fn = store.function(fid).orElse(null);
        if (fn == null) return null;
        return indexOf(fid, fn).get(ins);
    }

    /** The instruction at an index of a function, or null. */
    private TacInstruction instructionAt(GlobalFunctionId fid, int index) {
        TacFunction fn = store.function(fid).orElse(null);
        if (fn == null) return null;
        for (Map.Entry<TacInstruction, Integer> e : indexOf(fid, fn).entrySet()) {
            if (e.getValue() == index) return e.getKey();
        }
        return null;
    }

    /** The CFG reader of a function, built once. */
    private CfgLiveness cfgOf(GlobalFunctionId fid, TacFunction fn) {
        return cfgByFunction.computeIfAbsent(fid, k -> CfgLiveness.of(fn));
    }

    /**
     * The parameters a callee releases, built once per callee.
     *
     * <p>The answer needs the callee's whole body, and a body is
     * walked once per call site that reaches it, so the answer is
     * cached: without the cache the table would walk every callee
     * once per call site.</p>
     *
     * <p>R317: the summary is a path now, and this table only cares
     * about two of its readings - the file-scope object itself and the
     * thing it points at.  A release of a value that sits inside the
     * object gives back neither, so it is not a release of the
     * file-scope object and the table does not see it.</p>
     */
    private Map<Integer, MemoryOps.Level> freedParamsOf(GlobalFunctionId calleeId,
            TacFunction callee) {
        return freedParamsCache.computeIfAbsent(calleeId, k -> {
            Map<Integer, MemoryOps.Level> out = new LinkedHashMap<>();
            for (var e : MemoryOps.freedParamsOf(callee).entrySet()) {
                MemoryOps.Level level = MemoryOps.levelOf(e.getValue());
                if (level != null) out.put(e.getKey(), level);
            }
            return out;
        });
    }

    /**
     * Whether control flow can go from one instruction to another.
     *
     * <p>The answer is the CFG's: the two instructions have to sit in
     * blocks the control flow can go from one to the other.  An
     * unknown answer is a "yes" - a suppression that rests on an
     * incomplete CFG would hide a real defect.</p>
     */
    private boolean reaches(GlobalFunctionId fid, TacFunction fn,
            TacInstruction from, TacInstruction to) {
        CfgLiveness cfg = cfgOf(fid, fn);
        if (cfg == null) return true;
        String a = cfg.blockOf(from);
        String b = cfg.blockOf(to);
        if (a == null || b == null) return true;
        return cfg.canReach(a, b);
    }
}
