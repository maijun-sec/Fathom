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
package io.github.maijunsec.fathom.dfa.checkers.resource;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import io.github.maijunsec.fathom.dfa.analyze.CalleeTargets;
import io.github.maijunsec.fathom.dfa.analyze.CheckerContext;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.MemberCalls;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.dfa.analyze.pointer.GlobalVarScopes;
import io.github.maijunsec.fathom.dfa.analyze.pointer.StorageScopes;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;

/**
 * R311: <b>LOCK ORDER</b> check capability (CWE-833, deadlock).
 *
 * <p>Ported from Plumb's {@code
 * plumb-dfa/src/main/java/org/plumb/dfa/checkers/controlflow/DeadlockChecker.java}
 * and from its helper {@code
 * plumb-dfa/src/main/java/org/plumb/dfa/engine/LockIdentity.java}.  Plumb's
 * version runs on Java and Go; this one runs on C and C++, so the two places
 * that name a language's locking API are replaced:</p>
 *
 * <ul>
 *   <li><b>Which call acquires a lock.</b>  Plumb matches a signature
 *       ({@code *.lock/0}).  Here the call is matched against the engine's
 *       own {@code lock.acquire} sink family
 *       ({@code sink-families.properties}) - the same list the
 *       {@link LockLeakChecker} counts - so there is one list of locking
 *       APIs in the engine and not two.</li>
 *   <li><b>Which object a lock is.</b>  Plumb resolves the receiver's
 *       identity through the TAC's definition chain ({@code LockIdentity});
 *       the port does the same over Fathom's instruction shapes
 *       ({@link LockIdentity} below).</li>
 * </ul>
 *
 * <h3>The shape of the check</h3>
 *
 * <ol>
 *   <li>For each function, walk its instructions in order and collect the
 *       <b>ordered list of unique locks acquired</b> (a lock acquired twice
 *       counts once).</li>
 *   <li>Compare every pair of functions: when they acquire the <b>same
 *       set</b> of locks in a <b>different order</b>, that is a potential
 *       AB-BA deadlock - report it (CWE-833).</li>
 *   <li>A pair that acquires the same set in the same order stays silent,
 *       and so does a pair whose sets differ.</li>
 * </ol>
 *
 * <h3>Which call acquires a lock</h3>
 *
 * <p>A call acquires a lock when its <b>callee name</b> is in the
 * {@code lock.acquire} family.  The callee name is read the way the engine
 * reads it elsewhere:</p>
 *
 * <ul>
 *   <li>a <b>plain call</b> ({@code pthread_mutex_lock(&m)}) carries the
 *       API's name, and the lock is its <b>first argument</b>;</li>
 *   <li>a <b>member call</b> ({@code m.lock()}) is read through
 *       {@link MemberCalls} - the TAC has two lowerings for it, and the
 *       member's name is the callee name in both - and the lock is the
 *       <b>object the member belongs to</b>, not an argument.</li>
 * </ul>
 *
 * <p>The families carry the <b>C</b> spelling of the locking APIs.  A C++
 * mutex object is locked through a <b>method</b>, and the method's name is
 * the API's name without its prefix ({@code pthread_mutex_lock} -&gt;
 * {@code lock}, {@code std::mutex::lock()}).  The method spellings are
 * <b>derived from the families themselves</b> rather than listed a second
 * time: a spelling is the last token of an acquire entry, and it is
 * accepted only when a release entry's last token <b>ends with</b> it -
 * the release of the same API.  In the shipped families that is exactly
 * one pair, {@code lock} / {@code unlock}, which is what a C++
 * {@code std::mutex} spells.  (If the families ever carry the method
 * spelling directly - {@code lock} in {@code lock.acquire} - the family
 * match wins and the derivation becomes redundant.)</p>
 *
 * <h3>Which object a lock is</h3>
 *
 * <p>The identity of a lock is <b>not</b> the name of the operand the
 * call names.  A field read lands in a fresh temporary, so two reads of
 * one field have two names, and a comparison by name would pair nothing.
 * The identity is therefore resolved through the <b>definition chain</b>:
 * an assignment, a cast, a load, a member read and an element step are
 * followed to the object they name, so that two reads of one field agree
 * and two different fields do not.</p>
 *
 * <p>A name is not an object either, so the identity carries a
 * <b>scope</b>: a file-scope variable is keyed by the scope the taint
 * side uses ({@link GlobalVarScopes} - an external-linkage variable is
 * one object for the whole program, an internal-linkage one is one object
 * per translation unit), a class member is keyed by its class, and
 * anything else is keyed by the translation unit it lives in.  Two
 * functions that lock the same mutex therefore agree on the lock, and two
 * functions that lock two different mutexes do not.</p>
 *
 * <h3>Limitations</h3>
 *
 * <ul>
 *   <li>The order is the linear order of the acquisitions in the
 *       function's instruction list.  A function with conditional
 *       acquisitions is treated as "all locks are acquired", which can
 *       over-fire.</li>
 *   <li>Only the AB-BA shape is detected: two functions, the same set of
 *       locks, opposite orders.  A cycle over three or more locks is out
 *       of scope.</li>
 *   <li>The checker does not know which threads call which function, so
 *       it reports a <b>potential</b> deadlock.</li>
 *   <li>The identity of an address-of constant carries the name of the
 *       object and nothing else, so a local that shadows a file-scope
 *       variable of the same name cannot be told apart from it (the same
 *       limit the taint side's scope table has).</li>
 * </ul>
 *
 * <h3>Side-table / IR impact</h3>
 *
 * <p>None.  The checker is a pure consumer of the {@code lock.acquire}
 * sink family; no new {@code TacInstruction}, no IR change, no
 * side-table.  The findings reuse {@link Finding.Kind#SUSPICIOUS_PATH},
 * the same kind the {@link LockLeakChecker} uses for the other half of
 * the lock family, so consumers route by rule id.</p>
 */
public final class LockOrderChecker extends DfaChecker {

    /** The rule id the findings carry. */
    public static final String RULE_ID = "LOCK_ORDER";

    /**
     * Per program: the lock sequence of every function that acquires at
     * least two locks, keyed by the function's global id.
     *
     * <p>A concurrent map: the per-function pass may run on several
     * workers at once, and each of them writes the sequence of the
     * function it walked.</p>
     */
    private final Map<String, LockSequence> collected = new ConcurrentHashMap<>();

    /** Per program: the pairs already reported, so a repeated post-pass
     *  does not report the same pair twice. */
    private final Set<String> reported = ConcurrentHashMap.newKeySet();

    /** The scope of the file-scope variables, for the identity of a
     *  global lock.  Built once per engine run. */
    private GlobalVarScopes scopes;

    /** The names of the APIs that acquire a lock. */
    private Set<String> acquireFamily = Set.of();

    /** The method spelling of a locking API - the C++ form of a name the
     *  family carries.  Derived from the two families; see the class
     *  comment. */
    private Set<String> methodSpellings = Set.of();

    public LockOrderChecker() {
        // No fact kinds.  The check is a pure consumer of the
        // lock.acquire sink family.  The families are read here as well
        // as in initEngine, so the checker is usable outside the engine.
        readFamilies();
    }

    /** Read the lock families and derive the method spellings. */
    private void readFamilies() {
        SinkFamilyRegistry families = SinkFamilyRegistry.defaults();
        Set<String> acquire = families.family("lock.acquire");
        Set<String> release = families.family("lock.release");
        acquireFamily = acquire;
        methodSpellings = methodSpellings(acquire, release);
    }

    @Override public String id() { return "LockOrder"; }

    @Override public String description() {
        return "CWE-833: potential AB-BA deadlock (two functions lock the same "
                + "set of locks in opposite orders)";
    }

    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }

    @Override public String findingRuleId() { return RULE_ID; }

    @Override public Set<FactKind> readKinds() { return Set.of(); }

    @Override
    public void initEngine(CheckerContext ctx) {
        collected.clear();
        reported.clear();
        readFamilies();
        // R318: the scope table belongs to the program, so it is
        // built once per run and shared - this checker used to build
        // a copy of its own.
        scopes = ctx.programTables().scopes();
    }

    /**
     * Collect the lock sequence of this function: the ordered list of the
     * unique locks it acquires.
     */
    @Override
    public void initFunction(DfaFunctionState fs) {
        // The key is the function's global id, so two functions of the
        // same name in two translation units do not collide.
        String key = fs.functionId().toString();
        LockSequence sequence = lockSequence(fs, key);
        // A function that acquires fewer than two locks has no order to
        // disagree about.
        if (sequence == null || sequence.locks.size() < 2) return;
        collected.put(key, sequence);
    }

    /**
     * Compare every pair of functions and report the ones that acquire
     * the same set of locks in opposite orders.
     *
     * <p>This is Plumb's {@code finish()}: the comparison needs the
     * sequence of every function, so it runs once the per-function pass
     * is over.</p>
     */
    @Override
    public void postPass(FindingReporter reporter) {
        if (collected.size() < 2) return;
        // The map is concurrent, so its iteration order is not fixed.
        // The pairs are compared in the order of the functions' ids, so
        // the report does not depend on the order the workers finished
        // in.
        List<Map.Entry<String, LockSequence>> entries =
                new ArrayList<>(collected.entrySet());
        entries.sort(Map.Entry.comparingByKey());
        for (int i = 0; i < entries.size(); i++) {
            for (int j = i + 1; j < entries.size(); j++) {
                LockSequence a = entries.get(i).getValue();
                LockSequence b = entries.get(j).getValue();
                // Different sets of locks: the two functions do not
                // contend for the same objects, so they cannot deadlock
                // against each other.
                if (!sameSet(a.locks, b.locks)) continue;
                // The same order: no inversion.
                if (sameOrder(a.locks, b.locks)) continue;
                if (!reported.add(a.key + "|" + b.key)) continue;
                reporter.report(finding(a, b));
            }
        }
    }

    /** The finding for one inverted pair. */
    private Finding finding(LockSequence a, LockSequence b) {
        String message = "Potential AB-BA deadlock between '" + a.displayName()
                + "' and '" + b.displayName() + "': they acquire the same set "
                + "of locks (" + a.locks + ") in opposite orders ("
                + b.locks + "). Two threads calling these functions "
                + "concurrently can deadlock (CWE-833).";
        return new Finding(
                Finding.Kind.SUSPICIOUS_PATH,
                defaultSeverity(),
                message,
                a.function, a.firstAcquire, null, null,
                RULE_ID, List.of("cwe-833"));
    }

    /**
     * The lock sequence of one function: the ordered list of the unique
     * locks it acquires.
     */
    private LockSequence lockSequence(DfaFunctionState fs, String key) {
        TacFunction fn = fs.function();
        Map<String, TacInstruction> producers = producerMap(fn);
        LockIdentity ids = new LockIdentity(fn, producers, scopes,
                StorageScopes.fileOf(fs.functionId()));
        List<String> locks = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        TacInstruction firstAcquire = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) continue;
                TacOperand lock = acquiredLock(call, producers);
                if (lock == null) continue;
                String id = ids.of(lock);
                if (id == null || id.isEmpty()) continue;
                // Dedup: a function that acquires the same lock twice
                // still holds it once in its order.
                if (seen.add(id)) locks.add(id);
                if (firstAcquire == null) firstAcquire = ins;
            }
        }
        if (locks.isEmpty()) return null;
        return new LockSequence(locks, fn, firstAcquire, key);
    }

    /**
     * The lock a call acquires, or {@code null} when the call does not
     * acquire one.
     *
     * <p>A member call's lock is the object the member belongs to; a
     * plain call's lock is its first argument.</p>
     */
    private TacOperand acquiredLock(TacInstruction.Call call,
                                    Map<String, TacInstruction> producers) {
        MemberCalls.MemberCall member = MemberCalls.of(call, producers);
        if (member != null) {
            if (!isAcquireName(member.memberName(), true)) return null;
            return member.aggregate();
        }
        String name = CalleeTargets.sinkOperandName(call.function());
        if (name == null) return null;
        if (!isAcquireName(name, false)) return null;
        if (call.arguments().isEmpty()) return null;
        return call.arguments().get(0);
    }

    /**
     * Whether a name is the name of an API that acquires a lock.
     *
     * @param name      the callee name
     * @param member    true for a member call, whose name may be the
     *                  method spelling of a family entry
     */
    private boolean isAcquireName(String name, boolean member) {
        if (name == null || name.isEmpty()) return false;
        if (acquireFamily.contains(name)) return true;
        // The method spelling only applies to a member call: it is the
        // C++ form of an API name, and a free function that happens to
        // be called "lock" is not one.
        return member && methodSpellings.contains(name);
    }

    /**
     * The method spellings of the locking APIs, derived from the two
     * families.
     *
     * <p>A spelling is the last token of an acquire entry, and it is
     * accepted only when a release entry's last token <b>ends with</b> it
     * - the release of the same API.  In the shipped families that is the
     * one pair {@code lock} / {@code unlock}, which is what a C++
     * {@code std::mutex} spells.</p>
     */
    private static Set<String> methodSpellings(Set<String> acquire,
                                               Set<String> release) {
        Set<String> out = new HashSet<>();
        for (String a : acquire) {
            String at = lastToken(a);
            if (at.isEmpty()) continue;
            for (String r : release) {
                String rt = lastToken(r);
                if (rt.length() > at.length() && rt.endsWith(at)) {
                    out.add(at);
                    break;
                }
            }
        }
        return out;
    }

    /** The last {@code _}-separated token of an API name. */
    private static String lastToken(String name) {
        if (name == null) return "";
        int idx = name.lastIndexOf('_');
        return idx < 0 ? name : name.substring(idx + 1);
    }

    /** What produced each variable of a function, by its versioned name. */
    private static Map<String, TacInstruction> producerMap(TacFunction fn) {
        Map<String, TacInstruction> out = new HashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                String defined = definedName(ins);
                if (defined != null) out.put(defined, ins);
            }
        }
        return out;
    }

    /** The variable an instruction defines, or {@code null}. */
    private static String definedName(TacInstruction ins) {
        TacOperand target = null;
        if (ins instanceof TacInstruction.Assign a) target = a.target();
        else if (ins instanceof TacInstruction.Cast c) target = c.target();
        else if (ins instanceof TacInstruction.Load l) target = l.target();
        else if (ins instanceof TacInstruction.GetElementPtr g) target = g.target();
        else if (ins instanceof TacInstruction.ExtractValue e) target = e.target();
        else if (ins instanceof TacInstruction.InsertValue i) target = i.target();
        else if (ins instanceof TacInstruction.MemberLoad m) target = m.target();
        else if (ins instanceof TacInstruction.ArrayLoad a) target = a.target();
        else if (ins instanceof TacInstruction.Alloca a) target = a.target();
        else if (ins instanceof TacInstruction.Alloc a) target = a.target();
        else if (ins instanceof TacInstruction.Call c) target = c.target();
        if (target instanceof TacOperand.TacVar v) return v.toString();
        return null;
    }

    /** Whether two lock sequences hold the same set of locks. */
    private static boolean sameSet(List<String> a, List<String> b) {
        if (a.size() != b.size()) return false;
        Set<String> sa = new HashSet<>(a);
        return sa.containsAll(b);
    }

    /** Whether two lock sequences acquire their locks in the same order. */
    private static boolean sameOrder(List<String> a, List<String> b) {
        if (a.size() != b.size()) return false;
        for (int i = 0; i < a.size(); i++) {
            if (!a.get(i).equals(b.get(i))) return false;
        }
        return true;
    }

    /**
     * The lock sequence of one function, with the function it belongs to.
     */
    private static final class LockSequence {
        final List<String> locks;
        final TacFunction function;
        /** The first acquisition, for the finding's location. */
        final TacInstruction firstAcquire;
        /** The function's global id, for the dedup key. */
        final String key;

        LockSequence(List<String> locks, TacFunction function,
                     TacInstruction firstAcquire, String key) {
            this.locks = locks;
            this.function = function;
            this.firstAcquire = firstAcquire;
            this.key = key;
        }

        /** The name the finding names the function by. */
        String displayName() {
            String cls = function.enclosingClass();
            String name = function.qualifiedName();
            if (cls == null || cls.isEmpty()) return name;
            return cls + "::" + name;
        }
    }

    /**
     * The identity of the lock a call operates on.
     *
     * <p>Ported from Plumb's {@code
     * plumb-dfa/src/main/java/org/plumb/dfa/engine/LockIdentity.java}.
     * Plumb resolves the receiver's identity through the TAC's definition
     * chain - a field is read into a fresh temporary, so the receiver's
     * <em>name</em> pairs nothing - and the port does the same over
     * Fathom's instruction shapes.</p>
     */
    private static final class LockIdentity {

        /** How deep a definition chain may go before it is treated as a
         *  cycle rather than followed. */
        private static final int MAX_DEPTH = 8;

        private final TacFunction function;
        private final Map<String, TacInstruction> producers;
        private final GlobalVarScopes scopes;
        private final String file;

        LockIdentity(TacFunction function,
                     Map<String, TacInstruction> producers,
                     GlobalVarScopes scopes,
                     String file) {
            this.function = function;
            this.producers = producers;
            this.scopes = scopes;
            this.file = file;
        }

        /**
         * The identity of the lock the operand names.
         *
         * @param operand the call's lock operand
         * @return the identity, or {@code null} when the operand names
         *         nothing that can be a lock
         */
        String of(TacOperand operand) {
            return resolve(operand, 0);
        }

        private String resolve(TacOperand operand, int depth) {
            if (operand == null) return null;
            if (operand instanceof TacOperand.TacConst c) {
                TacOperand.AddressOf address = TacAddresses.addressOf(c);
                if (address != null) {
                    if (!address.designatesNamedObject()) return null;
                    return scopedName(address.baseName()) + address.memberPath();
                }
                // The pre-R607 form: the address is a string literal
                // that starts with "&".
                String legacy = TacAddresses.legacyBaseName(c);
                if (legacy != null) return scopedName(legacy);
                if (c.value() instanceof String s) return "const:" + s;
                return null;
            }
            if (operand instanceof TacOperand.TacVar v) {
                if (depth > MAX_DEPTH) return scopedName(v.name());
                TacInstruction producer = producers.get(v.toString());
                if (producer == null) return scopedName(v.name());
                if (producer instanceof TacInstruction.Assign a) {
                    return resolve(a.source(), depth + 1);
                }
                if (producer instanceof TacInstruction.Cast c) {
                    return resolve(c.source(), depth + 1);
                }
                if (producer instanceof TacInstruction.Load l) {
                    return resolve(l.address(), depth + 1);
                }
                if (producer instanceof TacInstruction.ExtractValue e) {
                    String base = resolve(e.aggregate(), depth + 1);
                    if (base == null) return null;
                    return "field:" + memberName(e) + "@" + base;
                }
                if (producer instanceof TacInstruction.MemberLoad m) {
                    String base = resolve(m.base(), depth + 1);
                    if (base == null) return null;
                    return "field:" + m.field() + "@" + base;
                }
                if (producer instanceof TacInstruction.GetElementPtr g) {
                    String base = resolve(g.base(), depth + 1);
                    if (base == null) return null;
                    StringBuilder sb = new StringBuilder("elem:").append(base);
                    for (TacOperand index : g.indices()) {
                        sb.append('#').append(indexText(index));
                    }
                    return sb.toString();
                }
                if (producer instanceof TacInstruction.ArrayLoad a) {
                    String base = resolve(a.base(), depth + 1);
                    if (base == null) return null;
                    return "elem:" + base + "#" + indexText(a.index());
                }
                // A call result, an allocation, a phi: nothing here names
                // a lock.
                return null;
            }
            return null;
        }

        /** The member's name, or the ordinal when it has none. */
        private static String memberName(TacInstruction.ExtractValue e) {
            if (e.memberName() != null && !e.memberName().isEmpty()) {
                return e.memberName();
            }
            return e.indices().isEmpty() ? "?" : String.valueOf(e.indices().get(0));
        }

        /** The text of an index operand. */
        private static String indexText(TacOperand index) {
            if (index == null) return "?";
            if (index instanceof TacOperand.TacConst c) {
                return c.value() == null ? "?" : String.valueOf(c.value());
            }
            if (index instanceof TacOperand.TacVar v) return v.name();
            return "?";
        }

        /**
         * The scope-qualified name of a named object.
         *
         * <p>A file-scope variable is keyed by the scope the taint side
         * uses, so an external-linkage variable is one object for the
         * whole program and an internal-linkage one is one object per
         * translation unit.  A class member is keyed by its class, and
         * anything else is keyed by the translation unit it lives in.</p>
         */
        private String scopedName(String name) {
            if (name == null || name.isEmpty()) return "";
            if (scopes != null && file != null) {
                String key = scopes.keyOfInFile(name, file);
                if (key != null) return key;
            }
            String cls = function.enclosingClass();
            if (cls != null && !cls.isEmpty()) {
                return "class:" + file + "#" + cls + "#" + name;
            }
            return "file:" + file + "#" + name;
        }
    }
}
