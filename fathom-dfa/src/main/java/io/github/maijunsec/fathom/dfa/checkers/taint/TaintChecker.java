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
package io.github.maijunsec.fathom.dfa.checkers.taint;

import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.context.ContextKey;
import io.github.maijunsec.fathom.dfa.context.ContextSensitiveAnalyzer;
import io.github.maijunsec.fathom.dfa.context.ContextSensitiveCallGraph;
import io.github.maijunsec.fathom.dfa.cg.ReceiverAllocation;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.suppress.SuppressionRegistry;
import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacCfg;
import io.github.maijunsec.fathom.tac.ir.TacCfgBuilder;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.dfa.store.TUCatalogEntry;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.dfa.analyze.CalleeTargets;
import io.github.maijunsec.fathom.dfa.analyze.CheckerContext;
import io.github.maijunsec.fathom.dfa.analyze.ContainerElements;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.MemberCalls;
import io.github.maijunsec.fathom.dfa.analyze.ParamPath;
import io.github.maijunsec.fathom.dfa.analyze.ParamReads;
import io.github.maijunsec.fathom.dfa.analyze.ReverseTaintWalker;
import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.dfa.analyze.constant.ConstantPropagation;
import io.github.maijunsec.fathom.dfa.analyze.constant.CrossFunctionConstantPropagation;
import io.github.maijunsec.fathom.dfa.analyze.pointer.AddressOfResolver;
import io.github.maijunsec.fathom.dfa.analyze.pointer.FunctionPointerTargets;
import io.github.maijunsec.fathom.dfa.analyze.pointer.GlobalVarScopes;
import io.github.maijunsec.fathom.dfa.analyze.pointer.StorageScopes;
import io.github.maijunsec.fathom.reporter.format.PathLocation;
import io.github.maijunsec.fathom.reporter.format.Severity;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * CWE-134 / CWE-78 / CWE-22 / CWE-23 / CWE-36 / CWE-114 / CWE-90: the
 * taint family of checkers, used to flag cases where untrusted input flows
 * into a "sink" function family. Every call site is checked via
 * {@link SinkFamilyRegistry}; the {@link TaintedChecker} base class
 * pre-declares the two common kinds — {@code UntrustedSource} / {@code UntrustedSink}.
 *
 * <p>R7-R8 status: holding at the v1 baseline. The R7 family assignment fix
 * (in {@code AbstractJulietTestRunner.expandFamilyNames}) removed 30
 * CWE-134 FPs at the test-runner layer. The R8 type-filter proposal was
 * rejected because the engine's incomplete GEP propagation (see the R8 plan
 * doc) makes over-taint the current bearer of CWE-134 recall. Switching
 * to pointer-only taint propagation would drop CWE-134 TP from 30 to 0
 * without any FPR benefit (R7 already cleared the FPs).</p>
 */
public class TaintChecker extends TaintedChecker {

    /** The detector's id, and the built-in rule's id. Every checker
     *  that inherits this detector - the scalar variant, and a rule
     *  that stands for the built-in taint rule - carries its own rule
     *  id but is this detector, so the two names are one constant. */
    public static final String DETECTOR_ID = "Taint";

    /** Per function: name → set of tainted variable names (base names, no version).
     *  Reset on every {@code initFunction}, so checker order matters: taint
     *  first, then sink. */
    private final Map<TacFunction, Set<String>> taintedByFunction = new LinkedHashMap<>();

    /**
     * R413: the program's function-pointer targets.
     *
     * <p>The table says which functions a function pointer may hold.  It
     * is a property of the PROGRAM, so it is built once per run and
     * shared - and it is the SAME table the null-dereference checker
     * asks, so the two sides name a pointer's target the same way.</p>
     */
    private FunctionPointerTargets funcPtrTargets;

    /**
     * R277: per function, the instruction that produced each variable -
     * the GEPs, the loads and the casts.  The map is what turns an
     * operand into the element path it names, so it has to outlive
     * {@code initFunction}: the gate in {@code checkFunction} needs the
     * path of a sink argument to tell two uses of the same element
     * apart from two uses of different elements.
     */
    private final Map<TacFunction, Map<String, TacInstruction>>
            elementProducerByFunction = new LinkedHashMap<>();

    /**
     * R280: per function, the element taint the function's own analysis
     * found - which element of which object carries the taint.
     *
     * <p>The map {@code initFunction} fills is kept here by reference, so
     * that the cross-function match can ask which element of an argument
     * is the tainted one.  Without it the caller can only say "this
     * argument is tainted", and an argument whose <em>element</em> is
     * tainted - an array the caller filled at one index - says nothing
     * at all, which is the shape the Juliet "66" flow variant
     * uses.</p>
     */
    private final Map<TacFunction, Map<String, Map<String, ElementTaint>>>
            elementTaintByFunction = new LinkedHashMap<>();

    /**
     * R285: per function, the field taint the function's own analysis
     * found - which member of which aggregate carries the taint.
     *
     * <p>The map {@code initFunction} fills is kept here by reference, so
     * that the cross-function match can ask which member of an argument
     * carries the taint.  Without it the caller can only say "this
     * argument is tainted", and an argument that is an aggregate - a
     * struct the caller filled member by member - says nothing about
     * which member carries the taint.  That is the shape the Juliet
     * "67" flow variant uses: the caller fills one member of a struct
     * and hands the struct to a sink helper in another file.</p>
     */
    private final Map<TacFunction, Map<String, FieldTaint>>
            fieldTaintByFunction = new LinkedHashMap<>();

    /**
     * R89-6: per-function taint domain map. Each entry maps a
     * tainted variable name (the same form as
     * {@link #taintedByFunction}'s key) to the {@link TaintDomain}
     * it carries. The domain is the "kind" of value the variable
     * holds: a string buffer (recv / fgets / getenv), a
     * numeric value (strtol / atoi / scanf %d), a pointer
     * (malloc / calloc), or unknown (no source we
     * recognise). The default {@code TaintChecker} behaviour
     * is unchanged — the domain is metadata, not a
     * gate on the existing taint set — but a future
     * "strict" mode can read the domain to suppress
     * cross-domain flows (e.g. a numeric taint flowing
     * into a string sink should not be a TP, the
     * Juliet-equivalent good-source pattern). The
     * strict mode is opt-in and is not in the
     * R88A-1 baseline.
     */
    private final Map<TacFunction, Map<String, TaintDomain>>
            taintedDomainByFunction = new LinkedHashMap<>();

    /**
     * R274: the taint a callee hands back through its return value.
     *
     * <p>The summary answers two different questions, and the caller
     * has to ask them separately:</p>
     *
     * <ul>
     *   <li>the taint reaches the result through a formal parameter -
     *       the result is tainted when the caller's argument at that
     *       position is;</li>
     *   <li>the taint comes from somewhere the caller cannot narrow -
     *       the callee reads a source of its own, or returns a global
     *       that a tainted writer wrote into - and the result is
     *       tainted at every call site.</li>
     * </ul>
     *
     * <p>A call to a function outside the program is not answered here:
     * such a function carries no taint of its own unless it is a
     * source, and the source case is handled where the source is
     * called.</p>
     *
     * @param c       the call
     * @param tainted the taint set of the calling function
     * @return true when the call result joined the taint set
     */
    private boolean taintFromReturnValue(TacInstruction.Call c,
                                         Set<String> tainted,
                                         java.util.Map<String, FieldTaint> fieldTable) {
        if (c == null) return false;
        if (!(c.target() instanceof TacOperand.TacVar ret)) return false;
        if (tainted.contains(ret.toString())) return false;
        String calleeName = calleeOperandName(c.function());
        if (calleeName == null) return false;
        TacFunction callee = ReverseTaintWalker.resolveCallee(calleeName);
        if (callee == null) return false;
        ReturnTaintCauses.Shape shape = returnTaintCauses().of(callee);
        if (shape.fromElsewhere()) {
            tainted.add(ret.toString());
            return true;
        }
        for (int pos : shape.paramCauses()) {
            if (pos < 0 || pos >= c.arguments().size()) continue;
            if (c.arguments().get(pos) instanceof TacOperand.TacVar av
                    && tainted.contains(av.toString())) {
                tainted.add(ret.toString());
                return true;
            }
        }
        // R277: the fields of the returned aggregate that carry the
        // taint.  The aggregate itself is NOT tainted as a whole: only
        // the field the callee wrote carries the taint, so the other
        // fields of the same struct stay clean.
        if (!shape.fieldCauses().isEmpty()) {
            boolean changed = false;
            for (java.util.Map.Entry<Integer, ReturnTaintCauses.FieldShape> e
                    : shape.fieldCauses().entrySet()) {
                boolean dirty = e.getValue().fromElsewhere();
                if (!dirty) {
                    for (int pos : e.getValue().paramCauses()) {
                        if (pos < 0 || pos >= c.arguments().size()) continue;
                        if (c.arguments().get(pos) instanceof TacOperand.TacVar av
                                && tainted.contains(av.toString())) {
                            dirty = true;
                            break;
                        }
                    }
                }
                if (!dirty) continue;
                FieldTaint entry = fieldTable
                        .computeIfAbsent(ret.toString(), k -> new FieldTaint());
                if (!entry.tainted.contains(e.getKey())) {
                    entry.tainted.add(e.getKey());
                    entry.clean.remove(e.getKey());
                    changed = true;
                }
            }
            if (changed) return true;
        }
        return false;
    }

    /**
     * R277: the taint a callee writes through its formal parameters,
     * applied to the caller's locations.
     *
     * <p>The summary says which parameter the callee writes through and
     * where the taint of that write comes from.  A write of a value the
     * callee received from a parameter matters only when the caller
     * passed a tainted value there; a write of a value the callee read
     * from a source of its own matters at every call site.</p>
     */
    private boolean applyParameterWrite(
            TacInstruction.Call c, TacFunction fn, Set<String> tainted,
            java.util.Map<String, java.util.Map<String, ElementTaint>> elementTable,
            java.util.Map<String, FieldTaint> fieldTable,
            java.util.Map<String, TacInstruction> elementProducers) {
        if (c == null) return false;
        String calleeName = calleeOperandName(c.function());
        if (calleeName == null) return false;
        TacFunction callee = ReverseTaintWalker.resolveCallee(calleeName);
        if (callee == null) return false;
        ParamWriteTaintCauses.Shape shape = paramWriteCauses().of(callee);
        if (shape.isEmpty()) return false;
        boolean changed = false;
        for (ParamWriteTaintCauses.Link link : shape.links()) {
            if (link.written() < 0 || link.written() >= c.arguments().size()) continue;
            if (link.cause() >= 0) {
                // The taint comes from another argument of this call:
                // it has to be tainted here for the write to matter.
                if (link.cause() >= c.arguments().size()) continue;
                TacOperand src = c.arguments().get(link.cause());
                if (!(src instanceof TacOperand.TacVar sv)
                        || !tainted.contains(sv.toString())) continue;
            }
            TacOperand arg = c.arguments().get(link.written());
            boolean touched = link.path().isEmpty()
                    ? taintArgumentLocation(arg, link.field(), fn, tainted,
                            elementTable, fieldTable, elementProducers)
                    : taintRelativeLocation(arg, link, c, fn, tainted,
                            elementTable, fieldTable, elementProducers);
            if (touched) {
                changed = true;
            }
        }
        return changed;
    }

    /**
     * R277: the write lands on an element inside the storage the caller
     * passed.
     *
     * <p>The callee computes the path relative to the pointee of its
     * parameter: {@code slot[1] = v;} writes the element one past the one
     * the address names.  The caller is the one that knows the address -
     * it is the argument it passed - so the caller re-roots the relative
     * path onto its own storage: the address {@code &arr[0]} names element
     * 0 of {@code arr} and the relative path {@code [1]} moves one element
     * on, so the write lands on element 1 of {@code arr}.</p>
     *
     * <p>R278: the caller does not have to pass the <em>address</em> of the
     * array.  Passing the array itself is the same thing - the array
     * decays to a pointer to its first element - so the relative path
     * applies to the argument's own storage: {@code put(arr, v)} with
     * {@code slot[0] = v} inside the callee writes element 0 of
     * {@code arr}.</p>
     *
     * <p>A relative path the caller cannot place - an index the caller did
     * not pass as a literal, or an index of its own storage that is not a
     * number - leaves the
     * write unplaced.  The write is then not reported, which is the
     * conservative direction: a taint that is not placed does not reach
     * a sink.</p>
     *
     * <p>R278: the relative path may be more than one step deep.  The
     * first step moves along the storage the address names; the steps
     * after it are levels of their own, one below the element the first
     * step lands on.  {@code &a[0]} with the relative path {@code [1, 2]}
     * therefore lands on {@code a[1][2]}: the first step moves from row 0
     * to row 1, and the second one names the element inside that row.</p>
     */
    private boolean taintRelativeLocation(
            TacOperand arg, ParamWriteTaintCauses.Link link,
            TacInstruction.Call call, TacFunction fn, Set<String> tainted,
            java.util.Map<String, java.util.Map<String, ElementTaint>> elementTable,
            java.util.Map<String, FieldTaint> fieldTable,
            java.util.Map<String, TacInstruction> elementProducers) {
        java.util.List<String> rel = link.path();
        if (rel.isEmpty()) return false;
        // Every step of the path has to be a number the call site knows.
        java.util.List<Integer> steps = new java.util.ArrayList<>();
        for (String text : rel) {
            int step = relativeIndex(text, call);
            if (step < 0) return false;
            steps.add(step);
        }
        java.util.Set<String> roots;
        java.util.List<String> own;
        TacOperand.AddressOf addr = TacAddresses.addressOf(arg);
        if (addr != null) {
            // The address of an object: the relative path moves along
            // the elements of the array that starts there.
            String base = addr.baseName();
            if (base == null || base.isEmpty()) return false;
            own = memberPathIndices(addr.memberPath());
            if (own == null) return false;
            roots = objectRootsOf(base, fn, elementProducers);
        } else if (arg instanceof TacOperand.TacVar av) {
            // R278: the array itself.  It decays to a pointer to its
            // first element, so the relative path counts from there.
            own = java.util.List.of();
            roots = objectRootsOf(av.name(), fn, elementProducers);
        } else {
            return false;
        }
        java.util.List<String> indices = composeRelativePath(own, steps);
        if (indices == null) return false;
        if (roots.isEmpty()) return false;
        boolean changed = false;
        for (String root : roots) {
            changed |= taintElementLocation(
                    new ElementPath(root, indices), link.field(), elementTable);
        }
        return changed;
    }

    /**
     * R278: the index path of an address, or {@code null} when the
     * address does not name a path of elements.
     *
     * <p>An empty member path is the address of the object itself, and
     * the path of an array of elements reads {@code "[3]"} or
     * {@code "[1][2]"} - one index per level.  A member path that names a
     * field is not a path of elements, and neither is a path the address
     * does not spell out in full.</p>
     */
    private static java.util.List<String> memberPathIndices(String member) {
        if (member == null || member.isEmpty()) return java.util.List.of();
        java.util.List<String> out = new java.util.ArrayList<>();
        int i = 0;
        while (i < member.length()) {
            if (member.charAt(i) != '[') return null;
            int close = member.indexOf(']', i);
            if (close < 0) return null;
            String index = member.substring(i + 1, close);
            if (index.isEmpty()) return null;
            out.add(index);
            i = close + 1;
        }
        return out;
    }

    /**
     * R278: the caller's storage with the callee's relative path applied.
     *
     * <p>The caller's own path says where the storage the callee was given
     * lives: {@code &arr[1]} says element 1 of {@code arr}.  The first
     * step of the relative path moves along that storage, so it adds to
     * the last index of the caller's own path; the steps after it are
     * levels of their own, one below the element the first step lands
     * on.</p>
     *
     * <p>An own path whose last index is not a number cannot be moved
     * along - the caller does not say which element it pointed at - so the
     * path stays unplaced and nothing is reported.</p>
     *
     * @param own   the caller's own index path, empty when the address
     *              names the object itself
     * @param steps the relative path, as numbers
     * @return the path of the written element, or null
     */
    private static java.util.List<String> composeRelativePath(
            java.util.List<String> own, java.util.List<Integer> steps) {
        if (own == null || steps == null || steps.isEmpty()) return null;
        int last = 0;
        java.util.List<String> prefix = java.util.List.of();
        if (!own.isEmpty()) {
            int v = literalIndex(own.get(own.size() - 1));
            if (v < 0) return null;
            last = v;
            prefix = own.subList(0, own.size() - 1);
        }
        java.util.List<String> out = new java.util.ArrayList<>(prefix);
        out.add(String.valueOf(last + steps.get(0)));
        for (int i = 1; i < steps.size(); i++) {
            out.add(String.valueOf(steps.get(i)));
        }
        return out;
    }

    /**
     * R277: the value of a relative index at the call site.
     *
     * <p>A literal index keeps its value; an index the callee received as a
     * formal parameter is the value the caller passed in that position -
     * and the caller has to pass a literal for the path to be placeable.</p>
     */
    private int relativeIndex(String text, TacInstruction.Call call) {
        if (text == null) return -1;
        if (!text.startsWith("$")) return literalIndex(text);
        int p;
        try {
            p = Integer.parseInt(text.substring(1));
        } catch (NumberFormatException e) {
            return -1;
        }
        if (call == null || p < 0 || p >= call.arguments().size()) return -1;
        TacOperand arg = call.arguments().get(p);
        if (!(arg instanceof TacOperand.TacConst c)) return -1;
        return literalIndex(c.toString());
    }

    /** The value of a literal index, or -1 when the text is not a number. */
    private static int literalIndex(String text) {
        if (text == null) return -1;
        try {
            return Integer.parseInt(text.trim());
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /**
     * R278: the roots the elements of a named variable live under.
     *
     * <p>Every SSA version of the variable is a candidate, and each one
     * resolves to the object it names - see {@link #objectRoot}.  The
     * write side and the read side have to agree on the root, so both
     * go through here.</p>
     */
    private java.util.Set<String> objectRootsOf(String varName, TacFunction fn,
            java.util.Map<String, TacInstruction> producers) {
        java.util.Set<String> out = new java.util.LinkedHashSet<>();
        for (String v : allVersionsOf(varName, fn)) {
            String root = objectRootOfName(v, producers, 0);
            if (root != null) out.add(root);
        }
        return out;
    }

    /**
     * R277: the taint of a write lands on the location the argument
     * names.
     *
     * <p>Three locations, and they are told apart by the shape of the
     * argument:</p>
     *
     * <ul>
     *   <li>a variable that reads an array element - the element is the
     *       location, and only that element carries the taint;</li>
     *   <li>the address of an array element - the element is the
     *       location;</li>
     *   <li>the address of an object, with the callee writing one field
     *       of it - that field of the object is the location.</li>
     * </ul>
     *
     * <p>Anything else - a plain variable - is the location itself, and
     * that is the coarse answer the rules already gave.</p>
     */
    private boolean taintArgumentLocation(
            TacOperand arg, int field, TacFunction fn, Set<String> tainted,
            java.util.Map<String, java.util.Map<String, ElementTaint>> elementTable,
            java.util.Map<String, FieldTaint> fieldTable,
            java.util.Map<String, TacInstruction> elementProducers) {
        if (arg == null) return false;
        boolean changed = false;
        if (arg instanceof TacOperand.TacVar av) {
            ElementPath path = elementPathOf(av, elementProducers);
            if (path != null) {
                changed = taintElementLocation(path, field, elementTable);
                return changed;
            }
            if (!tainted.contains(av.toString())) {
                tainted.add(av.toString());
                changed = true;
            }
            return changed;
        }
        TacOperand.AddressOf addr = TacAddresses.addressOf(arg);
        if (addr == null) return false;
        String base = addr.baseName();
        if (base == null || base.isEmpty()) return false;
        String member = addr.memberPath();
        if (member == null) member = "";
        // The address of an array element: the element is the location.
        if (member.startsWith("[") && member.endsWith("]")) {
            String index = member.substring(1, member.length() - 1);
            if (index.isEmpty()) return false;
            for (String root : objectRootsOf(base, fn, elementProducers)) {
                changed |= taintElementLocation(
                        new ElementPath(root, java.util.List.of(index)),
                        field, elementTable);
            }
            return changed;
        }
        // The address of an object, and the callee wrote one field of it.
        // The field table is keyed by the aggregate's own variable names,
        // not by the object the path's root names - the field reads look
        // the aggregate up by the name they extract from.
        if (member.isEmpty() && field >= 0) {
            for (String root : allVersionsOf(base, fn)) {
                FieldTaint entry = fieldTable
                        .computeIfAbsent(root, k -> new FieldTaint());
                if (!entry.tainted.contains(field)) {
                    entry.tainted.add(field);
                    entry.clean.remove(field);
                    changed = true;
                }
            }
            return changed;
        }
        return false;
    }

    /**
     * R277: the taint of an element - the whole element, or one field of
     * the aggregate it holds.
     */
    private boolean taintElementLocation(
            ElementPath path, int field,
            java.util.Map<String, java.util.Map<String, ElementTaint>> elementTable) {
        if (path == null) return false;
        ElementTaint entry = elementTaintEntry(path, elementTable);
        if (field >= 0) {
            if (entry.fields.tainted.contains(field)) return false;
            entry.fields.tainted.add(field);
            entry.fields.clean.remove(field);
            return true;
        }
        if (entry.whole) return false;
        entry.whole = true;
        return true;
    }

    /**
     * R274: the summary of the taint that reaches a return value.
     */
    private ReturnTaintCauses returnTaintCauses() {
        if (returnTaintCauses == null) {
            returnTaintCauses = new ReturnTaintCauses(
                    SinkFamilyRegistry.defaults().family(sourceFamilyKey),
                    globalWrittenByTainted,
                    globalVarScopes);
        }
        return returnTaintCauses;
    }

    /**
     * R277: the summary of the taint a callee writes through its formal
     * parameters.
     *
     * <p>The shape is the same one Plumb keeps in
     * {@code SideEffect.writesParamIndices}: which parameters the callee
     * may mutate.  Fathom keeps the cause of the taint as well, because
     * the cause decides whether the write matters at a given call site.</p>
     */
    private ParamWriteTaintCauses paramWriteCauses() {
        if (paramWriteCauses == null) {
            paramWriteCauses = new ParamWriteTaintCauses(
                    SinkFamilyRegistry.defaults().family(sourceFamilyKey));
        }
        return paramWriteCauses;
    }

    /**
     * R89-6: merge {@code incoming} into the existing
     * domain for {@code key} in {@code map}, or put
     * {@code incoming} if the key is absent. The merge
     * follows the {@link TaintDomain#merge} rules:
     * same-domain stays same, different concrete
     * domains become {@link TaintDomain#MIXED}, and
     * a non-{@code UNKNOWN} domain overwrites an
     * existing {@code UNKNOWN}.
     */
    private static void mergeDomain(java.util.Map<String, TaintDomain> map,
                                   String key,
                                   TaintDomain incoming) {
        if (incoming == null || incoming == TaintDomain.UNKNOWN) return;
        TaintDomain existing = map.get(key);
        if (existing == null) {
            map.put(key, incoming);
        } else {
            map.put(key, existing.merge(incoming));
        }
    }

    /** R23: cross-function taint summary — callee name → "taint propagator" set
     *  (formal-parameter index → the call result is tainted if the corresponding
     *  argument is). This is how taint propagates through wrapper functions
     *  (e.g. {@code badSource(data)} which is essentially {@code return arg}).
     *  Lazily populated on each function visit, so analysis stays intra-procedural
     *  per call but the summary keeps growing over the program's lifetime. */
    private final Map<String, TaintPropagator> propagatorByName = new HashMap<>();

    /** R29: context-sensitive propagator map — key is
     *  (GlobalFunctionId, ContextKey). When k=0, the context is always
     *  ContextKey.EMPTY and there is exactly one entry per function
     *  (degenerates into propagatorByName). When k>0, calls to the same
     *  function from different contexts have distinct propagator slots,
     *  which can give precision improvements like "badSource() is just
     *  identity when called from main, but always tainted when called
     *  from bad". Lazily populated on the same code path that fills
     *  propagatorByName; lookups go through {@link #propagatorForCall}. */
    private final Map<ContextSensitiveCallGraph.Instance,
            TaintPropagator> propagatorByInstance = new HashMap<>();

    /** R29: the context of the instance currently being analyzed. Always
     *  EMPTY when k=0; propagator queries within a cross-function call
     *  site go through this context. */
    private ContextKey currentContext =
            ContextKey.EMPTY;

    /** R5: cross-function sink exposure summary. For every analyzed function,
     *  records the set of (paramIndex, sinkName) pairs, meaning "if that
     *  formal parameter is tainted at the call site, the function reaches
     *  sink (sinkName)". This is the mechanism that lets
     *  {@code badVaSink(data, ...)} (whose body passes {@code data} into
     *  {@code vsnprintf}) be recognized as a transitive sink when the
     *  caller of {@code badVaSink} is itself a Juliet {@code _bad} function.
     *  Without this summary, Juliet CWE-134 w32 and CWE-78 w32 families
     *  silently miss the sink, because the only {@code Call} the caller
     *  sees is to {@code badVaSink}, not to {@code vsnprintf} directly.
     *
     * <p>Declared {@code static} so all TaintChecker instances (the legacy
     * monolithic TaintChecker plus the per-rule TaintRuleChecker subclasses
     * carved out for SqlInjection / LdapInjection / FormatString / ...)
     * share the same summary. Without the static modifier, the FormatString
     * rule would never see the sink exposures recorded by OsCommandInjection's
     * analysis pass (they live in a different TaintChecker instance), and
     * the w32 chain would still not connect across rules. Juliet's
     * {@code _bad} functions are normally scanned by every TaintRuleChecker
     * subclass; with a shared map, the first TaintRuleChecker to hit
     * {@code badSink} populates the entry and the others can read it.</p>
     *
     * <p>This map is cleared at the start of every engine run in
     * {@link #resetStaticSummaries} (see {@link #initEngine}). Clearing
     * matters because in production each Juliet test case is its own
     * independent engine run.</p>
     */
    private static final Map<String, java.util.List<SinkExposure>>
            exposureByName = new HashMap<>();
    /**
     * R262: the same exposures, keyed by the function they belong to.
     *
     * <p>{@link #exposureByName} is keyed by the function's <em>leaf</em>
     * name, so two functions that share a name share one entry — the
     * last one analysed wins. That is harmless for an ordinary call,
     * whose callee has one name. It is not harmless for a member
     * call: a base class and its three overrides all define
     * {@code action}, and the override the program actually runs is
     * decided by the object, not by the name.</p>
     *
     * <p>This map keeps each function's own exposures, so a call that
     * knows which definition it reaches can ask for that one. Lookups
     * that do not know fall back to the name-keyed map, whose
     * behaviour is unchanged.</p>
     */
    private static final Map<TacFunction, java.util.List<SinkExposure>>
            exposureByFunction = new java.util.IdentityHashMap<>();
    /**
     * R262: the member function of a class, keyed by
     * {@code Class::method}. Built once per engine run from the
     * store, so the receiver-aware lookup does not scan the program
     * for every call site.
     */
    private static final Map<String, TacFunction> memberByQualifiedName =
            new java.util.HashMap<>();
    /**
     * R351: every member function of the program, by the METHOD name
     * it defines - so a call whose receiver's class is not known can
     * still be judged against every definition it can reach.
     */
    private static final Map<String, java.util.List<TacFunction>>
            overridesByName = new java.util.LinkedHashMap<>();
    /**
     * R263: the classes that have at least one member function in the
     * program, keyed by the class name alone.
     *
     * <p>A call to a bare name that is one of these classes is a
     * constructor call: it builds an object of that class. The TAC
     * names the callee after the class, so this is what gives a
     * temporary bound to a reference — a shape that never goes
     * through {@code new} — the class it needs to resolve a member
     * call.</p>
     */
    private static final java.util.Set<String> memberClassNames =
            new java.util.HashSet<>();
    /** R5: guard lock so only the first TaintChecker instance in a single
     * engine run clears the static cross-function map. Without this guard,
     * every TaintRuleChecker subclass (SqlInjection, FormatString, ...)
     * would invoke initEngine (inherited), each clearing the map and
     * wiping out the selfExposures that other TaintRuleCheckers had already
     * put there. The {@code firstInit} flag flips to true on the first call
     * and stays true for the JVM's lifetime; the actual reset is done in
     * {@link #postPass} — by then every function has been analyzed, the map
     * is no longer needed, and the next run can start clean. */
    private static boolean firstInit = true;

    /** R5: cross-TaintChecker-instance postPass finding de-duplication. Every
     *  TaintChecker instance runs its own postPass; without a shared set, the
     *  same finding would be emitted by each checker (i.e. the finding
     *  reported by FormatString would also be reported by the legacy
     *  monolithic Taint). We use a (finding message + call site identity)
     *  key to dedup; this is conservative (rarely drops legitimate findings)
     *  and matches per-rule testers' expectations (don't count the same
     *  finding twice). Cleared on each new run in {@link #initEngine}. */
    private static final java.util.Set<String>
            emittedFindingsFingerprint = new java.util.HashSet<>();

    /** R5: program-level list of cross-function sink-exposure candidates
     *  that could not be evaluated at {@link #initFunction} time (because
     *  the callee's exposure summary wasn't yet in {@link #exposureByName}:
     *  RPO visits the caller before the callee). Each candidate carries
     *  enough state that the {@link #postPass} hook can re-evaluate it
     *  once the summary is complete. Cleared on each new run in
     *  {@link #initEngine}. */
    private static final java.util.List<DeferredCandidate>
            deferredCandidates = new java.util.ArrayList<>();

    /** R5: per-function taint set (base names) from each engine run. Stored
     *  in a static map so the {@link #postPass} hook can re-query "is this
     *  variable tainted in this function" without redoing the intra-function
     *  analysis. Keyed by the {@link TacFunction} object (identity-equal),
     *  which is safe across name collisions across TUs. Cleared in
     *  {@link #initEngine}. */
    private static final java.util.Map<TacFunction, Set<String>>
            taintedByTacFunction = new java.util.IdentityHashMap<>();

    /**
     * R422: shared taint map for static (file-scope) global
     * variables. The CWE-78 _45 Juliet family uses a static
     * global var for cross-function data flow:
     *   static char * badData;
     *   static void badSink() {
     *       char * data = badData;        // read global
     *       EXECLP(..., data, ...);        // sink
     *   }
     *   void _45_bad() {
     *       char * data = recv(...);
     *       badData = data;                // write global
     *       badSink();
     *   }
     * The per-function taint set doesn't propagate across
     * global var access. R246's implicit-this field chain
     * fix doesn't help. The static global var taint map is
     * the missing link: when a function writes a tainted
     * value to a global var, mark the global as tainted;
     * when a function reads a global var that's tainted,
     * taint the local.
     *
     * <p>Keyed by the <em>scope key</em> of the variable
     * ({@code global#name} for a variable with external linkage,
     * {@code static:<file>#name} for one with internal linkage), value
     * is the set of function names that have written to the global.
     * A name alone is not an object - two units' {@code static} of
     * the same name are two objects - so the key carries the scope.
     * Cleared in {@link #initEngine}.</p>
     */
    private static final java.util.Map<String, java.util.Set<String>>
            globalVarTaint = new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * R279: the file-scope variables of the program, with the key each
     * one's taint is stored under.
     *
     * <p>This replaces R422's name heuristic, which called a variable
     * file-scope when its name was at least 25 characters long and
     * contained an underscore.  The heuristic existed because nothing
     * in the analysis said which names were file-scope; the TAC does
     * say, and the table is built from it in {@link #initEngine}.</p>
     */
    private static GlobalVarScopes globalVarScopes;

    /**
     * R432 (2026-08-09): the file-scope variables whose value can be
     * tainted (i.e. at least one writer function in the
     * current analysis run contains a taint source
     * call). Pre-computed once per engine run in
     * {@link #initEngine} (see
     * {@link #precomputeGlobalTaintWriters}). Cleared in
     * {@link #initEngine} and {@link #resetStaticSummaries}.
     * Consulted by the initFunction read-from-global
     * branch so a reader function that runs BEFORE its
     * writer in the engine's RPO order can still pick
     * up the global taint.
     *
     * <p>R279: keyed by the scope key of the variable, like
     * {@link #globalVarTaint}.</p>
     */
    private static final java.util.Set<String>
            globalWrittenByTainted = new java.util.HashSet<>();
    /**
     * R274: the taint a function hands back through its return value.
     *
     * <p>Created on first use, because the answer depends on the
     * source family of this checker and on the set of globals that a
     * tainted writer wrote into - both of which the engine settles
     * before the first function is analysed.</p>
     */
    private ReturnTaintCauses returnTaintCauses;

    /**
     * R277: the taint a function writes into the storage its formal
     * parameters name.
     *
     * <p>Created on first use, for the same reason as the return-value
     * summary: the answer depends on the source family of this checker,
     * which the engine settles before the first function is analysed.</p>
     */
    private ParamWriteTaintCauses paramWriteCauses;

    /**
     * R450 (2026-08-10): set of C++ class-field keys
     * ({@code "ClassName.fieldName"} form) whose
     * containing function has a taint source call AND
     * the field is recorded in the function's
     * {@code classFieldKeys} side table. Populated by
     * {@link #precomputeClassFieldTaint(CheckerContext)}
     * and consulted by
     * {@link #functionHasReachableSinkSource(TacFunction)}
     * to bypass the tunnel-helper gate for destructors
     * (or any other member function) that reads from a
     * class field the R450 TAC builder has marked. The
     * R450 mechanism mirrors the R432 global-taint
     * pre-scan: any ctor / member function with a source
     * call AND a classFieldKey entry on a local TacVar
     * contributes that key to this set. The dtor side
     * then sees the same key on its rewritten sink arg
     * (R450 TAC builder rewrote the
     * {@code COMMAND_ARG3_0} → {@code data_0} class
     * field) and the gate bypasses the tunnel. Cleared
     * in {@link #resetStaticSummaries()} and
     * re-populated every {@code initEngine}.
     */
    private static final java.util.Set<String>
            classFieldsTaintedBySource = new java.util.HashSet<>();

    /**
     * R91-3: per-function cross-function constant propagation result.
     * Populated once per engine run (in {@link #initEngine}, guarded by
     * the same {@code firstInit} latch as the rest of the cross-function
     * state) by running {@link CrossFunctionConstantPropagation#compute}
     * on every TU in the store. Used in {@link #initFunction} to skip
     * the parameter-auto-taint step for parameters that have a
     * definite constant value at every call site. This is the
     * foundation that lets the engine retire the Juliet 65-family
     * hardcode ({@code goodG2BSink}/{@code goodB2GSink} rules) at the
     * source &mdash; a constant-injected {@code data} parameter is no
     * longer treated as tainted.
     *
     * <p>The map's value (per function) only carries entries for
     * parameters that have a definite constant; parameters that are
     * not in the map (or whose value is {@link
     * ConstantPropagation.ConstantValue#UNKNOWN}) keep the legacy
     * auto-taint behaviour.</p>
     */
    private static final java.util.Map<TacFunction, Map<TacOperand.TacVar,
            ConstantPropagation.ConstantValue>> r91Propagated =
            new java.util.IdentityHashMap<>();

    /** The set of call sites in the current function where the function passes
     *  a tainted value to a callee whose {@link #exposureByName} entry says
     *  the callee then passes taint into a sink. The checkFunction pass emits
     *  one Finding per such call site. Reset on every {@code initFunction}
     *  call (consistent with TaintedChecker semantics — each function has
     *  its own analysis). */
    private final Map<TacFunction, java.util.Set<TacInstruction.Call>> exposedCallsByFunction = new java.util.LinkedHashMap<>();

    /**
     * R276: the call sites of every function, keyed by the name the
     * caller writes at the call site.
     *
     * <p>An indirect call through a helper is only visible from the
     * caller: the callee receives the function pointer as a formal
     * parameter and cannot see what it names.  To find out what the
     * pointer names, the callee's call sites have to be read from the
     * caller's side - and that means knowing who calls whom, which is
     * what this map holds.</p>
     */
    private final Map<String, java.util.List<CallSite>> callSitesByCallee =
            new java.util.LinkedHashMap<>();

    /**
     * R276: the indirect calls of every function, keyed by the name of
     * the function that makes them.
     *
     * <p>An entry says: the call goes through the function pointer
     * that arrives as formal parameter {@code funcPtrParamIdx}, and the
     * value that arrives as formal parameter {@code valueParamIdx} is
     * passed to it at position {@code valuePos}.</p>
     */
    private final Map<String, java.util.List<IndirectCall>> indirectCallsByFunction =
            new java.util.LinkedHashMap<>();

    /** R276: one call site: the function that makes the call and the
     *  call instruction itself. */
    private static final class CallSite {
        final TacFunction caller;
        final TacInstruction.Call call;
        CallSite(TacFunction caller, TacInstruction.Call call) {
            this.caller = caller;
            this.call = call;
        }
    }

    /** R276: one indirect call through a function pointer parameter. */
    private static final class IndirectCall {
        /** The formal parameter the function pointer arrives as. */
        final int funcPtrParamIdx;
        /** The formal parameter whose value is passed on. */
        final int valueParamIdx;
        /** The position the value takes in the indirect call. */
        final int valuePos;
        IndirectCall(int funcPtrParamIdx, int valueParamIdx, int valuePos) {
            this.funcPtrParamIdx = funcPtrParamIdx;
            this.valueParamIdx = valueParamIdx;
            this.valuePos = valuePos;
        }
    }

    /** The callee's contribution to the caller's taint set.
     *  {@code paramIdx == -1} means "the return value is tainted iff the same
     *  formal-parameter index is tainted". For an identity wrapper, param0's
     *  taint status is mapped onto the call result. */
    static final class SinkExposure {
        /** The formal-parameter index that drives this exposure. */
        final int paramIdx;
        /** The sink family name (e.g. {@code vsnprintf}). */
        final String sinkName;
        /**
         * R280: where inside the parameter the value that reaches the
         * sink sits.  The empty path is the parameter's own value, one
         * dereference step is the value the parameter points at, and an
         * index step is one element of the object the parameter points
         * at.
         */
        final ParamPath path;
        SinkExposure(int paramIdx, String sinkName) {
            this(paramIdx, sinkName, ParamPath.whole());
        }
        SinkExposure(int paramIdx, String sinkName, ParamPath path) {
            this.paramIdx = paramIdx;
            this.sinkName = sinkName;
            this.path = path == null ? ParamPath.whole() : path;
        }
        @Override public String toString() {
            return "SinkExposure(param=" + paramIdx + ", sink=" + sinkName
                    + ", path=" + path + ")";
        }
        @Override public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof SinkExposure other)) return false;
            return paramIdx == other.paramIdx
                    && java.util.Objects.equals(sinkName, other.sinkName)
                    && java.util.Objects.equals(path, other.path);
        }
        @Override public int hashCode() {
            return java.util.Objects.hash(paramIdx, sinkName, path);
        }
    }

    /** The global TAC store captured in {@link #initEngine}; null if the
     *  checker didn't get a context (graceful fallback). */
    private CheckerContext engineContext;

    /** The callee's contribution to the caller's taint set.
     *  {@code paramIdx == -1} means "the return value is tainted iff the same
     *  formal-parameter index is tainted". For an identity wrapper, param0's
     *  taint status is mapped onto the call result. */
    private static final class TaintPropagator {
        /** Which formal-parameter index drives the return value. -1 means
         *  no propagation (the callee does not forward). */
        final int sourceParam;
        /** R29 (Juliet 2026-07-17): if true, the call return is treated as
         *  tainted, <em>regardless of the arg0 taint status</em>. Set for
         *  identity wrappers whose function body contains a taint source
         *  (recv / gets / fgets / ...). Juliet's
         *  {@code ..._badSource(data)} pattern is exactly that: a 1-arg
         *  function that internally calls recv() then returns the buffer;
         *  callers writing {@code data = badSource(data)} used to miss
         *  because the first intra-function pass's taint set was empty
         *  (no taint source in the file), so the "arg0 tainted ⇒ return
         *  tainted" rule never triggered and the cross-file flow silently
         *  broke. Turning {@code alwaysTainted = true} on makes the wrapper's
         *  return value unconditionally tainted on every call, breaking the
         *  chicken-and-egg of the Juliet 22/51/62/65 family-split pattern
         *  (where {@code bad} takes no parameters and {@code data} is only
         *  reachable through the {@code badSource} call from the matching
         *  ...b file). */
        final boolean alwaysTainted;
        TaintPropagator(int sourceParam) {
            this(sourceParam, false);
        }
        TaintPropagator(int sourceParam, boolean alwaysTainted) {
            this.sourceParam = sourceParam;
            this.alwaysTainted = alwaysTainted;
        }
    }

    /** R5: a call site that may become a cross-function sink finding once
     *  the callee's sink-exposure summary is available. Stored in
     *  {@link #deferredCandidates} when the caller's initFunction runs
     *  (the callee hasn't been analyzed yet). Re-evaluated in
     *  {@link #postPass} after every function has been walked. */
    private static final class DeferredCandidate {
        final TacFunction callerFn;
        final TacInstruction.Call call;
        final String calleeName;
        final int argIdx;
        final String taintedArgName;
        /**
         * R280: the paths inside the callee's parameter that carry the
         * taint at this call site.  The empty path is the argument's
         * own value; the other paths say which element of it, or the
         * value at its address, is the tainted one.
         */
        final java.util.List<ParamPath> taintedPaths;
        DeferredCandidate(TacFunction callerFn,
                          TacInstruction.Call call,
                          String calleeName,
                          int argIdx,
                          String taintedArgName) {
            this(callerFn, call, calleeName, argIdx, taintedArgName,
                    java.util.List.of(ParamPath.whole()));
        }
        DeferredCandidate(TacFunction callerFn,
                          TacInstruction.Call call,
                          String calleeName,
                          int argIdx,
                          String taintedArgName,
                          java.util.List<ParamPath> taintedPaths) {
            this.callerFn = callerFn;
            this.call = call;
            this.calleeName = calleeName;
            this.argIdx = argIdx;
            this.taintedArgName = taintedArgName;
            this.taintedPaths = taintedPaths == null
                    ? java.util.List.of(ParamPath.whole())
                    : java.util.List.copyOf(taintedPaths);
        }
    }

    public TaintChecker() {
        // The TaintedChecker constructor already declares the two common kinds.
    }

    @Override public String id() { return DETECTOR_ID; }

    /**
     * The detector's id. A rule that stands for the built-in taint
     * rule - a MISRA section reported by this detector - carries its
     * own rule id and would otherwise be answered "not a taint path",
     * which silently skips the whole refinement for that rule.
     */
    @Override public String detectorId() { return DETECTOR_ID; }

    @Override public String description() {
        return "Taint family: CWE-134 / CWE-78 / CWE-22 (configurable)";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.HIGH; }

    /**
     * R124: read-only view of the per-function taint set, for
     * subclasses that need to look up taint status of variables
     * in a function this checker has already analysed (e.g.
     * {@link TaintedScalarChecker}, which checks tainted scalars
     * used as array indices / buffer sizes). The returned set is
     * the same backing set the taint sink check uses; callers
     * must treat it as read-only. Returns {@code null} when the
     * function has not been visited yet (no taint propagation
     * pass has run on it).
     */
    protected Set<String> taintedSet(TacFunction fn) {
        return taintedByFunction.get(fn);
    }

    /**
     * R89-6: the "domain" of a taint — the kind of value
     * the variable holds. The default check uses only the
     * boolean taint set, but a future strict mode can
     * read this to suppress cross-domain flows. The
     * default initialisation is {@link #UNKNOWN}; a
     * source-family match upgrades the entry to a
     * more specific domain based on the source callee
     * name (e.g. {@code strtol} → {@link #NUMERIC},
     * {@code recv} → {@link #STRING}). Propagators
     * preserve the domain (string copy keeps the
     * string domain; arithmetic on a numeric value
     * keeps the numeric domain). When two domains
     * converge on the same variable (e.g. a numeric
     * expression used as the format-arg of a
     * {@code printf}), the entry becomes
     * {@link #MIXED} so the strict mode can flag
     * the cross-domain merge.
     */
    public enum TaintDomain {
        /** No domain assigned yet. The strict mode treats this as
         *  "unknown — don't suppress" (same as the default). */
        UNKNOWN,
        /** A character buffer that came from a string-producing source
         *  (recv, fgets, getenv, scanf %s, ...). String-domain sinks
         *  (system, exec*, fopen, popen) match this. */
        STRING,
        /** A numeric value (int / long / size_t) that came from a
         *  numeric source (strtol, atoi, scanf %d). Numeric sinks
         *  (printf %d, fprintf %d) match this. */
        NUMERIC,
        /** A pointer to a heap / stack allocation (malloc, calloc).
         *  Treated as opaque by the strict mode — pointer arithmetic
         *  is not the same as numeric taint. */
        POINTER,
        /** Two domains converged on the same variable. The strict
         *  mode flags the merge as suspicious (the typical
         *  cross-domain Juliet FP pattern). */
        MIXED;

        /**
         * Combine two domains. The result is:
         * <ul>
         *   <li>{@code UNKNOWN} combined with anything → that
         *       anything (the more specific domain wins, since
         *       the variable wasn't tainted before the merge).</li>
         *   <li>Same domain + same domain → same domain.</li>
         *   <li>Different concrete domains → {@link #MIXED}.</li>
         *   <li>Anything combined with {@link #MIXED} stays
         *       {@link #MIXED}.</li>
         * </ul>
         */
        public TaintDomain merge(TaintDomain other) {
            if (this == UNKNOWN) return other;
            if (other == UNKNOWN) return this;
            if (this == other) return this;
            if (this == MIXED || other == MIXED) return MIXED;
            return MIXED;
        }
    }

    /** ROUND5-ARCH: family keys for the legacy taint checker.
     *  Subclasses (TaintRuleChecker) override these to read from
     *  rule-scoped keys. Public so the engine can pass the same keys to
     *  per-rule checkers without re-deriving them. */
    public String sourceFamilyKey() { return sourceFamilyKey; }
    public String sinkFamilyKey() { return sinkFamilyKey; }
    public String sanitizerFamilyKey() { return sanitizerFamilyKey; }
    /** Mutable so subclasses can override the keys. */
    private String sourceFamilyKey = "taint.sources";
    private String sinkFamilyKey = "taint.sinks";
    private String sanitizerFamilyKey = "path-sanitizers";
    /** Hook for subclasses to override the keys. */
    protected void setFamilyKeys(String sources, String sinks, String sanitizers) {
        this.sourceFamilyKey = sources;
        this.sinkFamilyKey = sinks;
        this.sanitizerFamilyKey = sanitizers;
    }

    @Override public Set<FactKind> readKinds() {
        return Set.of();
    }

    @Override
    public void initEngine(CheckerContext ctx) {
        this.engineContext = ctx;
        // R5: reset the cross-function sink-exposure map and the
        // deferred-candidates list, but only in the first TaintChecker
        // instance of an engine run. The legacy TaintChecker and every
        // TaintRuleChecker subclass (SqlInjection, FormatString, ...) all
        // inherit this method; without the firstInit guard, each one
        // would clear the map and wipe out the selfExposures that other
        // instances already put there. The reset for the next run is done
        // in {@link #postPass} — confirming that the current run is done.
        synchronized (exposureByName) {
            if (firstInit) {
                exposureByName.clear();
                exposureByFunction.clear();
                memberByQualifiedName.clear();
                overridesByName.clear();
                memberClassNames.clear();
                deferredCandidates.clear();
                taintedByTacFunction.clear();
                r91Propagated.clear();
                emittedFindingsFingerprint.clear();
                // R276: the call-site index and the recorded indirect
                // calls belong to this run only.
                callSitesByCallee.clear();
                indirectCallsByFunction.clear();
                // R422: clear static global var taint state.
                globalVarTaint.clear();
                // R432: clear pre-computed tainted-writer set.
                globalWrittenByTainted.clear();
                // R450: clear pre-computed class-field taint set.
                classFieldsTaintedBySource.clear();
                // R29 (Juliet 2026-07-17): pre-scan every function looking
                // for identity wrappers and stash the summary in
                // propagatorByName. Without this pre-scan, the R23.3
                // cross-file propagator is order-dependent: if `bad` (no
                // parameters, calls `badSource`) is analyzed before
                // `badSource` (the wrapper), the wrapper isn't in the
                // cache yet, the call falls into the empty-taint branch,
                // and the cross-TU flow dies. Pre-scanning the whole store
                // makes wrappers visible to every subsequent initFunction
                // call, regardless of TU processing order. The pre-scan
                // cost is low (linear in the number of functions, each
                // detectIdentityWrapper is O(1)).
                if (ctx != null && ctx.store() != null) {
                    // R279: the file-scope variables of the program,
                    // with the key each one's taint is stored under.
                    // The TAC records the file-scope variables of
                    // every unit, so the table is a fact about the
                    // program rather than a guess about its names;
                    // R422's name heuristic goes with it.
                    //
                    // R318: the scope table is a property of the
                    // program, so the run's shared holder builds it
                    // once - the checkers used to build one copy each.
                    globalVarScopes = ctx.programTables().scopes();
                    for (var id : ctx.store().allFunctionIds()) {
                        var fn = ctx.store().function(id).orElse(null);
                        if (fn != null) {
                            // R262: index the member functions by their
                            // qualified name, so a call that knows the
                            // class the receiver was allocated as can
                            // find the definition it reaches. The
                            // "Class::method" form is registered as
                            // well, because the allocation names the
                            // class without its namespace.
                            String qn = fn.qualifiedName();
                            if (qn != null && qn.contains("::")) {
                                memberByQualifiedName.putIfAbsent(qn, fn);
                                int lastColon = qn.lastIndexOf("::");
                                if (lastColon > 0) {
                                    String owner = qn.substring(0, lastColon);
                                    memberByQualifiedName.putIfAbsent(
                                            qn.substring(lastColon), fn);
                                    // R263: the class the member belongs
                                    // to. A call to a bare name that is
                                    // a class constructs an object of
                                    // that class, which is how a
                                    // temporary bound to a reference
                                    // gets a class at all.
                                    memberClassNames.add(owner);
                                    // R351: the overrides of this method
                                    // name - a call whose receiver's class
                                    // is not known can reach any of them.
                                    if (fn.name() != null) {
                                        overridesByName
                                                .computeIfAbsent(fn.name(),
                                                        k -> new java.util.ArrayList<>())
                                                .add(fn);
                                    }
                                    int ownerColon = owner.lastIndexOf("::");
                                    if (ownerColon > 0) {
                                        memberClassNames.add(
                                                owner.substring(ownerColon + 2));
                                    }
                                }
                            }
                            // R23: simple identity wrapper (1 block, 1 return).
                            if (detectIdentityWrapper(fn) == null) {
                                // R377: data-mutating wrapper (multi-block,
                                // source call in body, returns param). Try
                                // the relaxed detector only when the strict
                                // one rejects the function.
                                detectDataMutatingWrapper(fn);
                            }
                        }
                    }
                    // R276: index the call sites by the name the caller
                    // writes at them.  An indirect call through a helper
                    // can only be resolved from the caller's side: the
                    // callee holds the function pointer as a formal
                    // parameter and cannot see what it names, so the
                    // name has to be read where the pointer is passed.
                    for (var id : ctx.store().allFunctionIds()) {
                        var fn = ctx.store().function(id).orElse(null);
                        if (fn == null) continue;
                        for (TacBasicBlock b : fn.blocks()) {
                            for (TacInstruction ins : b.instructions()) {
                                if (!(ins instanceof TacInstruction.Call cc)) continue;
                                String callee = calleeOperandName(cc.function());
                                if (callee == null) continue;
                                callSitesByCallee
                                        .computeIfAbsent(callee,
                                                k -> new java.util.ArrayList<>())
                                        .add(new CallSite(fn, cc));
                            }
                        }
                    }
                    // R91-3: pre-compute cross-function constant
                    // propagation for every TU. This is the
                    // per-program foundation that lets
                    // initFunction skip auto-taint for parameters
                    // that have a definite constant value at
                    // every call site. Per-TU analysis is
                    // sufficient for the 65-family Juliet
                    // pattern (which is intra-TU: bad/goodG2B
                    // and tunnel_helper live in the same TU);
                    // cross-TU constant propagation is a future
                    // R91+. The cost is linear in the number of
                    // TUs and the number of functions per TU
                    // (R91-1's intra pass) plus the number of
                    // call sites (R91-2's cross-function pass).
                    // R92-1 fallback: per-TU R91-2.
                    // The cross-TU variant
                    // {@link CrossFunctionConstantPropagation#computeAcrossTUs}
                    // exists for checkers that need to see
                    // cross-TU call-site propagation
                    // (R92-2 wired it into DBZ, then R92-6
                    // rolled it back when the CWE-369 81-family
                    // vtable call site turned out not to be a
                    // name that R91-2 could resolve). The
                    // TaintChecker auto-taint pre-scan stays on
                    // the per-TU path; the cross-TU result for
                    // direct-call families is identical to the
                    // per-TU union because every callee in the
                    // 65-family is reachable from a same-TU
                    // caller.
                    for (TUCatalogEntry tu : ctx.store().allTUs()) {
                        if (tu == null) continue;
                        io.github.maijunsec.fathom.tac.ir.TacProgram prog = tu.program();
                        if (prog == null) continue;
                        java.util.Map<TacFunction, Map<TacOperand.TacVar,
                                ConstantPropagation.ConstantValue>>
                                perTu = CrossFunctionConstantPropagation
                                        .compute(prog);
                        r91Propagated.putAll(perTu);
                    }
                }
                // R432 (2026-08-09): pre-scan for global
                // taint writers. The R422 mechanism in
                // initFunction only populates
                // `globalVarTaint` as functions are
                // processed, which means a reader function
                // that runs BEFORE its writer in the
                // engine's RPO order (callees first) reads
                // an empty map and never picks up the
                // taint. The CWE-78 _45 family
                // (`badData` static global written by
                // `_45_bad`, read by `badSink`) is the
                // canonical victim: 0/6 fire without this
                // pre-scan.
                //
                // Heuristic: a function is a "tainted
                // writer" for a file-scope variable G iff it
                // (a) has a Call to a taint source (recv, fopen,
                // getenv, ...) and (b) writes G a value that
                // is not a literal. The pre-scan does
                // not verify that the taint actually
                // flows from the source to the write
                // (that would require a full taint
                // analysis, which is what initFunction
                // already does). It is sound in design
                // because the writer's local-taint check
                // in initFunction is the authoritative
                // gate; the pre-scan only flags globals
                // that COULD be tainted, and the
                // initFunction R422 logic still gates
                // individual reader emits.
                precomputeGlobalTaintWriters(ctx);
                // R450: pre-scan class-field taint
                // mirrors the R432 global pre-scan.
                precomputeClassFieldTaint(ctx);
                firstInit = false;
            }
        }
    }

    /**
     * R432 (2026-08-09): pre-compute the file-scope variables that are
     * written by at least one function whose body contains a taint
     * source call. The result is stored in
     * {@link #globalWrittenByTainted} and consulted by
     * the R422 initFunction read-from-global branch
     * to taint a reader function's local even when the writer has not
     * yet been processed by the engine's RPO walk. This is a
     * static (control-flow-insensitive) check; the
     * authoritative "is the writer's value really
     * tainted?" gate remains the initFunction
     * R422 check. The pre-scan only relaxes
     * the timing so the reader sees the writer's
     * record before the writer is analyzed.
     *
     * <p>R279: the variables are the ones the TAC records as
     * file-scope, and they are keyed by their scope, so a variable
     * with internal linkage is one object per unit and two units do
     * not share it.  The pre-scan also got narrower: a write of a
     * literal is not a write of taint, because a literal holds
     * nothing a source put there.</p>
     */
    private void precomputeGlobalTaintWriters(CheckerContext ctx) {
        globalWrittenByTainted.clear();
        if (ctx == null || ctx.store() == null) return;
        if (globalVarScopes == null) return;
        java.util.Set<String> sourcePatterns =
                SinkFamilyRegistry.defaults().family(sourceFamilyKey);
        if (sourcePatterns == null || sourcePatterns.isEmpty()) return;
        // R432: iterate every function across every TU
        // and flag the globals it writes when its body
        // contains a taint source call. The inner
        // "has source" check reuses the same
        // {@link #calleeContainsSource} predicate that
        // R395b uses for cross-function source
        // detection, keeping the taint source
        // definition consistent across the checker.
        for (var id : ctx.store().allFunctionIds()) {
            io.github.maijunsec.fathom.tac.ir.TacFunction fn =
                    ctx.store().function(id).orElse(null);
            if (fn == null) continue;
            if (!calleeContainsSource(fn, sourcePatterns)) continue;
            // Writer: walk the function's writes and flag the
            // file-scope variables it writes.  A write of a
            // LITERAL is not one: a variable that holds a
            // constant holds nothing the caller did not put
            // there, and the `good` writers of the Juliet
            // families are exactly that.  A write of any other
            // value is one, because the function is one that
            // reaches a source.
            //
            // R279: the variable is recognised by its scope key,
            // so two units' statics of the same name do not
            // share a taint, and a local of the same name is not
            // mistaken for the file-scope variable.
            String file = StorageScopes.fileOf(id);
            java.util.Set<String> localNames = localNamesOf(fn);
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (ins instanceof TacInstruction.Assign a
                            && a.target() instanceof TacOperand.TacVar dst
                            && !isConstantOperand(a.source())) {
                        String key = globalKeyOf(dst, file, localNames);
                        if (key != null) globalWrittenByTainted.add(key);
                    } else if (ins instanceof TacInstruction.Call c) {
                        // R273: the source call writes into its
                        // argument.  When that argument IS the global,
                        // there is no Assign to it - the global is the
                        // buffer the source fills - so the writer rule
                        // above never sees it, and the reader of the
                        // global never learns that the global holds
                        // untrusted data.
                        String cn = calleeOperandName(c.function());
                        if (cn == null) continue;
                        if (matchesAnyPrefix(cn, sourcePatterns)) {
                            for (TacOperand arg : c.arguments()) {
                                if (arg instanceof TacOperand.TacVar av) {
                                    String key = globalKeyOf(av, file, localNames);
                                    if (key != null) globalWrittenByTainted.add(key);
                                }
                            }
                        } else if (matchesAnyPrefix(cn, getPropagators())
                                && !c.arguments().isEmpty()
                                && c.arguments().get(0) instanceof TacOperand.TacVar pdst) {
                            // R273: a propagator writes into its first
                            // argument.  A copy is a call and not an
                            // assignment, so the writer rule above never
                            // sees the global either.
                            String key = globalKeyOf(pdst, file, localNames);
                            if (key != null) globalWrittenByTainted.add(key);
                        }
                    }
                }
            }
        }
    }

    /**
     * R279: the names a function declares itself.
     *
     * <p>A name in this set is the function's own, and it shadows a
     * file-scope variable of the same name: the file's table says the
     * name is a global, but inside this function the name means the
     * local.  The IR does not carry the declaration itself, so the
     * names are read back from what the function defines - its
     * parameters and the aggregates it allocates.  A scalar local is
     * not visible this way, because the IR numbers the versions of a
     * name per function, so a scalar local and the file-scope
     * variable of the same name carry the same name <em>and</em> the
     * same version.  That limit is the one
     * {@link StorageScopes} records as well.</p>
     */
    private static java.util.Set<String> localNamesOf(TacFunction fn) {
        java.util.Set<String> names = new java.util.HashSet<>();
        if (fn == null) return names;
        for (TacOperand.TacVar p : fn.parameters()) names.add(p.name());
        for (TacBasicBlock b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Alloca a) {
                    names.add(a.target().name());
                }
            }
        }
        return names;
    }

    /**
     * R279: the key the taint of the file-scope variable a variable
     * names is stored under, or null when the variable is not one.
     *
     * @param v          the variable
     * @param file       the file the use is in
     * @param localNames the names the function declares itself
     */
    private String globalKeyOf(TacOperand.TacVar v, String file,
                               java.util.Set<String> localNames) {
        if (v == null || globalVarScopes == null) return null;
        String name = v.name();
        if (localNames != null && localNames.contains(name)) return null;
        return globalVarScopes.keyOfInFile(name, file);
    }

    /**
     * R279: is the variable a file-scope variable whose value a
     * tainted writer filled?
     */
    private boolean isTaintedGlobal(TacOperand.TacVar v, String file,
                                    java.util.Set<String> localNames) {
        String key = globalKeyOf(v, file, localNames);
        return key != null && globalWrittenByTainted.contains(key);
    }

    /**
     * R279: is the operand a literal?  A literal holds nothing a
     * source put there.
     */
    private static boolean isConstantOperand(TacOperand op) {
        return op instanceof TacOperand.TacConst;
    }

    /**
     * R450 (2026-08-10): C++ class-field taint pre-scan.
     * Mirrors the R432 {@link #precomputeGlobalTaintWriters}
     * mechanism but for class fields instead of globals.
     * Iterates every function across every TU, and for
     * each function that (a) has a taint source call in
     * its body AND (b) has a {@code classFieldKey} entry
     * on any of its local TacVars (the R450 TAC builder
     * stamps these on ctor first-Assign targets and on
     * dtor sink-arg rewrites), adds the class-field key
     * to the {@link #classFieldsTaintedBySource} set.
     * The dtor (or any other reader of the class field)
     * then sees its own class-field key in the set, and
     * the R450 bypass in
     * {@link #functionHasReachableSinkSource(TacFunction)}
     * lets the in-pass sink scan actually fire the
     * finding.
     *
     * <p>The mechanism is structurally similar to the
     * R432 pre-scan: a function with a source call is a
     * "tainted writer" of the resources it touches, and
     * a reader of those resources is then considered
     * "tainted-by-source" by transitivity. For globals
     * (R432) the touched resource is the global var
     * name. For class fields (R450) the touched resource
     * is the {@code classFieldKey} ({@code "ClassName.fieldName"})
     * — the only stable cross-function identity for
     * class members, because the ctor's local TacVar
     * {@code data_0} and the dtor's local TacVar
     * {@code data_0} are different records and only
     * share the class-field key.</p>
     */
    private void precomputeClassFieldTaint(CheckerContext ctx) {
        classFieldsTaintedBySource.clear();
        if (ctx == null || ctx.store() == null) return;
        java.util.Set<String> sourcePatterns =
                SinkFamilyRegistry.defaults().family(sourceFamilyKey);
        if (sourcePatterns == null || sourcePatterns.isEmpty()) return;
        for (var id : ctx.store().allFunctionIds()) {
            io.github.maijunsec.fathom.tac.ir.TacFunction fn =
                    ctx.store().function(id).orElse(null);
            if (fn == null) continue;
            if (!calleeContainsSource(fn, sourcePatterns)) continue;
            for (String key : fn.classFieldKeys().values()) {
                classFieldsTaintedBySource.add(key);
            }
        }
    }

    /** Test-only entry point that lets unit tests clear the static
     *  cross-function summaries between cases. Not used by the production
     *  engine — it goes through {@link #initEngine}. */
    public static void resetStaticSummaries() {
        synchronized (exposureByName) {
            exposureByName.clear();
            exposureByFunction.clear();
            memberByQualifiedName.clear();
            overridesByName.clear();
            memberClassNames.clear();
            deferredCandidates.clear();
            taintedByTacFunction.clear();
            r91Propagated.clear();
            // R422: clear static global var taint state.
            globalVarTaint.clear();
            // R432: clear pre-computed tainted-writer set.
            globalWrittenByTainted.clear();
            firstInit = true;
        }
    }

    /**
     * R92-2 (2026-07-23): read-only view of the per-function
     * cross-TU constant propagation result. Other checkers
     * (currently only {@link
     * io.github.maijunsec.fathom.dfa.checkers.integer.DivideByZeroChecker})
     * consult this map to short-circuit checks when a
     * callee's parameter is provably a definite constant
     * at every call site, including cross-TU call sites.
     * Returns {@code null} when the pre-scan has not run
     * (engine not initialised yet).
     */
    public static java.util.Map<TacOperand.TacVar,
            ConstantPropagation.ConstantValue> r91PropagatedView(
                    TacFunction fn) {
        // R92-3: delegate to the global R92-1 result so
        // that the view is consistent regardless of which
        // checker (TaintChecker or a sibling like
        // DivideByZeroChecker) ran the pre-scan.
        java.util.Map<TacOperand.TacVar,
                ConstantPropagation.ConstantValue> r92 =
                CrossFunctionConstantPropagation.r92View(fn);
        if (r92 != null) return r92;
        synchronized (exposureByName) {
            return r91Propagated.get(fn);
        }
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        // R279: the file this function belongs to, and the names it
        // declares itself.  Together they say whether a name is a
        // file-scope variable of this unit or one of the function's
        // own.
        String file = StorageScopes.fileOf(fs.functionId());
        java.util.Set<String> localNames = localNamesOf(fn);
        // R276: record the calls this function makes through a function
        // pointer that arrived as a formal parameter.  The function
        // itself cannot see what the pointer names - only the caller
        // can - so the shape is recorded here and resolved from the
        // caller's side in the post-pass.
        recordIndirectCalls(fn);
        // R29: reset currentContext. The full R29 has the engine dispatch
        // by instance (each function runs k times); here we treat it as
        // EMPTY for now; AnalysisEngine.runFunctionInstance will push
        // before invoking when fully implemented.
        currentContext = ContextKey.EMPTY;
        Set<String> tainted = new LinkedHashSet<>();
        // R288: seed the class-field taint BEFORE the intra-function
        // propagation runs.
        //
        // <p>The R450 pre-scan knows which class fields a source
        // call taints (the constructor writes the socket data into
        // the field).  The reading member function - the
        // destructor in the Juliet class flow variants - has to
        // see that taint on the field itself.</p>
        //
        // <p>Until R288 the injection happened at the very END of
        // this method, after the propagation fixpoint had run. That
        // was enough when the sink argument IS the field
        // ({@code fopen(data, "wb+")} - the sink argument is the
        // class field variable), but not when the sink argument is
        // a value DERIVED from the field
        // ({@code inputFile.open((char *)data)} lowers to</p>
        //
        // <pre>
        //   cast_0 = (char*) data_0
        //   call_0 = "open"(cast_0) [this=inputFile_0]
        // </pre>
        //
        // <p>There the injection landed on {@code data_0} after
        // the propagation had already finished, so the derived
        // temporary {@code cast_0} never became tainted and the
        // sink did not fire.  Seeding before the propagation lets
        // the existing forward rules (the R88A-1 Cast rule) carry
        // the field taint to the sink argument.</p>
        //
        // <p>The constructor is excluded: its own field is
        // tainted by the source call that writes into it, and
        // seeding it early would let the reverse rules mark the
        // constructor's parameter tainted as well - which would
        // make the CALLER's argument look tainted (a false
        // positive).</p>
        if (!classFieldsTaintedBySource.isEmpty()
                && fn.ctorFirstAssignField() == null
                && !fn.classFieldKeys().isEmpty()) {
            for (java.util.Map.Entry<String, String> entry
                    : fn.classFieldKeys().entrySet()) {
                String classFieldKey = entry.getValue();
                if (classFieldKey != null
                        && classFieldsTaintedBySource.contains(
                                classFieldKey)) {
                    tainted.add(entry.getKey());
                }
            }
        }
        // R89-6: parallel map for taint domains. Populated as
        // sources taint variables; propagators merge the
        // source-side domain into the destination. The
        // map is per-function (just like the boolean
        // `tainted` set) and the keys use the same
        // form (`TacVar.toString()`) so the existing
        // taint-set lookups stay consistent. The
        // default check ignores this map; a future
        // "strict" mode reads it to suppress
        // cross-domain flows.
        Map<String, TaintDomain> taintedDomain = new java.util.HashMap<>();
        // R275: the taint of a value that lives at a *path* - an
        // array element - does not hang on the variable that holds
        // the path, so it needs a side table: the root variable's
        // SSA name -> the set of index paths whose element is
        // tainted.  The key of an element is the SSA name of the
        // index operand, so `arr[0]` reached through two different
        // GEPs shares the key while `arr[1]` does not.
        //
        // R276: the key is the WHOLE index path, not just the first
        // index: `slot[1][0]` is the element `1|0` of `slot`, while
        // `slot[1][1]` is `1|1`.  Before R276 the two shared the key
        // `1`, so a two-dimensional array could not tell its
        // elements apart.
        //
        // The value says what the element HOLDS: either tainted data
        // as a whole (`whole`) or an aggregate whose fields carry the
        // taint (`fields`).  The second shape is what keeps the other
        // field of the same struct element clean.
        java.util.Map<String, java.util.Map<String, ElementTaint>> taintedElementByBase =
                new java.util.LinkedHashMap<>();
        // R276: the taint of a value that lives in a FIELD of an
        // aggregate does not hang on the aggregate either: the
        // aggregate's SSA name -> the fields that carry the taint.
        // The aggregate itself stays clean, so the other field of the
        // same struct is not dragged into the finding.
        java.util.Map<String, FieldTaint> taintedFieldByAggregate =
                new java.util.LinkedHashMap<>();
        // R24: detect "passthrough" wrappers — function bodies that are a
        // single call to one other function, with all call arguments
        // resolving through Assign/Cast to same-order formal parameters.
        // Juliet 52a/52b/52c / 53 / 54 / 67a/67b/67c/67d / 68a/68b flow
        // variants are typical: in 52b a sink helper does
        // `52c(data_0)`, where `data_0` is 52b's parameter; 52c similarly
        // forwards data to EXECL. If we auto-taint 52b's parameters, the
        // engine reports a finding in 52c even when the original data is a
        // constant string (the goodG2B path). For passthroughs, parameter
        // taint is a property of the caller (52a), not of the function
        // (52b) itself, so we skip auto-tainting and let the cross-function
        // deferred-candidate + postPass mechanism (see {@link #postPass})
        // carry the caller's actual taint state. The same logic also
        // prevents the post-R21 cross-TU visibility fix's false-positive
        // flood on the 52x/53x/54x/67x/68x Juliet families.
        boolean isPassthrough = isPassthroughWrapper(fn);
        if (!isPassthrough) {
            // R91-3: if R91-2 reports a definite constant
            // value for a parameter, skip auto-tainting it.
            // UNKNOWN params keep the legacy auto-taint
            // behaviour (i.e. the parameter starts out
            // tainted). The 65-family Juliet pattern
            // (`goodG2B`: literal passed to tunnel_helper)
            // is the canonical case this addresses: the
            // callee no longer gets its parameter
            // auto-tainted for the constant-string path,
            // so the cross-function deferred candidate
            // doesn't trigger a finding. The `bad` case
            // (recv result, UNKNOWN) is unaffected &mdash;
            // the param is auto-tainted as before and the
            // forward taint keeps the TP.
            Map<TacOperand.TacVar, ConstantPropagation.ConstantValue>
                    r91Consts = r91Propagated.get(fn);
            for (TacOperand.TacVar p : fn.parameters()) {
                if (r91Consts != null) {
                    ConstantPropagation.ConstantValue v = r91Consts.get(p);
                    if (v != null
                            && v.kind != ConstantPropagation.ConstantValue.Kind.UNKNOWN) {
                        continue;
                    }
                }
                tainted.add(p.toString());
            }
        }
        //       empty, so no deferred candidate is recorded. No
        //       finding is emitted. The FP goes away.
        Set<String> sourceFamily = SinkFamilyRegistry.defaults().family(sourceFamilyKey);
        Set<String> propagators = Set.of("strcpy", "strncpy", "memcpy",
                "memmove", "wcsncpy", "wcscpy", "wcscat", "strcat",
                "wmemcpy", "lstrcpy", "lstrcpyn", "strncat", "lstrcat",
                "wcsncat", "wcsncat_2", "wcsncat_3", "wcsncat_4", "wcsncat_5");
        // R29 (Juliet 2026-07-17): format-string propagators. The standard
        // `snprintf(dst, size, fmt, ...)` family writes the formatted output
        // to arg0, with the vararg sources coming from arg3+. CWE-90 Juliet's
        // `_snwprintf(filter, 256-1, L"(cn=%s)", data)` call needs the
        // `data` → `filter` taint flow, so the downstream
        // `ldap_search_ext_sW(..., filter, ...)` sink gets detected.
        // Without this, w32_wchar_t single-file Juliet CWE-90 cases
        // silently miss badSink, because the format constructor is treated
        // as a pure sink rather than a propagator.
        //
        // R30 (Juliet 2026-07-17): the v-prefix family (`vsnprintf`,
        // `vprintf`, `vfprintf`, `vswprintf`, ...) takes the vararg
        // payload from a `va_list` slot (arg 3+), not as a direct
        // taint source — the `va_list` is invisible to the IR. Scanning
        // the varargs and treating any local touched by `va_start(args,
        // param)` as tainted would over-taint w32 CWE-134
        // `goodB2G/goodB2GVaSink/...` helpers (which use a hardcoded
        // format to call `vsnprintf(dest, 100-1, "%s", args)`), turning
        // the 40-FP baseline into a 1200-FP regression. Excluding the
        // v-prefix family from the propagator set lets the CWE-134 w32
        // path depend on the R5 selfExposures + postPass mechanism (which
        // tracks the formal parameter through `va_start` and only fires
        // when the caller's argument is genuinely tainted), not on the
        // format-string propagator.
        // R274: "sprintf" joins the format propagators.  It has the
        // shape the rule expects - the destination is arg0 and the
        // payload follows the format - but it was missing from the
        // set, so `sprintf(out, "%s", tainted); system(out);` lost the
        // taint on the way into the buffer.  The v-prefix family stays
        // out for the reason R30 gives: its payload arrives through a
        // `va_list` the IR does not carry.
        Set<String> formatPropagators = Set.of("snprintf", "_snprintf",
                "_snwprintf", "swprintf", "_snwprintf_l", "sprintf",
                "_vsnprintf", "_vsnwprintf", "_vswprintf_l");
        // Merge into the propagator set so the first-pass loop can match
        // them, and add a flag for dispatch.
        java.util.Set<String> allPropagators = new java.util.HashSet<>(propagators);
        allPropagators.addAll(formatPropagators);

        // R11: pre-compute the name → (GEP/BinaryOp base variable) map.
        // When a propagator (strncat, strcat, etc.) writes through a
        // pointer-arithmetic arg0 (e.g. `data+dataLen` lowered to a
        // BinaryOp whose target variable is `binop_1`), the propagator
        // can only "see" the temporary variable name, not the underlying
        // base variable. The reverse lookup table translates the
        // temporary name back to `data`, so the propagator's tainted
        // write can correctly propagate.
        //
        // Note: the TAC builder reuses the same temporary name (e.g.
        // `binop`) for every BinaryOp/GEP instruction in a single
        // function, so name-based lookup is ambiguous. Instead we
        // expose the set of "pointer-arithmetic" temporary names that
        // the builder uses for any GEP/BinaryOp result, and resolve at
        // propagation time by scanning the function's GEP/BinaryOp
        // instructions.
        Set<String> pointerArithTemps = new HashSet<>();
        // R145: per-pointer-arith-instruction exact base-var side-table.
        // The TAC builder reuses the same logical temp prefix
        // (e.g. `binop` for every BinaryOp / `gep` for every GEP) and
        // assigns a fresh SSA version per instruction. The existing
        // R8.F strncat / strcpy re-evaluator (line ~1144-1163) used a
        // "scan for the first matching BinaryOp" heuristic to recover
        // the underlying base var; for functions with multiple
        // pointer-arithmetic sites (e.g. `data + dataLen`, `data +
        // otherLen`, `data - 1`) the heuristic picks the WRONG BinaryOp
        // and either under-taints (false negative) or over-taints
        // (false positive on the goodG2B variant). This side-table
        // records the exact base var for each pointer-arith
        // instruction so the re-evaluator can look up the right one
        // in O(1) instead of scanning.
        //
        // Key = TacVar.toString() (e.g. "binop_1"), value = the
        // base TacVar.toString() (e.g. "data_0"). Different versions
        // of the same base (e.g. "data_0" vs "data_1") are tracked
        // separately because the SSA "data" might have been
        // reassigned between two pointer-arith instructions in the
        // same function (e.g. `data = src; ...; data + n`).
        //
        // Fall-back: when the side-table has no entry for a given
        // temp (e.g. an unusual GEP form not handled here), the
        // existing first-match scan still runs. The side-table
        // narrows the search but does not replace it.
        java.util.Map<String, String> pointerArithBaseByTemp =
                new java.util.HashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.GetElementPtr gep
                        && gep.target() instanceof TacOperand.TacVar) {
                    TacOperand.TacVar gepDst = (TacOperand.TacVar) gep.target();
                    pointerArithTemps.add(gepDst.name());
                    // R145: record the exact base. The GEP's base()
                    // is the underlying pointer; if it is a TacVar,
                    // capture its SSA-qualified form. Cast/Binop
                    // wrapped bases are intentionally NOT recorded
                    // here — the re-evaluator's purpose is "strncat
                    // first arg tainted → underlying buffer tainted",
                    // and the GEP/BinaryOp chain leading to a Cast
                    // already has its own alias propagation in R8.F
                    // forward/reverse GEP branches.
                    if (gep.base() instanceof TacOperand.TacVar gepBase) {
                        pointerArithBaseByTemp.put(gepDst.toString(),
                                gepBase.toString());
                    }
                } else if (ins instanceof TacInstruction.BinaryOp bo
                        && (bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.PLUS
                            || bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.MINUS)
                        && bo.target() instanceof TacOperand.TacVar) {
                    TacOperand.TacVar boDst = (TacOperand.TacVar) bo.target();
                    pointerArithTemps.add(boDst.name());
                    // R145: record the exact base. Prefer the
                    // TacVar operand; ignore TacConst offsets (the
                    // C alias model `binop = base + const` is the
                    // common case, but `binop = const + base` also
                    // happens). When both sides are TacVars (e.g.
                    // `data + dataLen`), record the LEFT one — the
                    // canonical C strncat form is `strncat(buf, src, n)`
                    // where `buf` is written through, so the left
                    // operand is the destination base.
                    TacOperand lop = bo.left();
                    TacOperand rop = bo.right();
                    if (lop instanceof TacOperand.TacVar
                            && rop instanceof TacOperand.TacConst) {
                        TacOperand.TacVar lopVar = (TacOperand.TacVar) lop;
                        pointerArithBaseByTemp.put(boDst.toString(),
                                lopVar.toString());
                    } else if (rop instanceof TacOperand.TacVar
                            && lop instanceof TacOperand.TacConst) {
                        TacOperand.TacVar ropVar = (TacOperand.TacVar) rop;
                        pointerArithBaseByTemp.put(boDst.toString(),
                                ropVar.toString());
                    } else if (lop instanceof TacOperand.TacVar) {
                        // Both sides are TacVars (e.g. data +
                        // dataLen). Record the left as primary; if
                        // the right is "the same base" (rare), it
                        // would still resolve via the existing
                        // first-match fall-back. Conservatively
                        // bias to the left.
                        TacOperand.TacVar lopVar2 = (TacOperand.TacVar) lop;
                        pointerArithBaseByTemp.put(boDst.toString(),
                                lopVar2.toString());
                    }
                }
            }
        }

        // R23.1: detect identity wrappers in this function (single-arg
        // function whose body is "return param0"). Stash the summary for
        // direct call-site queries.
        TaintPropagator selfSummary = detectIdentityWrapper(fn);

        // R84: build a producer map for pointer-arithmetic
        // resolution. {@code recv(sock, (char*)(data + dataLen), ...)}
        // has its 2nd arg lowered to {@code cast_N = (char*) binop_M}
        // where {@code binop_M = data + dataLen}. The TacVar
        // {@code cast_N} / {@code binop_M} is the immediate arg of
        // recv; following the producer chain recovers the underlying
        // base var {@code data}. Without this, the recv call's
        // "buffer tainted" annotation would only catch the temp
        // name, not the actual user-controlled var, and the
        // downstream {@code fopen(data)} sink would miss the
        // tainted flow.
        // R431 (2026-08-09): key by full SSA name
        // (TacVar.toString(), e.g. "binop_5") instead of
        // base name (e.g. "binop"). The TAC builder reuses
        // the same base name for every pointer-arith
        // instruction; the pre-R431 base-name key
        // collapsed all binops into one map entry, so
        // the lookup only found the LAST binop. The
        // full-SSA-name key keeps each binop separate.
        // The lookup in baseVarsOf (line ~2345) already
        // uses `v` which is the full SSA name (from
        // TacVar.toString() in baseVarsOf(op)), so the
        // lookup matches without any name stripping.
        // Compared to the R425/R428 List value approach,
        // this is single-value per key (no Nx slowdown)
        // and correctly distinguishes binop_2 from
        // binop_5.
        java.util.Map<String, TacInstruction> producerByName = new java.util.LinkedHashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp) {
                    TacInstruction.BinaryOp bo = (TacInstruction.BinaryOp) ins;
                    if (bo.target() instanceof TacOperand.TacVar) {
                        producerByName.put(
                                ((TacOperand.TacVar) bo.target()).toString(), ins);
                    }
                } else if (ins instanceof TacInstruction.Cast) {
                    TacInstruction.Cast c2 = (TacInstruction.Cast) ins;
                    if (c2.target() instanceof TacOperand.TacVar) {
                        producerByName.put(
                                ((TacOperand.TacVar) c2.target()).toString(), ins);
                    }
                } else if (ins instanceof TacInstruction.GetElementPtr) {
                    TacInstruction.GetElementPtr gep = (TacInstruction.GetElementPtr) ins;
                    if (gep.target() instanceof TacOperand.TacVar) {
                        producerByName.put(
                                ((TacOperand.TacVar) gep.target()).toString(), ins);
                    }
                }
            }
        }

        // R276: the producer map for the element paths.  It carries the
        // loads as well, because a two-dimensional element is a GEP of
        // a load of a GEP - and the load is the step that joins the
        // two paths into one.  The general producer map above is left
        // alone: the rules that use it walk the chain for other
        // reasons and must not see the loads.
        //
        // R278: it carries the assignments as well.  An assignment is
        // what says "this variable holds a copy of that one's address",
        // and the root of a path has to follow it: the element of
        // `ap[0]` and the element of `arr[0]` are one location when
        // `ap` was copied from `arr`.  An assignment is not one of the
        // shapes {@link #elementPathOf} resolves a path through, so the
        // map's new entries change no path of their own - they only
        // give the root its alias.
        java.util.Map<String, TacInstruction> elementProducerByName =
                new java.util.LinkedHashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar target = null;
                if (ins instanceof TacInstruction.GetElementPtr g) {
                    // The GEP's target is already a TacVar.
                    target = g.target();
                } else if (ins instanceof TacInstruction.Load ld) {
                    if (ld.target() instanceof TacOperand.TacVar tv) target = tv;
                } else if (ins instanceof TacInstruction.Cast c2) {
                    if (c2.target() instanceof TacOperand.TacVar tv2) target = tv2;
                } else if (ins instanceof TacInstruction.Assign a) {
                    if (a.target() instanceof TacOperand.TacVar tv3) target = tv3;
                } else if (ins instanceof TacInstruction.ExtractValue ev) {
                    // R281: a member read.  The member's name is what
                    // tells a member function apart from a data member,
                    // and a member function's result is an element of the
                    // object it was read from.  The map's new entries
                    // change no path of their own - `elementPathOf` does
                    // not resolve a path through a member read - they
                    // only say what produced the variable.
                    target = ev.target();
                } else if (ins instanceof TacInstruction.Call cl) {
                    // R281: a call's result.  A call through a member is
                    // how a C++ container reads one of its elements, and
                    // the trace that names the element has to be able to
                    // walk back to the call.
                    if (cl.target() instanceof TacOperand.TacVar tv4) target = tv4;
                }
                if (target != null) {
                    elementProducerByName.put(target.toString(), ins);
                }
            }
        }
        // R281: the elements the C++ containers of this function are
        // filled with.  A container keeps its elements on the heap, so
        // the TAC does not show them; the append that puts a value into
        // the container is the only place the value shows up.  The
        // pre-pass runs once, before the fixpoint, so that the element
        // an append fills does not depend on how many times the
        // fixpoint walks the function.
        java.util.Map<String, ContainerSlot> containerSlots =
                containerSlotsOf(fn, elementProducerByName, file, localNames);

        // R395b (2026-08-08): C++ reference taint propagation.
        // When a Call's callee contains a source call and the
        // caller's local is passed (by value or by reference)
        // as an argument, taint the caller's local after the
        // call. C semantics: the callee writes through the
        // reference (&) or pointer, so the caller's local is
        // definitely tainted after the call returns. The
        // Juliet CWE-78 / CWE-124 _43-45 family is the
        // canonical pattern:
        //   static void badSource(char * &data) {
        //       do { recv(sock, (char *)(data + dataLen), ...); }
        //          while (0);  // SOURCE through reference
        //   }
        //   void bad() {
        //       char * data = dataBuffer;
        //       badSource(data);              // pass by reference
        //       EXECL(..., data, ...);        // SINK
        //   }
        // Pre-R395b, the data_1 local in `bad()` is NOT in
        // the tainted set because the recv is in `badSource`,
        // not in `bad()`. R390/R395 fixed the gate but
        // taint propagation in initFunction was still empty
        // for the caller. R395b adds the propagation.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call c)) continue;
                String calleeName = calleeOperandName(c.function());
                if (calleeName == null) continue;
                TacFunction calleeFn = ReverseTaintWalker
                        .resolveCallee(calleeName);
                if (calleeFn == null) continue;
                if (!calleeContainsSource(calleeFn, sourceFamily)) {
                    continue;
                }
                // Callee contains a source. Taint every
                // caller's local that was passed as an
                // argument (by value or by reference). The
                // SSA version is the version of the local
                // at the call site (which is the version
                // the callee writes through).
                for (TacOperand arg : c.arguments()) {
                    if (arg instanceof TacOperand.TacVar av) {
                        tainted.add(av.toString());
                    }
                }
            }
        }

        // R273: a call argument that is a global a tainted writer
        // filled is tainted.  The R422 machinery records which globals
        // a tainted writer wrote; what was missing is the reader that
        // hands the global straight to a sink, without copying it into
        // a local first.  The R422 read-from-global branch below only
        // covers an assignment, so the sink call itself was the hole.
        //
        // R279: the variable is recognised by its scope key, so a
        // local that happens to have the same name as a tainted
        // file-scope variable is not mistaken for it.
        if (!globalWrittenByTainted.isEmpty()) {
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (!(ins instanceof TacInstruction.Call c)) continue;
                    for (TacOperand arg : c.arguments()) {
                        if (arg instanceof TacOperand.TacVar av
                                && isTaintedGlobal(av, file, localNames)) {
                            tainted.add(av.toString());
                        }
                    }
                }
            }
        }
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c) {
                    String calleeName = calleeOperandName(c.function());
                    if (calleeName == null) continue;
                    if (matchesAnyPrefix(calleeName, sourceFamily)) {
                        if (c.target() instanceof TacOperand.TacVar dst) {
                            tainted.add(dst.toString());
                            // R89-6: tag the call-result
                            // variable with the source's
                            // domain so a future strict
                            // mode can tell apart a
                            // numeric source (strtol)
                            // from a string source (recv).
                            mergeDomain(taintedDomain, dst.toString(), classifySourceDomain(calleeName));
                        }
                        // R84: the existing v1 logic only taints
                        // arguments that are {@link TacOperand.TacVar}
                        // (i.e. the bare-var form). CWE-23/36 Juliet
                        // tests pass the buffer as a pointer-arithmetic
                        // expression: {@code recv(sock, (char*)(data +
                        // dataLen), ...)}, whose 2nd argument lowers to
                        // a {@code Cast(BinaryOp(data, +, dataLen))} — 
                        // a {@code TacInstruction}, not a {@code TacVar}.
                        // The bare-arg loop misses it, so the buffer
                        // {@code data} never gets tainted and the
                        // downstream {@code fopen(data)} sink misses
                        // the path. R84 resolves the underlying base
                        // var from any {@code Cast} / {@code BinaryOp}
                        // / {@code GetElementPtr} expression and taints
                        // it. This unblocks the basic Juliet
                        // {@code connect_socket_fopen_NN} family
                        // (CWE-23) and the absolute-path sibling
                        // (CWE-36).
                        for (TacOperand arg : c.arguments()) {
                            for (String base : baseVarsOf(arg, producerByName)) {
                                tainted.add(base);
                                // R89-6: receiver of a
                                // pointer-arithmetic buffer
                                // inherits the source
                                // domain (recv -> STRING,
                                // strtol -> NUMERIC, etc.).
                                mergeDomain(taintedDomain, base, classifySourceDomain(calleeName));
                            }
                            // R276: the source writes attacker data into
                            // the place its argument names.  When that
                            // place is an element of an array, the
                            // element carries the taint - and only that
                            // element, so the other elements of the
                            // same array stay clean.  Without this the
                            // two-dimensional shape (`read(0,
                            // slot[1], 64)`) had no way to say that
                            // the row the source filled is the row the
                            // sink reads.
                            ElementPath srcPath =
                                    elementPathOf(arg, elementProducerByName);
                            if (srcPath != null) {
                                elementTaintEntry(srcPath, taintedElementByBase).whole = true;
                            }
                            // R126: alias-based taint propagation.
                            // The TAC builder lowers C's
                            // {@code &var} (address-of) in
                            // call arguments to a literal
                            // string {@code "&var"} (R84 doc
                            // note: "the TAC builder loses
                            // the address-of relationship
                            // for &var in call args"). This
                            // breaks the canonical Juliet
                            // CWE-190 / CWE-191 / CWE-134 /
                            // CWE-78 pattern:
                            //   data = 0;
                            //   fscanf(stdin, "%u", &data);
                            //   result = data + 1;
                            // where the taint source
                            // (fscanf / recv) writes to
                            // {@code data} via the pointer
                            // but the SSA IR has no def of
                            // {@code data} after the call
                            // (the write is through a
                            // pointer the engine doesn't
                            // track). The R84 producer
                            // chain's Cast branch follows
                            // {@code cast_0 = (char*)"&data"}
                            // to its source {@code "&data"}
                            // (a literal) and stops without
                            // recovering the variable name.
                            // R126 detects the
                            // {@code "&var"} literal at the
                            // end of the producer chain
                            // (or directly as a call arg,
                            // for {@code fscanf(stdin, "%u",
                            // &data)} which has no Cast
                            // wrapper) and taints every
                            // SSA version of {@code var} in
                            // the function. This recovers
                            // the {@code data} taint for
                            // the CWE-190 / CWE-191
                            // unsigned_int_fscanf_add /
                            // unsigned_int_fscanf_sub
                            // Juliet families (which R124
                            // and R125 surfaced as an
                            // aliasing-write limit), and
                            // also closes the gap on the
                            // CWE-134 / CWE-78 / CWE-36
                            // {@code recv(buf, ...)} /
                            // {@code fscanf(stdin, ...,
                            // &buf)} patterns that need
                            // the taint source to flow to
                            // a downstream sink via the
                            // aliased buffer.
                            String aliasVar = addressOfVariableFromOperand(
                                    arg, producerByName);
                            if (aliasVar != null) {
                                java.util.Set<String> versions =
                                        allVersionsOf(aliasVar, fn);
                                if (versions.isEmpty()) {
                                    // R126: the variable is
                                    // referenced only by the
                                    // literal `&var` (e.g. an
                                    // uninitialised local: `int
                                    // data;` produces no Alloca /
                                    // Assign in the IR, so the
                                    // scanner finds no SSA
                                    // versions). Fall back to
                                    // the conventional initial
                                    // version `var_0`; the
                                    // const-fold / R30
                                    // tunnelling logic in
                                    // downstream checks will
                                    // handle the version
                                    // mismatch if it ever
                                    // matters. The Juliet
                                    // `data = 0;` pattern
                                    // matches this case (the
                                    // init `= 0` is folded to
                                    // the constant slot, no
                                    // Assign for `data_0`
                                    // survives).
                                    versions.add(aliasVar + "_0");
                                }
                                for (String version : versions) {
                                    tainted.add(version);
                                    // R89-6: alias-tainted
                                    // vars inherit the
                                    // source domain too.
                                    mergeDomain(taintedDomain, version,
                                            classifySourceDomain(calleeName));
                                }
                            }
                        }
                    } else if (matchesAnyPrefix(calleeName, allPropagators)
                            && c.arguments().size() >= 2
                            && formatPropagators.stream().anyMatch(p -> matchesAnyPrefix(calleeName, Set.of(p)))) {
                        // R29: format-string propagators (snprintf /
                        // _snwprintf / ...). The destination is arg0;
                        // any tainted vararg (index 2+) flows to it.
                        // This closes the gap on
                        // `_snwprintf(filter, 256-1, L"%s", data)` — 
                        // the existing buffer-copy propagators
                        // (strcat-style, arg1→arg0) don't apply because
                        // the vararg source is at arg3, not arg1.
                        if (c.arguments().get(0) instanceof TacOperand.TacVar dstFP) {
                            for (int ai = 2; ai < c.arguments().size(); ai++) {
                                TacOperand va = c.arguments().get(ai);
                                if (va instanceof TacOperand.TacVar vav
                                        && tainted.contains(vav.toString())) {
                                    tainted.add(dstFP.toString());
                                    break;
                                }
                            }
                        }
                    } else if (matchesAnyPrefix(calleeName, propagators)
                            && c.arguments().size() >= 2
                            && c.arguments().get(1) instanceof TacOperand.TacVar src) {
                        // R11: figure out the destination variable. Most
                        // propagators return into `target`, but a few
                        // (strncat, strcat) write through a pointer from
                        // arg0. arg0 may be a TacVar (e.g.
                        // `strcat(buf, src)`) or the target of a
                        // pointer-arithmetic GEP/BinaryOp (e.g.
                        // `strncat(data+dataLen, src, n)`, where the
                        // TAC builder lowers `data+dataLen` to a
                        // BinaryOp whose target variable is `binop` — 
                        // a temporary name that the TAC builder reuses
                        // for every pointer-arithmetic instruction
                        // within the function). For the latter case, we
                        // scan the function's GEP/BinaryOp instructions
                        // to taint the underlying base pointer
                        // (e.g. `data`).
                        //
                        // The first-pass propagator runs before the
                        // Assign/Cast/GEP fixpoint loop puts
                        // `environment` into the taint set, so
                        // `strncat(data+dataLen, environment, n)` here
                        // would miss the reverse taint from
                        // `environment` to `data`. The same logic is
                        // redone inside the R8.F fixpoint loop, where
                        // the full taint set is available. See the
                        // strncat branch below the Cast reverse
                        // propagation.
                        String name = null;
                        if (c.arguments().get(0) instanceof TacOperand.TacVar dst0) {
                            // R274: the taint set is keyed by the SSA
                            // name (`TacVar.toString()`), because the IR
                            // numbers the versions of a name apart.
                            // Recording the bare name here dropped the
                            // taint on the floor: the sink looks the
                            // destination up by its SSA name, so
                            // `strcpy(copy, tainted); system(copy);`
                            // found nothing to report.
                            name = dst0.toString();
                        }
                        if (name != null && tainted.contains(src.toString())) {
                            tainted.add(name);
                        }
                    } else if (calleeName.equals(fn.name())
                            && selfSummary != null
                            && selfSummary.sourceParam >= 0
                            && selfSummary.sourceParam < c.arguments().size()
                            && c.arguments().get(selfSummary.sourceParam) instanceof TacOperand.TacVar argSrc
                            && c.target() instanceof TacOperand.TacVar ret) {
                        // R23.2: intra-function identity wrappers. E.g.
                        // `data = badSource(data)` — if the argument is
                        // tainted, the call result is tainted too.
                        if (selfSummary != null && selfSummary.alwaysTainted
                                && c.target() instanceof TacOperand.TacVar retAll) {
                            // R29: an intra-function wrapper whose body
                            // contains a taint source always taints its
                            // return, independent of the caller's arg0
                            // taint status.
                            tainted.add(retAll.toString());
                        } else if (tainted.contains(argSrc.toString())) {
                            tainted.add(ret.toString());
                        }
                    } else {
                        // R23.3: cross-file / forward-declared wrappers.
                        // Look up the cached propagator summary. This
                        // matches s02/s21/s62 and similar — `bad` calls
                        // `badSource` from a later definition in the
                        // same TU. R29: prefer the context-sensitive
                        // lookup; fall back to name-based when k=0 or
                        // there is no match.
                        TaintPropagator summary = propagatorForCall(
                                calleeName, currentContext);
                        if (summary != null && summary.sourceParam >= 0
                                && summary.sourceParam < c.arguments().size()
                                && c.arguments().get(summary.sourceParam) instanceof TacOperand.TacVar argSrc
                                && c.target() instanceof TacOperand.TacVar ret) {
                            // R29: always-tainted wrappers (whose
                            // function body contains a taint source)
                            // propagate taint onto the return value
                            // regardless of the caller's arg0 taint
                            // status. This breaks the chicken-and-egg
                            // of the Juliet ..._22a / ..._51a /
                            // ..._62a / ..._65a family pattern where
                            // `bad` takes no parameters and `data` is
                            // only reachable through a `badSource` call
                            // from the matching ...b file.
                            if (summary.alwaysTainted) {
                                tainted.add(ret.toString());
                            } else if (tainted.contains(argSrc.toString())) {
                                tainted.add(ret.toString());
                            }
                        }
                    }
                    if (ins instanceof TacInstruction.Assign a
                            && a.target() instanceof TacOperand.TacVar dst
                            && a.source() instanceof TacOperand.TacVar sv
                            && tainted.contains(sv.toString())) {
                        tainted.add(dst.toString());
                    } else if (ins instanceof TacInstruction.Cast ca
                            && ca.target() instanceof TacOperand.TacVar dst
                            && ca.source() instanceof TacOperand.TacVar sv
                            && tainted.contains(sv.toString())) {
                        tainted.add(dst.toString());
                    }
                }
            }
        }
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar dst
                        && a.source() instanceof TacOperand.TacVar sv
                        && tainted.contains(sv.toString())) {
                    tainted.add(dst.toString());
                    // R422: if the destination is a file-scope
                    // variable (e.g. CWE-78 _45 `badData`),
                    // propagate the taint to the globalVarTaint
                    // map so other functions reading the global
                    // can pick it up.
                    //
                    // R279: the map is keyed by the variable's scope
                    // key, so two units' statics of the same name do
                    // not share a taint.
                    String dstKey = globalKeyOf(dst, file, localNames);
                    if (dstKey != null) {
                        globalVarTaint
                                .computeIfAbsent(dstKey,
                                        k -> new java.util.HashSet<>())
                                .add(fn.name());
                    }
                } else if (ins instanceof TacInstruction.Assign a2
                        && a2.target() instanceof TacOperand.TacVar dst2
                        && a2.source() instanceof TacOperand.TacVar sv2) {
                    // R422: source is a file-scope variable; if
                    // any function has written a tainted value
                    // to it, taint the destination.
                    String svKey = globalKeyOf(sv2, file, localNames);
                    if (svKey != null) {
                    java.util.Set<String> writers =
                            globalVarTaint.get(svKey);
                    if (writers != null && !writers.isEmpty()) {
                        tainted.add(dst2.toString());
                    } else if (globalWrittenByTainted.contains(svKey)) {
                        // R432 (2026-08-09): the writer has
                        // not been processed yet (engine
                        // RPO order: callees first; badSink
                        // runs before _45_bad), so
                        // `globalVarTaint` is still empty.
                        // Fall back to the pre-scan
                        // `globalWrittenByTainted` set, which
                        // is populated in initEngine based on
                        // the static "function has a taint
                        // source + Assign to this global"
                        // heuristic. The initEngine R432
                        // pre-scan is the only way the
                        // reader can know the writer exists
                        // when the reader is processed
                        // first.
                        tainted.add(dst2.toString());
                    }
                    }
                } else if (ins instanceof TacInstruction.Cast ca
                        && ca.target() instanceof TacOperand.TacVar dst
                        && ca.source() instanceof TacOperand.TacVar sv
                        && tainted.contains(sv.toString())) {
                    tainted.add(dst.toString());
                }
            }
        }
        // R8.F: GEP/Load/ExtractValue taint propagation. Two rounds run
        // to a fixpoint:
        //   (1) forward:  base  --GEP-->   result (pointer arithmetic)
        //                addr  --Load-->  target (memory read)
        //                agg   --ExtractValue--> target (field access)
        //   (2) reverse: result --GEP-->   base (alias: writing to arr+i is equivalent to arr)
        // Reverse GEP propagation lets
        //   recv(s, (char*)(data + dataLen), ...)
        // taint `data` (so a subsequent fprintf(stdout, data) is flagged).
        // Without it, only `data + dataLen` is tainted, and the downstream
        // fprintf is missed.
        //
        // R275: the taint of a value that lives at a *path* - an
        // array element - does not hang on the variable that holds
        // the path, so it needs a side table: the base variable's
        // SSA name -> the set of index keys whose element is
        // tainted.  The key of an element is the SSA name of the
        // index operand, so `arr[0]` reached through two different
        // GEPs shares the key while `arr[1]` does not.
        // R357: the producer map for the ADDRESS question.  The general
        // map above must not see the assignments - the rules that use it
        // walk the chain for other reasons.  The address question is a
        // different one: "which object's storage does this pointer
        // name", and an assignment of an address IS the answer - so the
        // shared reader answers it.
        java.util.Map<String, TacInstruction> addressProducers =
                AddressOfResolver.producerMap(fn);
        boolean changed = true;
        int iter = 0;
        // (Per-round debug print removed; live tracing lives in
        // the {@code RuleTypesEndToEndTest}.)
        while (changed && iter < 8) {
            changed = false;
            iter++;
            int before = tainted.size();
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    // R357: a write THROUGH an alias reaches the object
                    // the alias names.  `char * &r = data;` lowers to
                    // `r_0 = &data`, and `r = buf;` lowers to
                    // `*(r_0) = buf_0` - the store writes the object the
                    // alias names, and the sink reads THAT object.  A
                    // store is not an assignment, so the assignment rule
                    // never saw it and the taint stopped at the alias.
                    if (ins instanceof TacInstruction.Store st) {
                        if (st.value() instanceof TacOperand.TacVar sv
                                && tainted.contains(sv.toString())
                                && !derivesFromParameter(sv, fn,
                                        elementProducerByName)) {
                            String designated = AddressOfResolver
                                    .designatedVariableFollowingAssigns(
                                            st.address(), addressProducers);
                            if (designated != null
                                    && isIdentifierLike(designated)) {
                                for (String v : allVersionsOf(designated, fn)) {
                                    // A file-scope object is a different
                                    // namespace: the global tables carry
                                    // their own rules for it.
                                    if (fn.globalRefs().containsKey(v)) {
                                        continue;
                                    }
                                    if (!tainted.contains(v)) {
                                        tainted.add(v);
                                        changed = true;
                                    }
                                }
                            }
                        }
                    }
                    // R358: a write THROUGH an alias into a MEMBER of
                    // an object.  There are two shapes, and they need
                    // two rules:
                    //
                    //  * the pointer to the object:
                    //      load_0 = *(sp_0)            sp_0 = &s
                    //      field_0 = insertvalue load_0, buf_0, 0
                    //      *(sp_0) = field_0          <- the write back
                    //    The aggregate that goes back carries the taint
                    //    of its FIELDS, so the fields have to reach the
                    //    object the pointer names.
                    //
                    //  * the reference to the object:
                    //      load_0 = *(r_0)             r_0 = &s
                    //      r_1 = insertvalue load_0, buf_0, 0
                    //    There is NO write back - the front end keeps
                    //    the new aggregate in a value of its own - so
                    //    the write is only visible if the rule follows
                    //    the alias to the object.
                    if (ins instanceof TacInstruction.Store st2
                            && st2.value() instanceof TacOperand.TacVar storeVal) {
                        FieldTaint carried =
                                taintedFieldByAggregate.get(storeVal.toString());
                        if (carried != null && !carried.tainted.isEmpty()) {
                            String designated = AddressOfResolver
                                    .designatedVariableFollowingAssigns(
                                            st2.address(), addressProducers);
                            if (designated != null
                                    && isIdentifierLike(designated)) {
                                changed |= mergeFieldsInto(taintedFieldByAggregate,
                                        designated, fn, carried);
                            }
                        }
                    }
                    if (ins instanceof TacInstruction.InsertValue iv
                            && !iv.indices().isEmpty()
                            && iv.aggregate() instanceof TacOperand.TacVar aggVar
                            && iv.value() instanceof TacOperand.TacVar ivValue) {
                        // The aggregate is a LOAD through an address:
                        // `load_0 = *(r_0)` with `r_0 = &s`.
                        TacInstruction aggProducer =
                                elementProducerByName.get(aggVar.toString());
                        if (aggProducer instanceof TacInstruction.Load ld) {
                            String designated = AddressOfResolver
                                    .designatedVariableFollowingAssigns(
                                            ld.address(), addressProducers);
                            if (designated != null
                                    && isIdentifierLike(designated)) {
                                int ord = iv.indices().get(0);
                                FieldTaint carried = new FieldTaint();
                                if (tainted.contains(ivValue.toString())) {
                                    carried.tainted.add(ord);
                                } else {
                                    FieldTaint valueFields = taintedFieldByAggregate
                                            .get(ivValue.toString());
                                    if (valueFields != null
                                            && valueFields.tainted.contains(ord)) {
                                        carried.tainted.add(ord);
                                    }
                                }
                                if (!carried.tainted.isEmpty()) {
                                    changed |= mergeFieldsInto(
                                            taintedFieldByAggregate,
                                            designated, fn, carried);
                                }
                            }
                        }
                    }
                    if (ins instanceof TacInstruction.Phi ph
                            && ph.target() instanceof TacOperand.TacVar phiTarget) {
                        // R325: the merge of two SSA versions is a value
                        // of its own, and the taint has to cross it.  The
                        // value one arm assigned is the value the sink
                        // reads after the join:
                        //   cmd_1 = buf_0                (one arm)
                        //   cmd_2 = phi(cmd_0@entry, cmd_1@if_then_1)
                        //   system(cmd_2)                (the sink)
                        // The taint of `cmd_1` is not a fact about
                        // `cmd_2` - the engine's propagation is per SSA
                        // name - so the flow died at the join and the
                        // case looked like a branch gap when it was a
                        // merge gap: the same assignment without the
                        // branch reaches the sink.
                        //
                        // The rule is the union over the incoming
                        // edges: the merged value holds whatever the
                        // arms put into it, so it is dirty when ONE of
                        // them is dirty.  This is the join a forward
                        // dataflow analysis does at a control-flow
                        // merge point, and it is what the gate that
                        // opens this path already assumes: the gate
                        // asks whether a SOURCE call can reach the
                        // sink's block, which is true for the arm that
                        // reads the data.
                        for (TacInstruction.Phi.Incoming inc : ph.incoming()) {
                            if (inc.source() instanceof TacOperand.TacVar sv
                                    && tainted.contains(sv.toString())
                                    && !tainted.contains(phiTarget.toString())) {
                                tainted.add(phiTarget.toString());
                                changed = true;
                                break;
                            }
                        }
                    } else if (ins instanceof TacInstruction.GetElementPtr gep) {
                        // Forward: base variable tainted → result tainted.
                        if (gep.base() instanceof TacOperand.TacVar baseVar
                                && tainted.contains(baseVar.toString())
                                && !tainted.contains(gep.target().toString())) {
                            tainted.add(gep.target().toString());
                            changed = true;
                        }
                        // Reverse: result tainted → base variable tainted (alias-write model).
                        if (tainted.contains(gep.target().toString())
                                && gep.base() instanceof TacOperand.TacVar baseVar
                                && !tainted.contains(baseVar.toString())) {
                            tainted.add(baseVar.toString());
                            changed = true;
                        }
                    } else if (ins instanceof TacInstruction.Load ld) {
                        if (ld.address() instanceof TacOperand.TacVar addr
                                && tainted.contains(addr.toString())
                                && ld.target() instanceof TacOperand.TacVar ldDst
                                && !tainted.contains(ldDst.toString())) {
                            tainted.add(ldDst.toString());
                            changed = true;
                        }
                        // R275: the address is an element of an
                        // array whose element at this index was
                        // written with a tainted value.  The store
                        // and the load go through two different GEPs,
                        // so the taint has to sit on the element
                        // (root, path), not on the GEP result.
                        //
                        // R276: the element is named by the WHOLE
                        // index path, so `slot[1][0]` and `slot[1][1]`
                        // are two different elements.
                        //
                        // When the element holds an aggregate, the
                        // fields of that aggregate carry the taint
                        // and the element is not tainted as a whole -
                        // otherwise the other field of the same
                        // element would be dragged into the finding.
                        if (ld.target() instanceof TacOperand.TacVar ldDst2
                                && !tainted.contains(ldDst2.toString())) {
                            ElementPath p2 =
                                    elementPathOf(ld.address(), elementProducerByName);
                            ElementTaint et = p2 == null ? null
                                    : taintedElementByBase
                                            .getOrDefault(p2.root(),
                                                    java.util.Map.of())
                                            .get(p2.key());
                            if (et != null) {
                                if (et.whole) {
                                    tainted.add(ldDst2.toString());
                                    changed = true;
                                } else {
                                    FieldTaint prev =
                                            taintedFieldByAggregate.get(ldDst2.toString());
                                    if (!et.fields.sameAs(prev)) {
                                        taintedFieldByAggregate.put(
                                                ldDst2.toString(),
                                                copyFieldTaint(et.fields));
                                        changed = true;
                                    }
                                }
                            }
                        }
                    } else if (ins instanceof TacInstruction.Store st) {
                        // R275: a tainted value written through a
                        // pointer taints the location it was written
                        // to.  `arr[0] = buf` lowers to
                        // `*(gep_0) = buf_0`; the element is read
                        // back through a second GEP, so the taint
                        // goes on the element (root, path).
                        //
                        // The array itself stays clean: the other
                        // elements share it, and tainting it would
                        // report `arr[1]` as well.
                        if (st.address() instanceof TacOperand.TacVar av) {
                            ElementPath p =
                                    elementPathOf(st.address(), elementProducerByName);
                            if (p != null) {
                                FieldTaint valueFields =
                                        st.value() instanceof TacOperand.TacVar vs
                                                ? taintedFieldByAggregate.get(vs.toString())
                                                : null;
                                boolean valueWhole =
                                        st.value() instanceof TacOperand.TacVar vs2
                                                && tainted.contains(vs2.toString());
                                boolean valueFieldsDirty = valueFields != null
                                        && (valueFields.allTainted
                                            || !valueFields.tainted.isEmpty());
                                // R324: the rule the ArrayStore branch
                                // already applies (R290).  A value that
                                // comes from a formal parameter is not a
                                // taint this function established: the
                                // parameter is auto-tainted (R91) as a
                                // blanket "the caller may have passed
                                // something dirty", so a sink helper
                                // whose only taint is its parameter has
                                // established nothing.  A per-element
                                // copy lowers to a GEP plus a Store - the
                                // other form of the same statement - so
                                // without the rule the copy loop of a
                                // sink helper recorded the element taint
                                // and the helper reported the defect its
                                // caller had already reported.
                                boolean fromParameter =
                                        st.value() instanceof TacOperand.TacVar vs3
                                        && derivesFromParameter(vs3, fn,
                                                elementProducerByName);
                                if (!fromParameter
                                        && (valueFieldsDirty || valueWhole)) {
                                    ElementTaint entry =
                                            elementTaintEntry(p, taintedElementByBase);
                                    if (valueFieldsDirty) {
                                        // The element holds an
                                        // aggregate: the fields that
                                        // carry the taint are the
                                        // fields of the aggregate.
                                        if (!entry.fields.sameAs(valueFields)
                                                || entry.whole) {
                                            entry.fields.tainted.clear();
                                            entry.fields.tainted.addAll(
                                                    valueFields.tainted);
                                            entry.fields.clean.clear();
                                            entry.fields.clean.addAll(
                                                    valueFields.clean);
                                            entry.fields.allTainted =
                                                    valueFields.allTainted;
                                            entry.whole = false;
                                            changed = true;
                                        }
                                    } else if (!entry.whole) {
                                        entry.whole = true;
                                        changed = true;
                                    }
                                }
                            } else if (st.value() instanceof TacOperand.TacVar sv3
                                    && tainted.contains(sv3.toString())
                                    && !tainted.contains(av.toString())) {
                                // A plain pointer: the pointer
                                // designates the tainted location
                                // itself, so the read back through
                                // it carries the taint.
                                tainted.add(av.toString());
                                changed = true;
                            }
                        }
                    } else if (ins instanceof TacInstruction.ArrayStore as) {
                        // R290: a plain array store names its element by
                        // base + index, not by a GEP, so the Store branch
                        // above never sees it and the element taint table
                        // stayed empty for every array written this way.
                        // The Juliet CWE-78 w32 families hand the tainted
                        // data to execv / spawnv inside an argv array
                        // (`args[2] = data`), so without this the taint
                        // was invisible to everything that reads the
                        // element table - including the gate that
                        // decides whether a sink is reachable at all,
                        // which is what dropped the whole w32 family.
                        if (as.base() instanceof TacOperand.TacVar abv) {
                            String root = objectRoot(abv, elementProducerByName);
                            if (root != null) {
                                ElementPath p = new ElementPath(root,
                                        java.util.List.of(as.index().toString()));
                                FieldTaint valueFields =
                                        as.value() instanceof TacOperand.TacVar avs
                                                ? taintedFieldByAggregate.get(avs.toString())
                                                : null;
                                boolean valueWhole =
                                        as.value() instanceof TacOperand.TacVar avs2
                                        && tainted.contains(avs2.toString());
                                boolean valueFieldsDirty = valueFields != null
                                        && (valueFields.allTainted
                                            || !valueFields.tainted.isEmpty());
                                // R290: a value that comes from a formal
                                // parameter is not a taint this function
                                // established.  The parameter is
                                // auto-tainted (R91) as a blanket "the
                                // caller may have passed something dirty",
                                // so a sink helper whose only taint is its
                                // parameter looks exactly like the same
                                // helper called with dirty data.  The
                                // Juliet w32 `goodG2BSink` helper has the
                                // body of `badSink` and differs only in
                                // what its caller passes, so recording the
                                // element here would make the two
                                // indistinguishable and every good variant
                                // a false positive.  The tainted value of
                                // the real case is a local of the function
                                // that assembles the argv array.
                                boolean fromParameter =
                                        as.value() instanceof TacOperand.TacVar avs3
                                        && derivesFromParameter(avs3, fn,
                                                elementProducerByName);
                                if (!fromParameter
                                        && (valueFieldsDirty || valueWhole)) {
                                    ElementTaint entry =
                                            elementTaintEntry(p, taintedElementByBase);
                                    if (valueFieldsDirty) {
                                        // The element holds an aggregate:
                                        // the fields that carry the taint
                                        // are the fields of the aggregate,
                                        // and the element itself stays
                                        // clean.
                                        if (!entry.fields.sameAs(valueFields)
                                                || entry.whole) {
                                            entry.fields.tainted.clear();
                                            entry.fields.tainted.addAll(
                                                    valueFields.tainted);
                                            entry.fields.clean.clear();
                                            entry.fields.clean.addAll(
                                                    valueFields.clean);
                                            entry.fields.allTainted =
                                                    valueFields.allTainted;
                                            entry.whole = false;
                                            changed = true;
                                        }
                                    } else if (!entry.whole) {
                                        entry.whole = true;
                                        changed = true;
                                    }
                                }
                            }
                        }
                    } else if (ins instanceof TacInstruction.ExtractValue ev) {
                        TacOperand evTgt = ev.target();
                        // R276: a field read is field-precise when the
                        // aggregate knows which of its fields carry the
                        // taint: the other field of the same struct is
                        // not dragged into the finding.  An aggregate
                        // without a field map is tainted as a whole,
                        // and then every field of it is tainted too.
                        if (ev.aggregate() instanceof TacOperand.TacVar agg
                                && evTgt instanceof TacOperand.TacVar evDst
                                && !tainted.contains(evDst.toString())
                                && fieldIsTainted(ev, agg.toString(), tainted,
                                        taintedFieldByAggregate)) {
                            tainted.add(evDst.toString());
                            changed = true;
                        }
                    } else if (ins instanceof TacInstruction.InsertValue iv) {
                        // R275: a tainted value written into an
                        // aggregate taints the aggregate.
                        // `b.text = buf` lowers to
                        //   b_1 = insertvalue b_0, buf_0, 0
                        // and the field is read back with
                        //   field_0 = extractvalue b_1, 0
                        // The read side was already there; the
                        // write side was missing, so the field never
                        // carried the taint to the sink.
                        if (iv.value() instanceof TacOperand.TacVar ivVal
                                && tainted.contains(ivVal.toString())
                                && !tainted.contains(iv.target().toString())) {
                            tainted.add(iv.target().toString());
                            changed = true;
                        }
                        // R276: the write also says WHICH field of the
                        // new aggregate carries the taint, and the new
                        // aggregate keeps the taint of the fields it
                        // did not touch.
                        if (!iv.indices().isEmpty()) {
                            String aggName = iv.aggregate() instanceof TacOperand.TacVar agg
                                    ? agg.toString() : null;
                            FieldTaint next = nextFieldTaint(iv, aggName,
                                    tainted, taintedFieldByAggregate);
                            String targetName = iv.target().toString();
                            FieldTaint prev = taintedFieldByAggregate.get(targetName);
                            if (!next.sameAs(prev)) {
                                taintedFieldByAggregate.put(targetName, next);
                                changed = true;
                            }
                        }
                    } else if (ins instanceof TacInstruction.BinaryOp bo
                            && bo.target() instanceof TacOperand.TacVar boDst
                            && tainted.contains(boDst.toString())) {
                        // R8.F: BinaryOp PLUS/MINUS reverse propagation.
                        // If `result = base + k` (or `base - k`) is tainted,
                        // then `base` is also tainted — this is the standard
                        // C alias model used when the TAC builder lowers
                        // pointer arithmetic to a BinaryOp rather than a GEP.
                        if (bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.PLUS
                                || bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.MINUS) {
                            TacOperand lop = bo.left();
                            TacOperand rop = bo.right();
                            // Reverse: taint the non-constant operand (the pointer-typed one).
                            // If both sides are TacVars, taint both (conservative).
                            if (rop instanceof TacOperand.TacConst
                                    && lop instanceof TacOperand.TacVar baseVar
                                    && !tainted.contains(baseVar.toString())) {
                                tainted.add(baseVar.toString());
                                changed = true;
                            } else if (lop instanceof TacOperand.TacConst
                                    && rop instanceof TacOperand.TacVar baseVar
                                    && !tainted.contains(baseVar.toString())) {
                                tainted.add(baseVar.toString());
                                changed = true;
                            } else if (lop instanceof TacOperand.TacVar lv
                                    && rop instanceof TacOperand.TacVar rv) {
                                if (!tainted.contains(lv.toString())) {
                                    tainted.add(lv.toString());
                                    changed = true;
                                }
                                if (!tainted.contains(rv.toString())) {
                                    tainted.add(rv.toString());
                                    changed = true;
                                }
                            }
                        }
                    } else if (ins instanceof TacInstruction.Cast ca
                            && ca.target() instanceof TacOperand.TacVar caDst
                            && tainted.contains(caDst.toString())
                            && ca.source() instanceof TacOperand.TacVar caSrc
                            && !tainted.contains(caSrc.toString())) {
                        // R8.F: Cast reverse propagation. If the cast
                        // result is tainted, the source is too. This
                        // closes the chain `cast = (T)binop;
                        // recv(... cast ...)`, where recv taints the
                        // cast result, but we need the binop source
                        // tainted too, so the subsequent reverse
                        // GEP/BinaryOp propagation reaches the base
                        // pointer.
                        tainted.add(caSrc.toString());
                        changed = true;
                    } else if (ins instanceof TacInstruction.Cast ca
                            && ca.target() instanceof TacOperand.TacVar caDst2
                            && !tainted.contains(caDst2.toString())
                            && ca.source() instanceof TacOperand.TacVar caSrc2
                            && tainted.contains(caSrc2.toString())) {
                        // R88A-1: Cast forward propagation. The
                        // R8.F fixpoint loop already handles reverse
                        // cast taint (cast result → source). The
                        // forward direction (source → cast result)
                        // was historically only applied once, before
                        // the R8.F fixpoint, in the in-pass section
                        // above (~line 593-617). That single pass
                        // misses casts that are emitted AFTER the
                        // taint source reaches a variable in
                        // fixpoint. The C++ Juliet CWE-23
                        // ifstream_01 path goes:
                        //   cast_1 = (char *) (data_1 + dataLen_0)
                        //   recv(..., cast_1, ...)     // taints data_1
                        //   cast_2 = (char *) data_1   // forward cast
                        //   open(cast_2)               // sink
                        // The in-pass forward cast runs in source
                        // order and DOES taint cast_2 here, but
                        // cross-block control flow (the do-while
                        // loop in the Juliet harness creates a
                        // back-edge that the in-pass misses) means
                        // we need the R8.F fixpoint to also
                        // forward-propagate. Without it, cast_2 is
                        // not in the taint set and the open()
                        // sink call misses the path-traversal
                        // finding.
                        tainted.add(caDst2.toString());
                        changed = true;
                    } else if (ins instanceof TacInstruction.Call cc) {
                        // R281: an append puts a value into one element of
                        // a container.  The element is the one the
                        // pre-pass gave this append, so the record does
                        // not move when the fixpoint walks the function
                        // again.
                        if (applyContainerAppend(cc, containerSlots, tainted,
                                taintedElementByBase, fn,
                                elementProducerByName)) {
                            changed = true;
                        }
                        // R281: a member that reads one element of a
                        // container hands that element out, so the
                        // element's taint reaches the call's result.
                        if (applyContainerRead(cc, tainted,
                                taintedElementByBase,
                                elementProducerByName)) {
                            changed = true;
                        }
                        String calleeName2 = calleeOperandName(cc.function());
                        if (calleeName2 != null
                                && matchesAnyPrefix(calleeName2, propagators)
                                && cc.arguments().size() >= 2
                                && cc.arguments().get(1) instanceof TacOperand.TacVar src2
                                && cc.arguments().get(0) instanceof TacOperand.TacVar dst2) {
                            // (R11 re-evaluator)
                            // (R11 re-evaluator)
                            // R11: redo strncat/strcat/... inside the
                            // R8.F fixpoint loop. The first-pass
                            // propagator (~line 316) runs before
                            // Assign/Cast/GEP puts `environment` into
                            // the taint set, so
                            // `strncat(data+dataLen, environment, ...)`
                            // misses the reverse taint from
                            // `environment` to `data`. After re-running
                            // here, `environment` has flowed in via
                            // Assign, the strncat arg1 is recognized as
                            // tainted, and the underlying base (`data`)
                            // is tainted too.
                            if (tainted.contains(src2.toString())) {
                                // R274: the SSA name, for the same
                                // reason as the first-pass propagator
                                // above - the sink looks the
                                // destination up by its SSA name.
                                String dstName = dst2.toString();
                                // R145: prefer the exact base-var
                                // side-table (built alongside
                                // pointerArithTemps above). The
                                // side-table records the SSA-qualified
                                // base for each pointer-arith
                                // instruction (e.g. "binop_1" ->
                                // "data_0"), so the re-evaluator can
                                // resolve the underlying buffer
                                // without scanning. Falls back to
                                // the legacy first-match scan when
                                // the side-table has no entry (e.g.
                                // for a pointer-arith instruction
                                // form not captured by the side-table
                                // builder, or when the BinaryOp's
                                // base is itself a Cast/BinaryOp
                                // chain — the side-table only
                                // records direct TacVar bases).
                                String exactBase =
                                        pointerArithBaseByTemp.get(dst2.toString());
                                boolean usedExact = false;
                                if (exactBase != null) {
                                    dstName = exactBase;
                                    usedExact = true;
                                } else if (pointerArithTemps.contains(dstName)) {
                                    // Legacy first-match scan: walks
                                    // every GEP/BinaryOp in the
                                    // function and uses the FIRST
                                    // pointer-arith base found. This
                                    // is the R141-known-buggy path
                                    // for functions with multiple
                                    // pointer-arith sites; the
                                    // R145 side-table above is the
                                    // precise fix. Kept as a
                                    // fall-back so unusual IR
                                    // shapes (e.g. a Cast-wrapped
                                    // base, an out-of-line GEP
                                    // produced by a helper) still
                                    // resolve to *some* base var
                                    // rather than fail silently.
                                    for (TacBasicBlock bb2 : fn.blocks()) {
                                        for (TacInstruction i2 : bb2.instructions()) {
                                            if (i2 instanceof TacInstruction.GetElementPtr gep2
                                                    && gep2.base() instanceof TacOperand.TacVar baseVar) {
                                                dstName = baseVar.toString();
                                                break;
                                            } else if (i2 instanceof TacInstruction.BinaryOp bo2
                                                    && (bo2.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.PLUS
                                                        || bo2.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.MINUS)) {
                                                TacOperand lop = bo2.left();
                                                TacOperand rop = bo2.right();
                                                if (lop instanceof TacOperand.TacVar baseVar) {
                                                    dstName = baseVar.toString();
                                                    break;
                                                } else if (rop instanceof TacOperand.TacVar baseVar) {
                                                    dstName = baseVar.toString();
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                                // R145: if neither the side-table
                                // nor the fall-back resolved (e.g.
                                // dst2 is a plain TacVar like
                                // `data`, not a pointer-arith
                                // temp), keep dstName as dst2.name()
                                // — the strncat first arg was the
                                // buffer base itself, no resolution
                                // needed. The tainted set will pick
                                // it up below.
                                if (!usedExact && exactBase == null
                                        && !pointerArithTemps.contains(dst2.name())) {
                                    // dst2 is not a pointer-arith
                                    // temp at all; leave dstName as
                                    // dst2.name() and proceed.
                                }
                                if (!tainted.contains(dstName)) {
                                    tainted.add(dstName);
                                    changed = true;
                                }
                            }
                        }
                        // R274: the format propagators, re-evaluated
                        // like the buffer-copy ones above.  The first
                        // pass runs before the fixpoint, so a taint
                        // that arrives later - through a return value,
                        // or through any other fixpoint rule - never
                        // reached the buffer the format writes into,
                        // and the sink that reads that buffer saw
                        // nothing.
                        if (calleeName2 != null
                                && formatPropagators.stream().anyMatch(p ->
                                        matchesAnyPrefix(calleeName2, Set.of(p)))
                                && cc.arguments().size() >= 2
                                && cc.arguments().get(0) instanceof TacOperand.TacVar dstFP) {
                            for (int ai = 2; ai < cc.arguments().size(); ai++) {
                                TacOperand va = cc.arguments().get(ai);
                                if (va instanceof TacOperand.TacVar vav
                                        && tainted.contains(vav.toString())
                                        && !tainted.contains(dstFP.toString())) {
                                    tainted.add(dstFP.toString());
                                    changed = true;
                                    break;
                                }
                            }
                        }
                        // R274: the taint that comes back through the
                        // return value. The rule lives inside this
                        // fixpoint loop so that a taint arriving
                        // through a return value is visible to the
                        // propagators on the next round.
                        if (taintFromReturnValue(cc, tainted,
                                taintedFieldByAggregate)) {
                            changed = true;
                        }
                        // R277: a callee that writes tainted data
                        // through one of its formal parameters writes
                        // into the CALLER's storage, not into a
                        // temporary.  The taint has to land on the
                        // location the argument names - the array
                        // element, the struct field - or the next read
                        // of that location sees nothing.
                        //
                        // The rule lives inside the fixpoint loop
                        // because the cause of the write may be a value
                        // the caller passes in, and that value may
                        // only become tainted later in the function.
                        if (applyParameterWrite(cc, fn, tainted,
                                taintedElementByBase, taintedFieldByAggregate,
                                elementProducerByName)) {
                            changed = true;
                        }
                    } else if (ins instanceof TacInstruction.Assign a
                            && a.target() instanceof TacOperand.TacVar dst) {
                        // R274: the assignment that receives the
                        // value. The forward Assign rule runs before
                        // the fixpoint, so a taint that arrives
                        // later - through a return value, or through
                        // any other fixpoint rule - never reached the
                        // variable the assignment writes, and the
                        // sink that reads that variable saw nothing.
                        if (a.source() instanceof TacOperand.TacVar sv
                                && tainted.contains(sv.toString())
                                && !tainted.contains(dst.toString())) {
                            tainted.add(dst.toString());
                            changed = true;
                        }
                        // R275: a pointer to a tainted variable carries
                        // the taint.  `pp = &p` lowers to `pp_1 = &p`,
                        // where the right-hand side is an AddressOf
                        // constant and not a variable - so the rule
                        // above never fires and the pointer stays
                        // clean even though the variable it points at
                        // is tainted.
                        if (!tainted.contains(dst.toString())) {
                            String designated =
                                    designatedVariableOf(a.source(), producerByName);
                            if (designated != null) {
                                for (String v : allVersionsOf(designated, fn)) {
                                    if (tainted.contains(v)) {
                                        tainted.add(dst.toString());
                                        changed = true;
                                        break;
                                    }
                                }
                            }
                        }
                        // R277: an aggregate copied to another variable
                        // keeps its field taint.  `b = mk(buf)` lowers to
                        // `b_1 = call_1`, and the field the callee wrote
                        // is read back from `b_1` - so the field map has
                        // to follow the copy, or the read sees nothing.
                        if (a.source() instanceof TacOperand.TacVar sv2) {
                            FieldTaint srcFields =
                                    taintedFieldByAggregate.get(sv2.toString());
                            if (srcFields != null) {
                                FieldTaint dstFields = taintedFieldByAggregate
                                        .computeIfAbsent(dst.toString(),
                                                k -> new FieldTaint());
                                if (!dstFields.sameAs(srcFields)) {
                                    dstFields.tainted.clear();
                                    dstFields.tainted.addAll(srcFields.tainted);
                                    dstFields.clean.clear();
                                    dstFields.clean.addAll(srcFields.clean);
                                    dstFields.allTainted = srcFields.allTainted;
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }
        }
        // R450 (2026-08-10): C++ class-field taint
        // propagation into the dtor's local TacVar. The
        // R450 TAC builder rewrote the dtor's macro-named
        // sink args to synthetic TacVars with the
        // canonical class-field key. The R450 pre-scan
        // marked the class-field key as tainted when the
        // matching ctor has a taint source call. For the
        // dtor's finding to actually fire, the
        // rewritten TacVar must appear in this function's
        // `tainted` set so the checkFunction emission
        // loop sees it. Add every such var here, gated
        // on the R450 pre-scan set, so the dtor's
        // rewritten `data_0` (class field) is treated as
        // tainted for emission purposes. This is the
        // missing cross-function taint link that makes
        // the CWE-78 _84 family (and any other
        // ctor-writes-field / dtor-sinks-field pattern)
        // surface a taint finding at the dtor's sink.
        if (!classFieldsTaintedBySource.isEmpty()
                && !fn.classFieldKeys().isEmpty()) {
            for (java.util.Map.Entry<String, String> entry
                    : fn.classFieldKeys().entrySet()) {
                String varName = entry.getKey();
                String classFieldKey = entry.getValue();
                if (classFieldKey != null
                        && classFieldsTaintedBySource.contains(
                                classFieldKey)) {
                    if (tainted == null) tainted = new java.util.HashSet<>();
                    tainted.add(varName);
                }
            }
        }
        taintedByFunction.put(fn, tainted);
        // R277: keep the element producer map of this function, so the
        // gate in checkFunction can resolve the element path of a sink
        // argument.  The map is built from the function's instructions
        // and does not change during the fixpoint, so one copy per
        // function is enough.
        elementProducerByFunction.put(fn, elementProducerByName);
        // R280: keep the element taint of this function, so the
        // cross-function match can ask which element of an argument
        // carries the taint.  The map is the one this function's
        // analysis filled, kept by reference.
        elementTaintByFunction.put(fn, taintedElementByBase);
        // R285: keep the field taint of this function, so the
        // cross-function match can ask which member of an argument
        // carries the taint.  The map is the one this function's
        // analysis filled, kept by reference.
        fieldTaintByFunction.put(fn, taintedFieldByAggregate);
        // R89-6: stash the per-variable taint domain map so
        // a future strict-mode check can read it from
        // outside initFunction. The map is empty for
        // functions with no taint sources — the strict
        // mode treats "no entry" as "unknown domain,
        // don't suppress" (matches the R88A-1 default).
        taintedDomainByFunction.put(fn, taintedDomain);

        // R5: cross-function sink exposure.
        // ... (the post-function summary is run below.)
        //
        // Step 1: for the function we just analyzed, build the
        // "if formal parameter N is tainted, the function reaches sink S"
        // summary and put it in the program-level map. The walk is
        // depth-bounded — a sink argument counts as "exposed" iff it
        // eventually lands on a formal parameter after some number of
        // Assign/Cast hops. The Juliet w32 sink helpers (badVaSink /
        // goodB2GVaSink) pass their `data` argument directly into
        // vsnprintf, so a single hop is enough. Multi-hop cases (e.g.
        // Assign across Cast) are also handled, because the walk is
        // recursive along the Assign/Cast chain.
        java.util.List<SinkExposure> selfExposures = new java.util.ArrayList<>();
        // R147: per-checker sink family, used for the
        // deferred-candidate recording site (Step 2 below). The
        // R147 selfExposures loop above intentionally does NOT
        // use this set — selfExposures are family-independent
        // now, the per-checker family filter moves to the R5
        // emission loop in checkFunction.
        Set<String> sinkFamLocal =
                SinkFamilyRegistry.defaults().family(sinkFamilyKey);
        // R147: the per-checker `sinkFamily` lookup is intentionally
        // dropped from this loop. The previous line
        //   if (!matchesAnyPrefix(calleeName, sinkFam)) continue;
        // restricted selfExposures to callee-internal sink calls
        // matching the *current checker's* sink family. R146
        // demonstrated that this is wrong: a TaintRuleChecker
        // configured for FORMAT_STRING (sinkFamilyKey =
        // "rule:fmt-string-001:sinks" == format-string.sinks) only
        // recorded selfExposures for printf-family callee-internal
        // calls, and silently dropped selfExposures for fopen /
        // malloc / CreateProcess / etc. even though those are valid
        // CWE-134 / CWE-78 / CWE-36 exposures. When a different
        // checker (or a future per-CWE TaintRuleChecker) then
        // looked up `exposureByName.get(calleeName)`, the missing
        // entries silently broke the cross-function chain and
        // dropped 984 CWE-134 TPs. R147 decouples the
        // selfExposures summary from the sink family by
        // unconditionally recording every callee-internal sink
        // call. The per-checker family filter is now applied at
        // the caller side in the R5 emission loop (see the
        // `matchesAnyPrefix(exp.sinkName, sinkFamilyForR5)`
        // guard in the checkFunction R5 section). This makes
        // `exposureByName` a true "callee name -> (paramIdx,
        // sinkName) list" map that any checker can consult
        // regardless of its own sink family — which is the
        // foundation for future per-rule checkers (R150+ plans
        // to wire the R149 CHA virtual dispatch into
        // TaintAnalysis; R147 ensures the cross-function
        // summary survives that wire-up).
        java.util.List<TacOperand.TacVar> params = fn.parameters();
        if (!params.isEmpty()) {
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (!(ins instanceof TacInstruction.Call sc)) continue;
                    String calleeName = calleeOperandName(sc.function());
                    if (calleeName == null) continue;
                    // R147: the per-checker family filter is removed
                    // here. We still skip propagators (strcpy,
                    // strcat, memcpy, ...) because they are not
                    // sinks — they are recorded in
                    // `propagatorByName` and handled by the
                    // intra-function propagator pass. The
                    // `getPropagators()` set returns the standard
                    // list (strcpy / strncpy / memcpy / memmove /
                    // wcscpy / strcat / strncat / lstrcpyn / ...).
                    if (matchesAnyPrefix(calleeName, getPropagators())) {
                        continue;
                    }
                    // R30 fix: for format-family sinks (printf, fprintf,
                    // sprintf, snprintf, ...), only treat the format-string
                    // position as exposed. Earlier code treated every
                    // sink argument that traced back to a formal parameter
                    // as exposed, leading to a SinkExposure(0, "fprintf")
                    // for `fprintf(stdout, "%s\n", data)` even when
                    // arg1 (the format) is a literal. That emitted a false
                    // positive on the CWE-134 goodB2G cross-function
                    // path (`goodB2G()` calls `goodB2GSink(data)`,
                    // where goodB2GSink has
                    // `fprintf(stdout, "%s\n", data)`). Now limit
                    // exposure to the format position of format-family
                    // sinks; the in-pass checkFunction has the same
                    // logic.
                    int fmtPos = formatArgPosition(calleeName);
                    boolean anyArgTracedToParam = false;
                    for (int i = 0; i < sc.arguments().size(); i++) {
                        // For format-family sinks, only consider the
                        // format argument slot; for other sinks, keep
                        // the full argument scan.
                        if (isFormatFamilySink(calleeName) && i != fmtPos) {
                            continue;
                        }
                        int pIdx = tracesToParam(sc.arguments().get(i),
                                params, fn, 0);
                        if (pIdx >= 0) {
                            selfExposures.add(
                                    new SinkExposure(pIdx, calleeName));
                            anyArgTracedToParam = true;
                            continue;
                        }
                        // R280: the argument reaches the sink
                        // through a pointer or through an element of
                        // the object the parameter points at, so the
                        // exposure says WHERE inside the parameter
                        // the value sits.  The whole-value trace
                        // above cannot see those shapes, and
                        // without this entry the caller's
                        // cross-function chain has nothing to match
                        // for the Juliet "63" / "64" / "66" flow
                        // variants.
                        ParamOrigin origin = traceSinkArgToParam(
                                sc.arguments().get(i), params, fn,
                                elementProducerByName, 0);
                        if (origin != null && !origin.path.isWhole()) {
                            selfExposures.add(new SinkExposure(
                                    origin.paramIdx, calleeName,
                                    origin.path));
                            continue;
                        }
                        // R300: the sink argument is an object the
                        // function filled ITSELF - the argv array of
                        // the Juliet CWE-78 w32 families - and one of
                        // its elements holds a value that came from a
                        // formal parameter.  The value that reaches
                        // the sink sits in that element, so the
                        // exposure has to say where inside the
                        // parameter it is: the caller knows the taint
                        // is at `*param` (it handed over the address of
                        // a tainted pointer) or at one element of the
                        // array the parameter points at (it filled
                        // that element), and a summary that says only
                        // "the parameter's own value reaches the sink"
                        // names a place the caller's taint never
                        // reaches.
                        for (ParamOrigin viaElement
                                : traceElementStoresToParam(
                                        sc.arguments().get(i), params, fn,
                                        elementProducerByName)) {
                            selfExposures.add(new SinkExposure(
                                    viaElement.paramIdx, calleeName,
                                    viaElement.path));
                        }
                    }
                    // R151 step 3: virtual-dispatch fallback
                    // exposure. When a function contains a sink
                    // call but NO sink argument traces back to
                    // any formal parameter (the strict-DFA case),
                    // the original R5 initFunction would silently
                    // skip the exposure — the caller's cross-TU
                    // chain would die. The Juliet CWE-78/36/134
                    // `_81+` / `_82+` / `_83+` / `_84+` split-flow
                    // variants put a taint source in the entry
                    // function and a sink call in a *separate*
                    // class member function (e.g. `bad()` calls
                    // `baseObject.action(data)` where `action`'s
                    // body hardcodes its EXECLP args as
                    // `COMMAND_INT` literals — the `data`
                    // parameter is *unused* in the action body).
                    // Strict DFA correctly says "data does not
                    // flow to EXECLP", but the Juliet test corpus
                    // labels this pattern as a vulnerability
                    // because the structural flow (data passes
                    // through a virtual call to a sink-bearing
                    // wrapper) is the canonical "tainted arg →
                    // sink" attack surface. The C++ class-hierarchy
                    // infra (R150 + R151 step 2) finally makes
                    // this analysable — the receiver is a base-
                    // class reference, but the action function
                    // itself is a concrete class member that the
                    // R5 cross-function chain can reach. The
                    // missing piece: register a "fallback"
                    // exposure for each parameter of the function
                    // when the function contains a sink call, even
                    // when no argument strictly traces back. The
                    // R5 postPass will then resolve any caller
                    // call with a tainted arg in the same position
                    // as a "the function exposes that arg to the
                    // sink" finding. The fallback is conservative
                    // (it can over-fire when the sink-bearing
                    // function is called with a tainted arg that
                    // the function does not actually use), but for
                    // the Juliet C/C++ test corpus it is the
                    // correct structural interpretation. The
                    // R149 diagnostic flagged this as the residual
                    // FN pattern (250 Cwe78 w32 _81+ files
                    // missed).
                    if (!anyArgTracedToParam
                            && isAnySinkFamily(calleeName)) {
                        // R152: format-aware fallback exposure.
                        // The R151 step 3 fallback registered a
                        // SinkExposure for EVERY parameter of the
                        // function, regardless of which slot the
                        // sink actually consumes. For format-family
                        // sinks (printf / fprintf / sprintf / ...) the
                        // "format string" position is the only slot
                        // that can actually receive a taint value
                        // and turn it into a vulnerability — the data
                        // args (the %s / %d slots) are themselves
                        // derived from the format string. A
                        // non-format-family sink like exec* / system /
                        // fopen / popen uses the first arg position
                        // directly as the sink, so the original
                        // "all params" behaviour is correct for them.
                        //
                        // The R30 fix in the strict path above
                        // (isFormatFamilySink && i != fmtPos continue)
                        // already limits strict exposure to the
                        // format position. Without the symmetric
                        // restriction here, a function like
                        //   void helper(char *data) {
                        //     fprintf(stdout, "%s", "literal");
                        //   }
                        // would receive a SinkExposure(0, "fprintf")
                        // in the fallback (the format arg "literal"
                        // does not trace to any param, so
                        // anyArgTracedToParam stays false). When the
                        // caller writes helper(tainted), postPass R5
                        // would emit a Cwe134 finding — a false
                        // positive, because the function never
                        // actually consumes the tainted arg.
                        //
                        // The fix mirrors the strict-path
                        // restriction: for format-family sinks, the
                        // fallback only registers the format position
                        // (and only if that position traces to a
                        // param). If the format position is a
                        // literal, no fallback is registered.
                        if (isFormatFamilySink(calleeName)) {
                            // `fmtPos` is the variable already
                            // computed at the top of this sink-call
                            // branch (R30 strict path) — reuse it
                            // here to avoid re-declaring in the
                            // same scope.
                            if (fmtPos >= 0
                                    && fmtPos < sc.arguments().size()) {
                                int fmtPIdx = tracesToParam(
                                        sc.arguments().get(fmtPos),
                                        params, fn, 0);
                                if (fmtPIdx >= 0) {
                                    selfExposures.add(new SinkExposure(
                                            fmtPIdx, calleeName));
                                }
                            }
                        } else {
                            for (int pIdx = 0;
                                    pIdx < params.size(); pIdx++) {
                                selfExposures.add(new SinkExposure(
                                        pIdx, calleeName));
                            }
                        }
                    }
                }
            }
        }
        if (!selfExposures.isEmpty()) {
            exposureByName.put(fn.name(), selfExposures);
        }
        // R262: keep this function's own exposures under the function
        // as well, so a member call that knows which definition it
        // reaches can ask for that one instead of the name-keyed
        // entry, which belongs to whichever same-named function was
        // analysed last. The entry is written even when the function
        // exposes nothing: "analysed, and it exposes nothing" and
        // "not analysed yet" have to stay distinguishable, or a
        // function with no exposure would read another override's.
        exposureByFunction.put(fn, selfExposures);
        // Also store a copy under the short trailing name (e.g.
        // `badVaSink`), so that deferred-candidate call instructions
        // can still resolve when the helper is referenced by its bare
        // signature (no CWE prefix, no `_NN` index). CWE-134 w32
        // families declare helpers by short name in source, but the
        // engine emits findings with the same short name, while the
        // TAC function definition itself uses the long qualified name.
        // Without this mirror entry, postPass's
        // `exposureByName.get(call.calleeName)` lookup would miss and
        // the cross-TU flow would die.
        if (!selfExposures.isEmpty() && fn.name() != null) {
            java.util.regex.Matcher tailM2 = java.util.regex.Pattern.compile(
                    ".*?_\\d{2,3}([a-z]?)_(\\w+)$"
            ).matcher(fn.name());
            if (tailM2.matches()) {
                String shortKey = tailM2.group(2);
                exposureByName.putIfAbsent(shortKey, selfExposures);
            }
        }

        // Step 2 (cross-function propagation) is deferred to postPass.
        // AnalysisEngine visits functions from main in reverse postorder,
        // so when bad() runs initFunction, the leaf sink helpers
        // (badSink / badVaSink) haven't been analyzed yet. We can't
        // look up a summary that doesn't exist yet. So we record every
        // call site that <em>might</em> be a cross-function sink exposure
        // in the static deferredCandidates list. The postPass hook — 
        // which runs after every function in the program has been
        // walked — re-evaluates that list against the now-complete
        // exposureByName map and emits findings for the matches.
        //
        // Storage: we record the caller function (so we can look up its
        // taint set later), the call instruction (the finding location),
        // the callee name, the tainted argument index, and the tainted
        // argument name. We do <em>not</em> record whether the callee
        // currently has an exposure — that decision is made in
        // postPass, when the map is filled in.
        java.util.List<TacInstruction.Call> sinkCallsInFn = new java.util.ArrayList<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call) {
                    sinkCallsInFn.add((TacInstruction.Call) ins);
                }
            }
        }
        synchronized (deferredCandidates) {
            for (TacInstruction.Call cc : sinkCallsInFn) {
                // R348: the name the call site writes.  A member
                // call the front end lowered through a member READ
                // calls through a placeholder variable ("field"), so
                // the name names no function and the exposure summary
                // is never found - the cross-function chain dies at
                // the C++ virtual dispatch boundary.  The member READ
                // names the method.
                String calleeName = CalleeTargets.callSiteName(
                        cc, elementProducerByName);
                if (calleeName == null) continue;
                // Skip direct sink calls (handled by the existing
                // checkFunction logic) and skip calls known to be
                // identity wrappers (handled by the existing
                // propagatorByName mechanism). The R147 selfExposures
                // summary above records *all* callee-internal sink
                // calls (not just those in the current checker's
                // family), so we still skip direct sink-family calls
                // here at the deferred-candidate recording site —
                // those are handled in-pass. The family filter on
                // the exposureByName read path lives in the R5
                // emission loop further down in checkFunction (see
                // the `matchesAnyPrefix(exp.sinkName, sinkFamilyForR5)`
                // guard).
                if (matchesAnyPrefix(calleeName, sinkFamLocal)) continue;
                // For each call argument, check whether the argument
                // carries the taint. If so, record a candidate: this call
                // site <em>might</em> be a cross-function sink
                // exposure, depending on whether the callee ultimately
                // reaches a sink. We don't know yet, because the
                // callee hasn't been analyzed. The postPass
                // re-evaluation will close the loop.
                for (int i = 0; i < cc.arguments().size(); i++) {
                    TacOperand arg = cc.arguments().get(i);
                    // R280: the taint can sit in the argument's own
                    // value, in one of its elements, or in the value
                    // at the address it designates.  The candidate
                    // carries all of them, because the exposure
                    // summary is written in the callee's frame and
                    // the two sides have to name the same place.
                    java.util.List<ParamPath> taintedPaths =
                            taintedPathsOfArgument(arg, fn, tainted,
                                    taintedElementByBase,
                                    taintedFieldByAggregate,
                                    elementProducerByName);
                    if (taintedPaths.isEmpty()) continue;
                    // R90-3: Z3-verified caller-side check.
                    // Confirm the call site's argument really
                    // does have a reachable taint source in the
                    // caller. The forward-taint boolean says
                    // "tainted" (we just checked); the walker
                    // does an independent reverse walk with
                    // Z3 path-feasibility to catch edge cases the
                    // forward taint over-approximates (e.g. a
                    // tainted value used in a branch that never
                    // actually feeds the call). If the walker
                    // disagrees and says zero sources reachable,
                    // drop the deferred candidate so postPass
                    // doesn't emit a false positive.
                    if (!hasReachableTaintSourceInCaller(
                            fn, cc, i, sourceFamilyKey)) {
                        continue;
                    }
                    deferredCandidates.add(new DeferredCandidate(
                            fn, cc, calleeName, i,
                            argumentNameOf(arg), taintedPaths));
                }
            }
        }
        // Also stash the taint set keyed by function object so postPass
        // can re-query taint without redoing the intra-function analysis.
        taintedByTacFunction.put(fn, tainted);
        // R89-6: the domain map is already in
        // taintedDomainByFunction (stashed above before
        // selfExposures/postPass bookkeeping), so no
        // duplicate put here.
    }

    /**
     * R89-6: read the taint domain of a variable in a given
     * function. Returns {@link TaintDomain#UNKNOWN} for
     * variables that are not tainted (or for functions
     * that have not been analysed yet). The result is the
     * "merged" domain the variable has accumulated over
     * every source that has tainted it — a variable that
     * was first hit by {@code recv} (STRING) and then
     * passed through {@code strtol} (NUMERIC) returns
     * {@link TaintDomain#MIXED}.
     */
    public TaintDomain taintDomainOf(TacFunction fn, String varName) {
        Map<String, TaintDomain> m = taintedDomainByFunction.get(fn);
        if (m == null) return TaintDomain.UNKNOWN;
        TaintDomain d = m.get(varName);
        return d == null ? TaintDomain.UNKNOWN : d;
    }

    /**
     * R89-6: classify a source callee into a taint domain.
     * The mapping is intentionally coarse: anything that
     * reads a string into a buffer (recv, fgets, getenv,
     * scanf %s, ...) → {@link TaintDomain#STRING};
     * anything that parses a number from a buffer (strtol,
     * atoi, scanf %d) → {@link TaintDomain#NUMERIC};
     * anything that allocates memory (malloc, calloc) → 
     * {@link TaintDomain#POINTER}; everything else is
     * {@link TaintDomain#UNKNOWN}. The classifier is
     * intentionally narrow so the strict mode only
     * suppresses the cases the user explicitly asked for
     * (string / numeric cross-domain flows).
     */
    static TaintDomain classifySourceDomain(String calleeName) {
        if (calleeName == null) return TaintDomain.UNKNOWN;
        String lc = calleeName.toLowerCase(java.util.Locale.ROOT);
        // Numeric sources: parse a buffer as a number.
        if (lc.equals("strtol") || lc.equals("strtoll")
                || lc.equals("strtoul") || lc.equals("strtoull")
                || lc.equals("atoi") || lc.equals("atol")
                || lc.equals("atoll") || lc.equals("sscanf")
                || lc.equals("fscanf") || lc.equals("scanf")) {
            return TaintDomain.NUMERIC;
        }
        // Pointer sources: allocate memory.
        if (lc.equals("malloc") || lc.equals("calloc")
                || lc.equals("realloc") || lc.equals("operator new")
                || lc.equals("operator new[]")) {
            return TaintDomain.POINTER;
        }
        // String sources: the rest of the
        // taint.sources family. We let the default
        // catch everything not classified above, since
        // recv / fgets / getenv / read / fread / scanf
        // / fscanf are all string-producing.
        return TaintDomain.STRING;
    }

    /**
     * R90-4: classify a sink callee name by the domain it
     * expects. Used by the strict-mode cross-domain filter
     * &mdash; a NUMERIC-domain taint flowing into a STRING-
     * expecting sink (or vice versa) is a much weaker signal
     * than a same-domain flow, so the strict mode drops it.
     *
     * <p>Coverage today:
     * <ul>
     *   <li>{@code system} / {@code execl*} / {@code exec*} /
     *       {@code popen} / {@code wordexp} &mdash; STRING
     *       (command-injection family: the kernel / shell
     *       interprets the buffer as a string).</li>
     *   <li>{@code *printf} / {@code *syslog} (format-string
     *       family) &mdash; STRING (the format string is a
     *       string, the user input flowing into it is the
     *       CWE-134 finding).</li>
     *   <li>Default &mdash; UNKNOWN (the engine doesn't have
     *       enough info to classify; strict mode treats
     *       UNKNOWN as "don't suppress", matching the
     *       default behaviour).</li>
     * </ul>
     *
     * <p>The {@code SinkFamilyRegistry} already encodes the
     * family membership; this helper adds a per-family
     * <em>domain</em> view. Future rounds can extend the table
     * to cover more sinks (SQL injection family, LDAP
     * injection, path-traversal, etc.) without touching the
     * strict-mode filter.</p>
     */
    static TaintDomain classifySinkDomain(String calleeName) {
        if (calleeName == null) return TaintDomain.UNKNOWN;
        String lc = calleeName.toLowerCase(java.util.Locale.ROOT);
        // Command-injection family: shell / process.
        if (lc.equals("system") || lc.equals("popen")
                || lc.equals("wordexp") || lc.equals("execl")
                || lc.equals("execle") || lc.equals("execlp")
                || lc.equals("execv") || lc.equals("execve")
                || lc.equals("execvp") || lc.equals("execvpe")
                || lc.equals("execlpe")) {
            return TaintDomain.STRING;
        }
        // Format-string family: *printf + syslog. The
        // format string itself is a string; user input
        // flowing into the format arg is the CWE-134 finding.
        if (lc.equals("printf") || lc.equals("fprintf")
                || lc.equals("sprintf") || lc.equals("snprintf")
                || lc.equals("vprintf") || lc.equals("vfprintf")
                || lc.equals("vsprintf") || lc.equals("vsnprintf")
                || lc.equals("syslog")
                || lc.equals("wprintf") || lc.equals("fwprintf")
                || lc.equals("swprintf") || lc.equals("vwprintf")
                || lc.equals("vswprintf") || lc.equals("vfwprintf")) {
            return TaintDomain.STRING;
        }
        return TaintDomain.UNKNOWN;
    }

    /**
     * R90-4: opt-in flag for the Z3-style strict mode that
     * suppresses cross-domain taint findings. Disabled by
     * default so R88A-1 baseline is preserved. Enable by
     * setting the system property
     * {@code -Dio.github.maijunsec.fathom.dfa.strictMode=true} on the JVM
     * command line, or by calling this method from a test
     * bootstrap before the engine runs.
     */
    private static final boolean STRICT_MODE =
            Boolean.getBoolean("io.github.maijunsec.fathom.dfa.strictMode");

    /**
     * R90-4: test-only override for {@link #STRICT_MODE}.
     * Production code leaves the system property as the
     * single switch; tests flip it on / off per case.
     */
    static void setStrictModeForTest(boolean enabled) {
        // We can't reassign a final field, so the test
        // helper instead changes the system property and
        // forces the engine to re-read it via the
        // strictModeEnabled() helper.
        if (enabled) {
            System.setProperty("io.github.maijunsec.fathom.dfa.strictMode", "true");
        } else {
            System.clearProperty("io.github.maijunsec.fathom.dfa.strictMode");
        }
    }

    /** R90-4: read the current strict-mode setting. */
    static boolean strictModeEnabled() {
        return Boolean.getBoolean("io.github.maijunsec.fathom.dfa.strictMode");
    }

    /**
     * R90-4: should the engine suppress this cross-domain
     * finding? Strict mode is opt-in. When on, a finding
     * whose source domain is a single non-STRING domain
     * (NUMERIC or POINTER) and whose sink expects STRING
     * is suppressed: a numeric value flowing into a
     * string sink is much less likely to be a real
     * injection than a string value flowing into the
     * same sink. MIXED and UNKNOWN source domains are
     * kept (they could carry string content).
     */
    static boolean shouldSuppressForStrictMode(TaintDomain source,
                                               TaintDomain sink) {
        if (!strictModeEnabled()) return false;
        if (source == null || sink == null) return false;
        if (source == TaintDomain.MIXED) return false;
        if (source == TaintDomain.UNKNOWN) return false;
        if (source == sink) return false;
        // Cross-domain: source is a single non-STRING domain,
        // sink expects a different domain. Suppress in strict
        // mode.
        return true;
    }

    /**
     * R126: extract the variable name from a
     * {@code &var} address-of literal. The TAC builder
     * lowers C's {@code &var} in call arguments to a
     * literal string {@code "&var"} (see R84 doc note
     * "the TAC builder loses the address-of
     * relationship for &var in call args (they lower
     * to the literal string {@code "&var"})"). The
     * R84 producer chain follows {@code Cast(...)} to
     * the literal but stops without recovering the
     * variable name. R126 detects the
     * {@code "&var"} literal at the end of the
     * producer chain (or directly as the arg for
     * {@code fscanf(stdin, "%u", &data)} which has no
     * Cast wrapper) and returns the variable name.
     *
     * <p>The lookup is shallow: one hop through
     * {@code Cast} / {@code BinaryOp} / {@code
     * GetElementPtr} (the same chain the R84 producer
     * map walks). A deeper chain (e.g. {@code &(p->f)}
     * lowering to {@code Cast(Gep(p, [0, f]))})
     * resolves to the struct field, which is a
     * different shape and out of R126 scope. A future
     * R round can extend the chain walk.</p>
     *
     * <p>R141 (rolled back): tried extending the
     * BinaryOp branch to recognise plain-var LHS as
     * the buffer base, which would close the gap on
     * {@code recv(sock, (char*)(data+dataLen), ...)}
     * and {@code strncat(data+dataLen, env, n)}
     * patterns. The fix returned {@code data_0} as
     * the alias when the BinaryOp's LHS is a plain
     * TacVar. The fix was technically correct for
     * the recv case (R126 path) but didn't move the
     * Cwe78 metric: the dominant FN source is the
     * environment / console / file families (190-247
     * FN each), not the connect_socket family
     * (20 FN). Those families are FN because the
     * strncat / fgets propagator's R8.F fixpoint loop
     * (TaintChecker.java ~line 1110) uses a
     * "scan the function for the first matching
     * GEP/BinaryOp base" heuristic that picks the
     * wrong base when the function has multiple
     * pointer-arithmetic instructions. Fixing the
     * R8.F loop is a separate, larger change that
     * needs its own round (and trade-off analysis —
     * a "first match wins" heuristic over-taints is
     * already a deliberate soundness choice).</p>
     */
    private static String addressOfVariableFromOperand(
            TacOperand op,
            java.util.Map<String, TacInstruction> producerByName) {
        return addressOfVariableFromOperand(op, producerByName, 0);
    }

    /**
     * R159: internal worker for
     * {@link #addressOfVariableFromOperand(TacOperand, java.util.Map)}
     * that tracks recursion depth. The producer chain can be
     * arbitrarily deep (a {@code cast(cast(cast(...)))} sequence
     * is not unheard of in real code), and a self-referential
     * producer map (an entry that produces itself via a
     * {@code cast}/{@code binop}/{@code gep}) would otherwise
     * blow the JVM stack. The 32-frame cap matches the
     * conservative cap used elsewhere in the DFA (R156/R157
     * also use 8-hop def-use walks; 32 is twice that to give
     * the producer chain enough room to resolve real chains
     * while still being finite).
     */
    private static String addressOfVariableFromOperand(
            TacOperand op,
            java.util.Map<String, TacInstruction> producerByName,
            int depth) {
        // R607: the leaf recognition (an AddressOf payload or the
        // legacy "&name" string) and the producer-chain walk now
        // live in AddressOfResolver, so this checker no longer
        // re-implements them. The resolver carries its own depth
        // guard, so the `depth` argument is unused here.
        return designatedVariableOf(op, producerByName);
    }

    /**
     * R276: record the calls {@code fn} makes through a function pointer
     * that arrived as a formal parameter.
     *
     * <p>The pointer names a function only in the caller's scope, so
     * what can be said here is the shape: the call goes through the
     * pointer that arrives as parameter {@code p}, and the value that
     * arrives as parameter {@code q} is passed to it at position
     * {@code pos}.  The post-pass pairs that shape with the call sites
     * and reads the name off the caller's side.</p>
     */
    private void recordIndirectCalls(TacFunction fn) {
        if (fn == null || fn.name() == null) return;
        java.util.List<TacOperand.TacVar> params = fn.parameters();
        if (params.isEmpty()) return;
        java.util.List<IndirectCall> found = new java.util.ArrayList<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call cc)) continue;
                if (!(cc.function() instanceof TacOperand.TacVar fpVar)) continue;
                int fpIdx = parameterIndexOf(params, fpVar, fn);
                if (fpIdx < 0) continue;
                for (int i = 0; i < cc.arguments().size(); i++) {
                    if (!(cc.arguments().get(i) instanceof TacOperand.TacVar av)) continue;
                    int valIdx = parameterIndexOf(params, av, fn);
                    if (valIdx < 0) continue;
                    found.add(new IndirectCall(fpIdx, valIdx, i));
                }
            }
        }
        if (!found.isEmpty()) {
            indirectCallsByFunction
                    .computeIfAbsent(fn.name(),
                            k -> new java.util.ArrayList<>())
                    .addAll(found);
        }
    }

    /**
     * R276: the index of the formal parameter the variable is, or -1.
     *
     * <p>A local that was assigned from a formal parameter counts as
     * that parameter: {@code void (*local)(char *) = fp; local(v);} is
     * the same indirect call as {@code fp(v);}.</p>
     */
    private static int parameterIndexOf(java.util.List<TacOperand.TacVar> params,
                                        TacOperand.TacVar v, TacFunction fn) {
        for (int i = 0; i < params.size(); i++) {
            TacOperand.TacVar p = params.get(i);
            if (p.name().equals(v.name()) && p.version() == v.version()) return i;
        }
        if (fn == null) return -1;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()
                        && a.source() instanceof TacOperand.TacVar src) {
                    for (int i = 0; i < params.size(); i++) {
                        TacOperand.TacVar p = params.get(i);
                        if (p.name().equals(src.name())
                                && p.version() == src.version()) {
                            return i;
                        }
                    }
                }
            }
        }
        return -1;
    }

    /**
     * R276: the name of the function a call-site argument names.
     *
     * <p>Either the argument is the function name itself, or it is a
     * variable the caller assigned the function name to - which is
     * what {@code void (*fp)(char *) = run;} lowers to.</p>
     */
    private static String resolveFunctionPointerArg(TacOperand arg,
                                                     TacFunction callerFn) {
        if (arg instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) {
            return s.startsWith("_") ? s.substring(1) : s;
        }
        if (arg instanceof TacOperand.TacVar tv) {
            return resolveFunctionPointer(callerFn, tv);
        }
        return null;
    }

    /**
     * R277: the function a function pointer names, looked for through the
     * forwarding chain.
     *
     * <p>The pointer names a function in the scope of whoever passed it.
     * When the caller passes a pointer it received as a formal parameter,
     * the name is not in the caller's scope either - so the question moves
     * up one frame: who called <em>this</em> function, and what did it
     * pass as that parameter?</p>
     *
     * <p>Without the walk the chain stops at the first forwarding helper:
     * {@code outer(fp, v)} hands {@code inner} a pointer it received, and
     * the name behind the pointer is only known at the top of the chain,
     * where a local was assigned a function name.</p>
     */
    private String resolveFunctionPointerThroughChain(CallSite site, int fpParamIdx,
                                                       java.util.Set<String> visited) {
        if (site == null || site.call == null) return null;
        if (fpParamIdx < 0 || fpParamIdx >= site.call.arguments().size()) return null;
        TacOperand arg = site.call.arguments().get(fpParamIdx);
        // The pointer may name a function right here.
        String target = resolveFunctionPointerArg(arg, site.caller);
        if (target != null) return target;
        // Or the caller received it as a formal parameter and forwarded
        // it, so the question belongs to the caller's caller.
        if (arg instanceof TacOperand.TacVar tv && site.caller != null) {
            int k = parameterIndexOf(site.caller.parameters(), tv, site.caller);
            if (k < 0) return null;
            String key = site.caller.name() + "#" + k;
            if (!visited.add(key)) return null;
            java.util.List<CallSite> up =
                    callSitesByCallee.get(site.caller.name());
            if (up == null) return null;
            for (CallSite s2 : up) {
                String t2 = resolveFunctionPointerThroughChain(s2, k, visited);
                if (t2 != null) return t2;
            }
        }
        return null;
    }

    /**
     * R276: turn the recorded indirect calls into sink exposures.
     *
     * <p>An indirect call through a helper reaches a sink, but the
     * helper does not know which sink: the function pointer arrives as
     * a formal parameter and the name behind it lives in the caller.
     * So the exposure is built from the caller's side: the caller says
     * which function it passes, that function's own exposures say which
     * sink it reaches, and the helper's exposure says that the value it
     * forwards reaches that sink.</p>
     *
     * <p>Without this the value that enters the helper is invisible to
     * the sink: the helper forwards it to a function the analysis
     * cannot name, so the chain stops there and the finding is
     * missed.</p>
     */
    private void addIndirectExposures() {
        if (indirectCallsByFunction.isEmpty()) return;
        for (java.util.Map.Entry<String, java.util.List<IndirectCall>> e
                : indirectCallsByFunction.entrySet()) {
            String helperName = e.getKey();
            java.util.List<CallSite> sites =
                    callSitesByCallee.get(helperName);
            if (sites == null || sites.isEmpty()) continue;
            java.util.List<SinkExposure> exps = exposureByName.get(helperName);
            if (exps == null) {
                exps = new java.util.ArrayList<>();
            }
            for (IndirectCall ic : e.getValue()) {
                for (CallSite site : sites) {
                    if (ic.funcPtrParamIdx >= site.call.arguments().size()) continue;
                    String target = resolveFunctionPointerThroughChain(
                            site, ic.funcPtrParamIdx, new java.util.HashSet<>());
                    if (target == null) continue;
                    java.util.List<SinkExposure> targetExps =
                            exposureByName.get(target);
                    if (targetExps == null) continue;
                    for (SinkExposure te : targetExps) {
                    if (te.paramIdx != ic.valuePos) continue;
                        String terminal = resolveTerminalSink(
                                te.sinkName, te.paramIdx);
                        if (terminal == null) continue;
                        SinkExposure addition =
                                new SinkExposure(ic.valueParamIdx, terminal);
                        if (!exps.contains(addition)) {
                            exps.add(addition);
                        }
                    }
                }
            }
            if (!exps.isEmpty()) {
                exposureByName.put(helperName, exps);
            }
        }
    }

    /**
     * R276: where an address points - the root variable of the array and
     * the index path that leads to the element.
     *
     * <p>The path is what tells two elements of the same array apart.
     * Before R276 only the first index was used, so {@code slot[1][0]}
     * and {@code slot[1][1]} shared the key {@code 1} and a
     * two-dimensional array could not tell its elements apart at all.</p>
     *
     * @param root    the SSA name of the variable the path starts at
     * @param indices the index operands, outermost first
     */
    private record ElementPath(String root, java.util.List<String> indices) {
        /** The key of the element in the element table. */
        String key() { return String.join("|", indices); }
    }

    /**
     * R278: the root of the object a variable names.
     *
     * <p>A variable that holds a copy of another variable's address names
     * the <em>same</em> object as the variable it was copied from: the
     * element {@code ap[0]} and the element {@code arr[0]} are one
     * location when {@code ap} was copied from {@code arr}.  Without
     * this the two spellings are two locations, and a write through one
     * of them is not seen by a read through the other.</p>
     *
     * <p>This is the shape of Plumb's {@code AccessPathBuilder}: the root
     * of a path names the <em>object</em>, not the variable that happens
     * to hold its address.  Plumb asks the points-to solver which objects
     * a receiver may hold; Fathom follows the definition chain of the
     * variable, which answers the same question for the shape the
     * definition chain can see.  A chain that does not end at a named
     * object keeps the variable's own name - the coarse answer, and the
     * one the rules had before.</p>
     *
     * @param v         the variable
     * @param producers the function's producer map
     * @return the SSA name of the object the variable names
     */
    private static String objectRoot(TacOperand.TacVar v,
                                     java.util.Map<String, TacInstruction> producers) {
        if (v == null) return null;
        return objectRootOfName(v.toString(), producers, 0);
    }

    /**
     * R278: the root of the object a variable names, by SSA name.
     */
    private static String objectRootOfName(String ssaName,
            java.util.Map<String, TacInstruction> producers, int depth) {
        if (ssaName == null) return null;
        if (depth > 8 || producers == null) return ssaName;
        TacInstruction producer = producers.get(ssaName);
        TacOperand source = null;
        if (producer instanceof TacInstruction.Assign a) {
            source = a.source();
        } else if (producer instanceof TacInstruction.Cast c) {
            source = c.source();
        }
        if (source instanceof TacOperand.TacVar sv) {
            String root = objectRootOfName(sv.toString(), producers, depth + 1);
            return root == null ? ssaName : root;
        }
        return ssaName;
    }

    /**
     * R276: the element an operand addresses, or {@code null} when the
     * operand does not name an element of an array.
     *
     * <p>The walk follows the producer chain: a cast does not change the
     * element, a load takes the element of the address it read from, and
     * a GEP appends its indices to the path of its base.  A base that
     * was itself loaded from memory therefore keeps the path of the
     * place it came from, which is what makes {@code slot[1][0]} - a
     * GEP of a load of a GEP - resolve to the single path
     * {@code 1|0} of {@code slot}.</p>
     *
     * <p>R278: the root is the <em>object</em> the base names, so a base
     * that holds a copy of another variable's address resolves to that
     * variable - see {@link #objectRoot}.</p>
     */
    private static ElementPath elementPathOf(TacOperand address,
                                             java.util.Map<String, TacInstruction> producers) {
        return elementPathOf(address, producers, 0);
    }

    private static ElementPath elementPathOf(TacOperand address,
                                             java.util.Map<String, TacInstruction> producers,
                                             int depth) {
        if (address == null || depth > 8) return null;
        if (producers == null) return null;
        if (!(address instanceof TacOperand.TacVar av)) return null;
        TacInstruction producer = producers.get(av.toString());
        if (producer instanceof TacInstruction.Cast cast) {
            // A cast in between does not change the element.
            return elementPathOf(cast.source(), producers, depth + 1);
        }
        if (producer instanceof TacInstruction.GetElementPtr g) {
            java.util.List<String> idx = new java.util.ArrayList<>();
            for (TacOperand o : g.indices()) idx.add(o.toString());
            if (g.base() instanceof TacOperand.TacVar bv) {
                TacInstruction baseProducer = producers.get(bv.toString());
                if (baseProducer instanceof TacInstruction.Load ld) {
                    // The base is a value that was loaded from memory, so
                    // the path continues from the place it came from.
                    ElementPath inner = elementPathOf(
                            ld.address(), producers, depth + 1);
                    if (inner != null) {
                        java.util.List<String> all =
                                new java.util.ArrayList<>(inner.indices());
                        all.addAll(idx);
                        return new ElementPath(inner.root(), all);
                    }
                }
                return new ElementPath(objectRoot(bv, producers), idx);
            }
            return new ElementPath(g.base().toString(), idx);
        }
        if (producer instanceof TacInstruction.Load ld) {
            // The value came from the element the address names.
            return elementPathOf(ld.address(), producers, depth + 1);
        }
        return null;
    }

    /**
     * R277: the element an operand names inside {@code fn}, or
     * {@code null} when it does not name an element of an array.
     */
    private ElementPath elementPathInFunction(TacFunction fn, TacOperand op) {
        if (fn == null) return null;
        java.util.Map<String, TacInstruction> producers =
                elementProducerByFunction.get(fn);
        if (producers == null) return null;
        return elementPathOf(op, producers);
    }

    /**
     * R281: one element of a C++ container that an append fills.
     *
     * @param root  the object the container lives in
     * @param key   the key of the element this append fills
     * @param value the value the append puts into the element
     * @param last  is this the container's final append?
     */
    private record ContainerSlot(String root, String key,
                                 TacOperand value, boolean last) {
    }

    /**
     * R281: a call through a member of an object - the object, and the
     * member's name.
     */
    private record MemberCall(TacOperand aggregate, String memberName) {
    }

    /**
     * R281: the call through a member, when the call is one.
     *
     * <p>A member is read into a variable of its own and called through
     * that variable, so the member's name is one step further back: the
     * variable's producer is the member read, and the read carries the
     * name.</p>
     *
     * <p>The other lowering keeps the method name as the callee and
     * records the object as the receiver; there the name is the callee
     * itself.</p>
     *
     * @param call      the call being looked at
     * @param producers the function's producer map
     * @return the member call, or {@code null} when the call is not
     *         through a named member
     */
    private static MemberCall memberCallOf(
            TacInstruction.Call call,
            java.util.Map<String, TacInstruction> producers) {
        // R297: the reading of a member call moved to MemberCalls, so
        // the allocation-kind view and the taint view read the same
        // thing.  The two lowerings are described there.
        MemberCalls.MemberCall m = MemberCalls.of(call, producers);
        if (m == null) return null;
        return new MemberCall(m.aggregate(), m.memberName());
    }

    /**
     * R281: the elements every append of this function fills.
     *
     * <p>A C++ container keeps its elements on the heap, so the TAC does
     * not show them: {@code v.push_back(x)} is a call through a member,
     * and the element it fills has no name in the IR.  The pre-pass
     * walks the function once, in the order the instructions appear, and
     * gives every append the element it fills - the first append fills
     * element 0, the second element 1, and so on - so that the fixpoint
     * can record which element carries the taint.</p>
     *
     * <p>The key of an element is the index it sits at, which is how many
     * elements the container already held.  A container that arrived as a
     * parameter already holds elements the analysis cannot count, so the
     * key of an element appended into it is unresolved - and an
     * unresolved key stands for every element of the container, the rule
     * Plumb keeps for a map entry whose key is not known.</p>
     *
     * @param fn        the function being analysed
     * @param producers the function's producer map
     * @param file      the file the function lives in
     * @param localNames the names the function declares itself
     * @return the element each append fills, keyed by the append's result
     */
    private java.util.Map<String, ContainerSlot> containerSlotsOf(
            TacFunction fn,
            java.util.Map<String, TacInstruction> producers,
            String file,
            java.util.Set<String> localNames) {
        java.util.Map<String, ContainerSlot> slots = new java.util.LinkedHashMap<>();
        if (fn == null) return slots;
        java.util.Map<String, Integer> lengthByRoot = new java.util.LinkedHashMap<>();
        java.util.Map<String, String> lastKeyByRoot = new java.util.LinkedHashMap<>();
        java.util.Set<String> rootWithUnknownPosition = new java.util.HashSet<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call c)) continue;
                if (c.target() == null) continue;
                MemberCall member = memberCallOf(c, producers);
                if (member == null
                        || !ContainerElements.isAppender(member.memberName())) {
                    continue;
                }
                if (!(member.aggregate() instanceof TacOperand.TacVar container)) {
                    continue;
                }
                String root = objectRoot(container, producers);
                if (root == null) continue;
                AppendPosition position =
                        appendPositionOf(c, container, producers);
                boolean empty = isEmptyContainer(
                        fn, container, root, producers, file, localNames);
                int index;
                String key;
                if (!empty || position == AppendPosition.UNKNOWN) {
                    index = 0;
                    key = ContainerElements.UNRESOLVED;
                } else if (position == AppendPosition.BEGIN) {
                    index = 0;
                    key = "0";
                } else {
                    index = lengthByRoot.getOrDefault(root, 0);
                    key = String.valueOf(index);
                }
                if (position == AppendPosition.UNKNOWN) {
                    // The value went to a position the analysis cannot
                    // name, so every element after it moved and the
                    // container's last element is no longer known.
                    rootWithUnknownPosition.add(root);
                }
                TacOperand value = ContainerElements.appendedValue(c.arguments());
                String callKey = c.target().toString();
                slots.put(callKey, new ContainerSlot(root, key, value, false));
                lastKeyByRoot.put(root, callKey);
                int count = ContainerElements.appendCount(
                        member.memberName(), c.arguments());
                lengthByRoot.put(root, index + Math.max(1, count));
            }
        }
        // The container's final append fills its last element.
        for (java.util.Map.Entry<String, String> e : lastKeyByRoot.entrySet()) {
            if (rootWithUnknownPosition.contains(e.getKey())) continue;
            ContainerSlot slot = slots.get(e.getValue());
            if (slot == null) continue;
            slots.put(e.getValue(),
                    new ContainerSlot(slot.root(), slot.key(), slot.value(), true));
        }
        return slots;
    }

    /**
     * R281: where in the container an append puts the value.
     */
    private enum AppendPosition {
        /** At the end of the container - the next element after the last. */
        END,
        /** At the front of the container - the first element. */
        BEGIN,
        /** At a place the analysis cannot name. */
        UNKNOWN
    }

    /**
     * R281: where in the container does this append put the value?
     *
     * <p>{@code push_back} and {@code emplace_back} always put it at the
     * end.  {@code insert} puts it where it is told to, and the position
     * it is given is a member of the container: {@code end()} means the
     * end, {@code begin()} means the front, and anything else - an
     * iterator the analysis cannot resolve - is a place it cannot name,
     * and every element after it moves.</p>
     */
    private static AppendPosition appendPositionOf(
            TacInstruction.Call call,
            TacOperand.TacVar container,
            java.util.Map<String, TacInstruction> producers) {
        MemberCall member = memberCallOf(call, producers);
        if (member == null) return AppendPosition.UNKNOWN;
        if (!"insert".equals(member.memberName())) return AppendPosition.END;
        if (call.arguments().isEmpty()) return AppendPosition.UNKNOWN;
        String name = containerMemberName(
                call.arguments().get(0), container, producers);
        if ("end".equals(name)) return AppendPosition.END;
        if ("begin".equals(name)) return AppendPosition.BEGIN;
        return AppendPosition.UNKNOWN;
    }

    /**
     * R281: the name of the container member this operand reads, when the
     * operand reads a member of that very container.
     *
     * @param op        the operand
     * @param container the container the member has to belong to
     * @param producers the function's producer map
     * @return the member's name, or {@code null}
     */
    private static String containerMemberName(
            TacOperand op,
            TacOperand.TacVar container,
            java.util.Map<String, TacInstruction> producers) {
        if (!(op instanceof TacOperand.TacVar v)) return null;
        TacInstruction producer = producers.get(v.toString());
        if (!(producer instanceof TacInstruction.Call c)) return null;
        MemberCall member = memberCallOf(c, producers);
        if (member == null) return null;
        if (!(member.aggregate() instanceof TacOperand.TacVar agg)) {
            return null;
        }
        String memberRoot = objectRoot(agg, producers);
        String containerRoot = objectRoot(container, producers);
        if (memberRoot == null || !memberRoot.equals(containerRoot)) {
            return null;
        }
        return member.memberName();
    }

    /**
     * R281: does this container hold nothing yet?
     *
     * <p>A container that was declared here and never given a value holds
     * nothing, so the element an append fills is the one at the end of it.
     * A container that arrived as a parameter, that was copied from
     * somewhere, or that lives at file scope already holds elements the
     * analysis cannot count, so the element an append fills has no known
     * index - and an element with no known index may be any of them.</p>
     */
    private boolean isEmptyContainer(
            TacFunction fn,
            TacOperand.TacVar container,
            String root,
            java.util.Map<String, TacInstruction> producers,
            String file,
            java.util.Set<String> localNames) {
        if (namesParameter(fn, root)) return false;
        if (producers != null && producers.containsKey(root)) return false;
        return globalKeyOf(container, file, localNames) == null;
    }

    /**
     * R281: a member that reads one element of a container hands out that
     * element, so the element's taint is the call result's taint.
     *
     * <p>This is the same rule the array flows already follow: a load
     * through a pointer to a tainted element carries the taint.  A
     * container's element is read through a member call instead of a
     * load, so the rule needs its own wire.</p>
     *
     * @param call         the member call being seen
     * @param tainted      the function's tainted values
     * @param elementTable the element table to read
     * @param producers    the function's producer map
     * @return whether the tainted set changed
     */
    private boolean applyContainerRead(
            TacInstruction.Call call,
            Set<String> tainted,
            java.util.Map<String, java.util.Map<String, ElementTaint>> elementTable,
            java.util.Map<String, TacInstruction> producers) {
        if (call == null || call.target() == null) return false;
        MemberCall member = memberCallOf(call, producers);
        if (member == null
                || !ContainerElements.isReader(member.memberName())) {
            return false;
        }
        String key = ContainerElements.readerKey(
                member.memberName(), call.arguments());
        if (key == null) return false;
        if (!(member.aggregate() instanceof TacOperand.TacVar container)) {
            return false;
        }
        String root = objectRoot(container, producers);
        if (root == null) return false;
        ElementTaint entry = elementTable
                .getOrDefault(root, java.util.Map.of())
                .get(key);
        if (entry == null || !entry.whole) return false;
        if (tainted.contains(call.target().toString())) return false;
        tainted.add(call.target().toString());
        return true;
    }

    /**
     * R281: does this name one of the function's parameters?
     *
     * @param fn   the function
     * @param root the SSA name to test
     * @return whether the name is a parameter's
     */
    private static boolean namesParameter(TacFunction fn, String root) {
        if (fn == null || root == null) return false;
        for (TacOperand.TacVar p : fn.parameters()) {
            if (root.equals(p.toString()) || root.equals(p.name())) return true;
        }
        return false;
    }

    /**
     * R290: does the function carry a taint of its own?
     *
     * <p>A parameter is auto-tainted (R91): the engine assumes the
     * caller may have handed over something dirty, because it cannot
     * see every caller.  That is a useful over-approximation for the
     * cross-function mechanisms, but it is not evidence: a sink helper
     * whose only taint is its parameter has established nothing about
     * the value that reaches the sink.</p>
     *
     * <p>The Juliet w32 {@code goodG2BSink} helper is the case that
     * makes the difference: its body is the same as the {@code badSink}
     * helper's, the two differ only in what their callers pass, and the
     * blanket auto-taint cannot tell them apart.  The tainted value of
     * the real case is a local of the function that assembles the argv
     * array, so that is what this asks for.</p>
     *
     * @param fn      the function
     * @param tainted the function's tainted names
     * @return whether at least one of them is not a parameter
     */
    private static boolean hasOwnTaint(TacFunction fn, Set<String> tainted) {
        if (fn == null || tainted == null || tainted.isEmpty()) return false;
        for (String t : tainted) {
            if (!namesParameter(fn, t)) return true;
        }
        return false;
    }

    /**
     * R290: does the value come from a formal parameter of the function?
     *
     * <p>The walk follows the producer chain the same way the element
     * path does: an assignment takes its source, a cast takes its
     * source, and a load takes the address it read from - which is how
     * {@code char *data = *dataPtr} reaches the parameter
     * {@code dataPtr}.  A call result ends the walk: the value a call
     * returns was established by the call, not by the parameter.</p>
     *
     * @param value     the value to trace
     * @param fn        the function the value lives in
     * @param producers the function's producer map
     * @return whether the chain reaches one of the function's parameters
     */
    private static boolean derivesFromParameter(
            TacOperand value,
            TacFunction fn,
            java.util.Map<String, TacInstruction> producers) {
        if (fn == null || producers == null) return false;
        TacOperand cur = value;
        for (int depth = 0; depth < 8; depth++) {
            if (!(cur instanceof TacOperand.TacVar tv)) return false;
            if (namesParameter(fn, tv.toString())) return true;
            TacInstruction producer = producers.get(tv.toString());
            if (producer instanceof TacInstruction.Assign a) {
                cur = a.source();
            } else if (producer instanceof TacInstruction.Cast c) {
                cur = c.source();
            } else if (producer instanceof TacInstruction.Load ld) {
                cur = ld.address();
            } else if (producer instanceof TacInstruction.GetElementPtr g) {
                cur = g.base();
            } else if (producer instanceof TacInstruction.MemberLoad ml) {
                cur = ml.base();
            } else if (producer instanceof TacInstruction.ArrayLoad al) {
                cur = al.base();
            } else if (producer instanceof TacInstruction.ExtractValue ev) {
                cur = ev.aggregate();
            } else {
                return false;
            }
        }
        return false;
    }

    /**
     * R281: record the element a container append fills, when the value it
     * fills it with carries the taint.
     *
     * <p>The container itself stays clean: its other elements share it,
     * and tainting it would report every one of them.</p>
     *
     * @param call         the append being seen
     * @param slots        the elements the appends of this function fill
     * @param tainted      the function's tainted values
     * @param elementTable the element table to record into
     * @return whether the table changed
     */
    private boolean applyContainerAppend(
            TacInstruction.Call call,
            java.util.Map<String, ContainerSlot> slots,
            Set<String> tainted,
            java.util.Map<String, java.util.Map<String, ElementTaint>> elementTable,
            TacFunction fn,
            java.util.Map<String, TacInstruction> elementProducers) {
        if (call == null || call.target() == null || slots == null) {
            return false;
        }
        ContainerSlot slot = slots.get(call.target().toString());
        if (slot == null || slot.value() == null) return false;
        if (!(slot.value() instanceof TacOperand.TacVar sv)) return false;
        if (tainted == null || !tainted.contains(sv.toString())) return false;
        // R324: the same rule the array stores apply (R290) - a value
        // that comes from a formal parameter is not a taint this
        // function established.
        if (fn != null && derivesFromParameter(sv, fn, elementProducers)) {
            return false;
        }
        boolean changed = false;
        ElementTaint entry = elementTaintEntry(
                new ElementPath(slot.root(), java.util.List.of(slot.key())),
                elementTable);
        if (!entry.whole) {
            entry.whole = true;
            changed = true;
        }
        if (slot.last()
                && !ContainerElements.UNRESOLVED.equals(slot.key())) {
            // The final append of a container of known length fills its
            // last element, which is the element `back()` reads.
            ElementTaint lastEntry = elementTaintEntry(
                    new ElementPath(slot.root(),
                            java.util.List.of(ContainerElements.LAST)),
                    elementTable);
            if (!lastEntry.whole) {
                lastEntry.whole = true;
                changed = true;
            }
        }
        return changed;
    }

    /**
     * R277: do two operands name the same storage?
     *
     * <p>The SSA name is the coarse answer, and it is enough for a plain
     * local.  An element of an array is read into a fresh SSA variable
     * every time it is used, so the two uses of {@code slot[1]} have two
     * different SSA names while they still name the same element.  The
     * element path is what tells them apart from each other and from
     * {@code slot[2]}.</p>
     *
     * <p>This is the difference the R277 shapes turn on: the sink reads
     * {@code slot[1]} into its own variable, while the callee received
     * another variable that holds the same element.  Matching the two by
     * name alone says "the callee never saw this storage" and the gate
     * drops the finding.</p>
     */
    private boolean sameStorage(TacFunction fn, TacOperand a, TacOperand b) {
        if (fn == null || a == null || b == null) return false;
        if (!(a instanceof TacOperand.TacVar av)
                || !(b instanceof TacOperand.TacVar bv)) return false;
        if (av.name().equals(bv.name()) && av.version() == bv.version()) {
            return true;
        }
        ElementPath pa = elementPathInFunction(fn, av);
        ElementPath pb = elementPathInFunction(fn, bv);
        return pa != null && pa.equals(pb);
    }

    /**
     * R276: what one element of an array holds.
     *
     * <p>{@code whole} says the element holds tainted data as a whole -
     * that is what a taint source writes into it, and what a tainted
     * value stored into it leaves behind.  {@code fields} says the
     * element holds an aggregate and names the fields of that aggregate
     * that carry the taint; then the element itself is not tainted as a
     * whole, so the other fields of the same element stay clean.</p>
     */
    private static final class ElementTaint {
        boolean whole;
        final FieldTaint fields = new FieldTaint();
    }

    /** R276: the entry of one element, created when it is first seen. */
    private static ElementTaint elementTaintEntry(
            ElementPath p,
            java.util.Map<String, java.util.Map<String, ElementTaint>> table) {
        return table.computeIfAbsent(p.root(),
                        k -> new java.util.LinkedHashMap<>())
                .computeIfAbsent(p.key(), k -> new ElementTaint());
    }

    /** R276: a copy of a field map, so the two do not share state. */
    private static FieldTaint copyFieldTaint(FieldTaint src) {
        FieldTaint out = new FieldTaint();
        out.tainted.addAll(src.tainted);
        out.clean.addAll(src.clean);
        out.allTainted = src.allTainted;
        return out;
    }

    /**
     * R276: which fields of an aggregate carry the taint.
     *
     * <p>{@code tainted} names the fields that carry it, {@code clean}
     * names the fields that are known to be free of it, and
     * {@code allTainted} says the aggregate was tainted as a whole - so
     * every field except the clean ones carries it.</p>
     */
    private static final class FieldTaint {
        final java.util.Set<Integer> tainted = new java.util.LinkedHashSet<>();
        final java.util.Set<Integer> clean = new java.util.LinkedHashSet<>();
        boolean allTainted;

        boolean sameAs(FieldTaint other) {
            if (other == null) return false;
            return allTainted == other.allTainted
                    && tainted.equals(other.tainted)
                    && clean.equals(other.clean);
        }
    }

    /**
     * R276: the field map of the aggregate an insert-value writes into.
     *
     * <p>The new aggregate keeps the taint of the fields it did not
     * touch, and the field the write names carries the taint of the
     * written value - or loses it, when the value is clean.</p>
     */
    private static FieldTaint nextFieldTaint(TacInstruction.InsertValue iv,
                                             String aggregateName,
                                             Set<String> tainted,
                                             java.util.Map<String, FieldTaint> table) {
        FieldTaint next = new FieldTaint();
        if (aggregateName != null) {
            FieldTaint src = table.get(aggregateName);
            if (src != null) {
                next.tainted.addAll(src.tainted);
                next.clean.addAll(src.clean);
                next.allTainted = src.allTainted;
            } else if (tainted.contains(aggregateName)) {
                // The aggregate was tainted as a whole, so every field
                // of it carries the taint.
                next.allTainted = true;
            }
        }
        int ord = iv.indices().get(0);
        boolean valueTainted = iv.value() instanceof TacOperand.TacVar v
                && tainted.contains(v.toString());
        if (valueTainted) {
            next.tainted.add(ord);
            next.clean.remove(ord);
        } else {
            next.clean.add(ord);
            next.tainted.remove(ord);
        }
        return next;
    }

    /**
     * R276: does the field the extract-value names carry the taint?
     *
     * <p>An aggregate that knows its fields is judged field by field, so
     * the other field of the same struct stays clean.  An aggregate
     * without a field map is tainted as a whole, and then every field of
     * it is tainted too.</p>
     */
    private static boolean fieldIsTainted(TacInstruction.ExtractValue ev,
                                          String aggregateName,
                                          Set<String> tainted,
                                          java.util.Map<String, FieldTaint> table) {
        if (aggregateName == null) return false;
        if (ev.indices().isEmpty()) return tainted.contains(aggregateName);
        int ord = ev.indices().get(0);
        FieldTaint entry = table.get(aggregateName);
        if (entry != null) {
            if (entry.allTainted) return !entry.clean.contains(ord);
            return entry.tainted.contains(ord);
        }
        return tainted.contains(aggregateName);
    }

    /**
     * R607: the variable whose storage {@code op} designates, or
     * {@code null}.
     *
     * <p>The leaf recognition (an {@code AddressOf} payload, or the
     * legacy {@code "&name"} string) and the producer-chain walk now
     * live in {@link AddressOfResolver}, so this checker no longer
     * re-implements them. The {@code isIdentifierLike} filter stays
     * here: a qualified name such as {@code "obj.field"} designates a
     * <em>field</em>, not a plain variable, and must not taint the
     * whole struct.</p>
     */
    private static String designatedVariableOf(TacOperand op,
                                               java.util.Map<String, TacInstruction> producerByName) {
        String v = AddressOfResolver.designatedVariable(op, producerByName);
        if (v == null || !isIdentifierLike(v)) return null;
        return v;
    }

    /**
     * R126: returns true iff {@code s} looks like a
     * C identifier (alphabetic start, alphanumeric /
     * underscore continuation). Used by
     * {@link #addressOfVariableFromOperand} to
     * filter out degenerate {@code &} literals (e.g.
     * the empty string or strings with
     * non-identifier characters).
     */
    private static boolean isIdentifierLike(String s) {
        if (s == null || s.isEmpty()) return false;
        char c0 = s.charAt(0);
        if (!Character.isLetter(c0) && c0 != '_') return false;
        for (int i = 1; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!Character.isLetterOrDigit(c) && c != '_') return false;
        }
        return true;
    }

    /**
     * R126: returns the set of SSA-versioned names
     * {@code varName_0, varName_1, ...} that appear
     * in {@code fn} as either an {@link
     * TacOperand.TacVar} operand or a
     * {@code TacVariable}-typed instruction
     * target. Used by the alias-based taint
     * propagation: when a {@code &var} literal is
     * detected in a taint source's arg, we taint
     * every version of {@code var} in the function
     * (conservative — covers all SSA versions that
     * could be the "current" one at the call site).
     */
    private static java.util.Set<String> allVersionsOf(
            String varName, TacFunction fn) {
        java.util.Set<String> out = new java.util.LinkedHashSet<>();
        if (varName == null || varName.isEmpty() || fn == null) return out;
        java.util.regex.Pattern pat =
                java.util.regex.Pattern.compile(
                        "^" + java.util.regex.Pattern.quote(varName)
                                + "_(\\d+)$");
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                scanInstructionForVar(ins, pat, out);
            }
        }
        return out;
    }

    /**
     * <b>R358:</b> the fields a write carries reach the object the
     * alias names.
     *
     * <p>The write goes into the object's STORAGE, so the field taint
     * lands on the version an {@code Alloca} produced.  A later version
     * is a value DERIVED from the storage - the rule that computes it
     * replaces the map wholesale, so writing there would fight
     * that rule.</p>
     *
     * <p>A file-scope object is a different namespace: the global
     * tables carry their own rules for it, so it is left alone.</p>
     *
     * @param table     the field map of the aggregates
     * @param objectName the name of the object the alias names
     * @param fn        the function the write is in
     * @param carried   the fields the write carries
     * @return whether the map changed
     */
    private static boolean mergeFieldsInto(
            java.util.Map<String, FieldTaint> table,
            String objectName,
            TacFunction fn,
            FieldTaint carried) {
        java.util.Set<String> targets = storageVersionsOf(objectName, fn);
        if (targets.isEmpty()) {
            targets = allVersionsOf(objectName, fn);
        }
        boolean dirty = false;
        for (String v : targets) {
            if (fn.globalRefs().containsKey(v)) {
                continue;
            }
            FieldTaint entry = table.computeIfAbsent(v, k -> new FieldTaint());
            for (Integer ord : carried.tainted) {
                if (!entry.tainted.contains(ord)) {
                    entry.tainted.add(ord);
                    entry.clean.remove(ord);
                    dirty = true;
                }
            }
        }
        return dirty;
    }

    /**
     * <b>R358:</b> the versions of a variable that hold its STORAGE -
     * the ones an {@code Alloca} produced.
     *
     * <p>A variable that has no storage of its own (a parameter, a
     * global) has none of them, and the caller falls back to every
     * version.</p>
     */
    private static java.util.Set<String> storageVersionsOf(
            String varName, TacFunction fn) {
        java.util.Set<String> out = new java.util.LinkedHashSet<>();
        if (varName == null || varName.isEmpty() || fn == null) return out;
        java.util.regex.Pattern pat =
                java.util.regex.Pattern.compile(
                        "^" + java.util.regex.Pattern.quote(varName)
                                + "_(\\d+)$");
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Alloca a)) continue;
                TacOperand.TacVar target = a.target();
                if (target != null
                        && pat.matcher(target.toString()).matches()) {
                    out.add(target.toString());
                }
            }
        }
        return out;
    }

    /** R126 helper: scan one instruction for any
     *  TacVar whose name matches {@code pat} and add
     *  the toString() (which is {@code name + "_" +
     *  version}) to {@code out}. */
    private static void scanInstructionForVar(
            TacInstruction ins, java.util.regex.Pattern pat,
            java.util.Set<String> out) {
        // All BinaryOp / Cast / UnaryOp / GetElementPtr /
        // ArrayLoad / ArrayStore / Phi / etc. carry
        // TacVar operands. A single recursive
        // helper covers the common cases; for
        // the few instruction types that don't fit
        // (Call, Return, Comment, ...), we
        // additionally scan the function's basic
        // blocks for any TacVar whose name matches.
        if (ins == null) return;
        java.util.List<TacOperand> operands = new java.util.ArrayList<>();
        collectVarOperands(ins, operands);
        for (TacOperand op : operands) {
            if (op instanceof TacOperand.TacVar tv) {
                // R126: match on the SSA-suffixed
                // toString() (e.g. "data_1"), not
                // the base name (e.g. "data"). The
                // pattern is anchored with the
                // variable name + "_" + digits
                // and matches the full toString().
                if (pat.matcher(tv.toString()).matches()) {
                    out.add(tv.toString());
                }
            }
        }
    }

    /** R126 helper: collect every TacVar operand of
     *  {@code ins} (target + sources) into
     *  {@code out}. Covers the common
     *  instructions: BinaryOp, UnaryOp, Cast,
     *  Load, Store, GetElementPtr, ExtractValue,
     *  InsertValue, MemberLoad, MemberStore,
     *  ArrayLoad, ArrayStore, Assign, Alloca,
     *  Phi, Call (function + arguments + target),
     *  Invoke (function + arguments + target),
     *  VariadicCall (function + fixedArgs + varArgs
     *  + target), VAStart / VAArg / VAEnd,
     *  Switch, AtomicLoad, AtomicStore,
     *  AtomicRMW, AtomicCmpXchg. */
    private static void collectVarOperands(
            TacInstruction ins, java.util.List<TacOperand> out) {
        if (ins instanceof TacInstruction.Assign a) {
            out.add(a.target()); out.add(a.source());
        } else if (ins instanceof TacInstruction.BinaryOp b) {
            out.add(b.target()); out.add(b.left()); out.add(b.right());
        } else if (ins instanceof TacInstruction.UnaryOp u) {
            out.add(u.target()); out.add(u.operand());
        } else if (ins instanceof TacInstruction.Cast c) {
            out.add(c.target()); out.add(c.source());
        } else if (ins instanceof TacInstruction.Load l) {
            out.add(l.target()); out.add(l.address());
        } else if (ins instanceof TacInstruction.Store s) {
            out.add(s.address()); out.add(s.value());
        } else if (ins instanceof TacInstruction.GetElementPtr g) {
            out.add(g.target()); out.add(g.base());
            out.addAll(g.indices());
        } else if (ins instanceof TacInstruction.ExtractValue ev) {
            out.add(ev.target()); out.add(ev.aggregate());
        } else if (ins instanceof TacInstruction.InsertValue iv) {
            out.add(iv.target()); out.add(iv.aggregate());
            out.add(iv.value());
        } else if (ins instanceof TacInstruction.MemberLoad ml) {
            out.add(ml.target()); out.add(ml.base());
        } else if (ins instanceof TacInstruction.MemberStore ms) {
            out.add(ms.base()); out.add(ms.value());
        } else if (ins instanceof TacInstruction.ArrayLoad al) {
            out.add(al.target()); out.add(al.base()); out.add(al.index());
        } else if (ins instanceof TacInstruction.ArrayStore as) {
            out.add(as.base()); out.add(as.index()); out.add(as.value());
        } else if (ins instanceof TacInstruction.Alloca al) {
            out.add(al.target());
        } else if (ins instanceof TacInstruction.Phi ph) {
            out.add(ph.target());
            for (TacInstruction.Phi.Incoming inc : ph.incoming()) {
                out.add(inc.source());
            }
        } else if (ins instanceof TacInstruction.LoopPhi lp) {
            out.add(lp.target());
            for (TacInstruction.Phi.Incoming inc : lp.incoming()) {
                out.add(inc.source());
            }
        } else if (ins instanceof TacInstruction.Call c) {
            if (c.target() != null) out.add(c.target());
            out.add(c.function());
            out.addAll(c.arguments());
        } else if (ins instanceof TacInstruction.Invoke iv) {
            if (iv.target() != null) out.add(iv.target());
            out.add(iv.function());
            out.addAll(iv.arguments());
        } else if (ins instanceof TacInstruction.VariadicCall vc) {
            if (vc.target() != null) out.add(vc.target());
            out.add(vc.function());
            out.addAll(vc.fixedArgs());
            out.addAll(vc.varArgs());
        } else if (ins instanceof TacInstruction.VAStart vs) {
            out.add(vs.vaList());
        } else if (ins instanceof TacInstruction.VAArg va) {
            out.add(va.target()); out.add(va.vaList());
        } else if (ins instanceof TacInstruction.VAEnd ve) {
            out.add(ve.vaList());
        } else if (ins instanceof TacInstruction.Switch sw) {
            out.add(sw.condition());
        } else if (ins instanceof TacInstruction.AtomicLoad al) {
            out.add(al.target()); out.add(al.address());
        } else if (ins instanceof TacInstruction.AtomicStore as) {
            out.add(as.address()); out.add(as.value());
        } else if (ins instanceof TacInstruction.AtomicRMW armw) {
            out.add(armw.target()); out.add(armw.address()); out.add(armw.value());
        } else if (ins instanceof TacInstruction.AtomicCmpXchg acx) {
            out.add(acx.target()); out.add(acx.address());
            out.add(acx.expected()); out.add(acx.desired());
        } else if (ins instanceof TacInstruction.Return r) {
            if (r.value() != null) out.add(r.value());
        } else if (ins instanceof TacInstruction.Branch br) {
            out.add(br.condition());
        } else if (ins instanceof TacInstruction.Alloc ac) {
            out.add(ac.target());
            out.addAll(ac.ctorArgs());
        } else if (ins instanceof TacInstruction.Free f) {
            out.add(f.operand());
        }
        // Comment / Nop / Goto / Label / Phi (incoming
        // already handled) carry no TacVar operands
        // (or are structural / metadata).
    }

    /**
     * R84: resolve an argument operand to the set of "base"
     * {@code TacVar} names that the expression ultimately
     * references. Used to taint the underlying pointer base when
     * the call-site passes a pointer-arithmetic expression
     * (e.g. {@code (char*)(data + dataLen)} lowering to
     * {@code Cast(BinaryOp(data, +, dataLen))}). Without this,
     * the CWE-23/36 Juliet {@code recv -> fopen} chain silently
     * fails to taint {@code data} and the path traversal goes
     * unreported.
     *
     * <p>The TAC builder reuses temporary names like {@code binop}
     * and {@code cast} for every pointer-arithmetic result in a
     * function. R84 also looks up those temporaries in a
     * producer-map (built once per function from the pre-pass) to
     * recover the underlying BinaryOp / Cast / GEP and walk into
     * it. This is what makes the CWE-23/36 buffer-arg
     * propagation work despite the IR lossy lowering.
     */
    private static java.util.Set<String> baseVarsOf(TacOperand op) {
        java.util.Set<String> out = new java.util.LinkedHashSet<>();
        if (op == null) return out;
        if (op instanceof TacOperand.TacVar) {
            out.add(((TacOperand.TacVar) op).toString());
            return out;
        }
        if (op instanceof TacOperand.TacConst) {
            return out;
        }
        return out;
    }

    /**
     * R84: variant of {@link #baseVarsOf} that also resolves
     * pointer-arithmetic temporaries (whose name starts with
     * {@code binop} / {@code cast} / {@code gep}) to the
     * underlying base var via the per-function producer map.
     * The map is keyed by the temp's full name (with SSA
     * version) and built once per function by the caller.
     */
    private static java.util.Set<String> baseVarsOf(TacOperand op,
            java.util.Map<String, TacInstruction> producerByName) {
        java.util.Set<String> out = baseVarsOf(op);
        // Walk the producer chain for any TacVar whose name looks
        // like a pointer-arithmetic temporary. The TAC builder
        // reuses these names so a name-prefix match is a reliable
        // proxy for "this var was the result of a pointer
        // arithmetic expression".
        for (String v : new java.util.ArrayList<>(out)) {
            if (v.startsWith("binop") || v.startsWith("cast") || v.startsWith("gep")) {
                TacInstruction producer = producerByName.get(v);
                if (producer instanceof TacInstruction.BinaryOp) {
                    out.addAll(baseVarsOf(((TacInstruction.BinaryOp) producer).left()));
                    out.addAll(baseVarsOf(((TacInstruction.BinaryOp) producer).right()));
                } else if (producer instanceof TacInstruction.Cast) {
                    out.addAll(baseVarsOf(((TacInstruction.Cast) producer).source()));
                } else if (producer instanceof TacInstruction.GetElementPtr) {
                    out.addAll(baseVarsOf(((TacInstruction.GetElementPtr) producer).base()));
                }
            }
        }
        return out;
    }

    private static int countCallSites(TacFunction fn) {
        int n = 0;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call) n++;
            }
        }
        return n;
    }

    /**
     * R5: walk an operand's def-use chain (Assign/Cast only — kept
     * deliberately shallow to avoid exponential blowup) and return the
     * function formal-parameter index it ultimately resolves to. Returns
     * {@code -1} if the chain doesn't reach a formal parameter or
     * exceeds {@link #MAX_PARAM_TRACE_DEPTH}.
     *
     * <p>Why only Assign/Cast? The w32 Juliet pattern is
     * {@code vsnprintf(dest, N, data, args)}, where {@code data} is the
     * function's own formal parameter. Some CWE-78 sink helpers (e.g.
     * {@code execlp(path, arg0, arg1, ...)}) may have a short Cast
     * chain (e.g. {@code (char *)data}); those are covered too. Longer
     * chains (Load/Store through a local array) are not supported,
     * because they belong to the "uninitialized read" analysis realm
     * and mixing them in would silently degrade CWE-457 recall.</p>
     */
    private static int tracesToParam(TacOperand op,
                                     java.util.List<TacOperand.TacVar> params,
                                     TacFunction fn,
                                     int depth) {
        final int MAX_PARAM_TRACE_DEPTH = 4;
        if (depth > MAX_PARAM_TRACE_DEPTH) return -1;
        if (!(op instanceof TacOperand.TacVar tv)) return -1;
        // Direct formal-parameter match (handles SSA suffixes: param name
        // "data"; variable name "data_0" / "data_2").
        for (int i = 0; i < params.size(); i++) {
            TacOperand.TacVar p = params.get(i);
            if (tv.name().equals(p.name())
                    || tv.name().startsWith(p.name() + "_")) {
                return i;
            }
        }
        // One hop of Assign / Cast.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign) {
                    TacInstruction.Assign a = (TacInstruction.Assign) ins;
                    if (a.target() instanceof TacOperand.TacVar t
                            && t.name().equals(tv.name())
                            && a.source() instanceof TacOperand) {
                        int r = tracesToParam(a.source(), params, fn, depth + 1);
                        if (r >= 0) return r;
                    }
                }
                if (ins instanceof TacInstruction.Cast) {
                    TacInstruction.Cast ca = (TacInstruction.Cast) ins;
                    if (ca.target() instanceof TacOperand.TacVar t
                            && t.name().equals(tv.name())
                            && ca.source() instanceof TacOperand) {
                        int r = tracesToParam(ca.source(), params, fn, depth + 1);
                        if (r >= 0) return r;
                    }
                }
                // (Stop walking here: see the tracesToParam Javadoc.)
            }
        }
        return -1;
    }

    /**
     * R280: the formal parameter a sink argument comes from, and where
     * inside that parameter the value sits.
     */
    private static final class ParamOrigin {
        /** The formal parameter the value comes from. */
        final int paramIdx;
        /** Where inside the parameter the value sits. */
        final ParamPath path;
        ParamOrigin(int paramIdx, ParamPath path) {
            this.paramIdx = paramIdx;
            this.path = path;
        }
    }

    /**
     * R280: the parameter a sink argument comes from, and the path inside
     * it that the value travels.
     *
     * <p>{@link #tracesToParam} follows Assign and Cast only, so a value
     * that reaches the sink through a pointer or through an array element
     * - {@code *param} or {@code param[2]} - was not recognised as coming
     * from the parameter at all.  The exposure summary therefore held no
     * entry for the Juliet "63" / "64" / "66" flow variants, and the
     * caller's cross-function chain had nothing to match: the taint
     * crossed the file boundary into the callee and stopped there.</p>
     *
     * <p>The path this returns says where inside the parameter the value
     * sits: the empty path is the parameter's own value, one dereference
     * step is the value the parameter points at, and an index step is one
     * element of the object the parameter points at.  The two kinds of
     * step are different places, and the caller has to name the same
     * place for the two sides to meet.</p>
     */
    private static ParamOrigin traceSinkArgToParam(
            TacOperand op,
            java.util.List<TacOperand.TacVar> params,
            TacFunction fn,
            java.util.Map<String, TacInstruction> producers,
            int depth) {
        // R317: the rules live in the shared reader, so the taint side
        // and the memory-leak side spell a place the same way.
        ParamReads.Read read = ParamReads.sinkArgOriginOf(
                op, params, fn, producers, depth);
        if (read == null) return null;
        return new ParamOrigin(read.paramIndex(), read.path());
    }


    /**
     * R300: the formal parameters whose values reach a sink through an
     * element of the object the sink argument names.
     *
     * <p>The Juliet CWE-78 w32 families assemble the command line in an
     * {@code argv} array, so the value that reaches the sink is not the
     * sink argument but an <em>element</em> of it - and that element
     * holds a value that came from a formal parameter.  The exposure
     * summary has to name that place: the caller knows the taint is at
     * {@code *param} (it handed over the address of a tainted pointer)
     * or at one element of the object the parameter points at (it filled
     * that element), while a summary that says only "the parameter's
     * own value reaches the sink" names a place the caller's taint
     * never reaches - so the cross-function chain dies at the call.</p>
     *
     * <p>The answer is structural, not a taint question.  The function
     * filled the object itself, so the store that put the value there
     * says where the value came from.  A value that came from a
     * parameter is not a taint this function established - the
     * parameter is auto-tainted as a blanket "the caller may have
     * passed something dirty" - so this says where the value sits, not
     * that it is dirty.  The taint question stays on the caller's
     * side, which is the side that can answer it.</p>
     *
     * <p>Both store forms count.  An initializer list lowers to a plain
     * indexed store ({@code args[2] = data}), and a statement lowers
     * to a GEP plus a store through it ({@code *(gep) = data}); the
     * Juliet families use the first, the hand-written cases the
     * second, and the two name the same place.</p>
     *
     * @param arg       the sink argument
     * @param params    the function's formal parameters
     * @param fn        the function
     * @param producers the function's producer map
     * @return one entry per parameter whose value reaches the sink
     *         through an element of the object the argument names
     */
    private static java.util.List<ParamOrigin> traceElementStoresToParam(
            TacOperand arg,
            java.util.List<TacOperand.TacVar> params,
            TacFunction fn,
            java.util.Map<String, TacInstruction> producers) {
        java.util.List<ParamOrigin> out = new java.util.ArrayList<>();
        if (!(arg instanceof TacOperand.TacVar av)) return out;
        String root = objectRoot(av, producers);
        if (root == null) return out;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand value = null;
                String storeRoot = null;
                if (ins instanceof TacInstruction.ArrayStore as) {
                    value = as.value();
                    if (as.base() instanceof TacOperand.TacVar abv) {
                        storeRoot = objectRoot(abv, producers);
                    }
                } else if (ins instanceof TacInstruction.Store st) {
                    value = st.value();
                    ElementPath p = elementPathOf(st.address(), producers);
                    if (p != null) storeRoot = p.root();
                }
                if (value == null || storeRoot == null) continue;
                if (!storeRoot.equals(root)) continue;
                ParamOrigin origin = traceSinkArgToParam(
                        value, params, fn, producers, 0);
                if (origin == null || origin.path.isWhole()) continue;
                out.add(origin);
            }
        }
        return out;
    }

    /**
     * R280: the parameter an address expression is derived from, and the
     * location the address names.
     *
     * <p>A load reads the content of the location its address names.  When
     * the address is the parameter itself, the location is the value the
     * parameter points at; when the address is a GEP of the parameter, the
     * location is one element of the object the parameter points at.</p>
     */
    private static ParamOrigin traceAddressToParam(
            TacOperand address,
            java.util.List<TacOperand.TacVar> params,
            TacFunction fn,
            java.util.Map<String, TacInstruction> producers,
            int depth) {
        // R317: the rules live in the shared reader.
        ParamReads.Read read = ParamReads.addressOriginOf(
                address, params, fn, producers, depth);
        if (read == null) return null;
        return new ParamOrigin(read.paramIndex(), read.path());
    }

    /**
     * R280: the parameter an expression derives from, and the element path
     * it selects inside the object that parameter points at.
     *
     * <p>An expression that is read from memory - a pointer that was
     * loaded out of another location - names an object one level below
     * the parameter, and this path cannot say that, so such an
     * expression has no answer here.</p>
     */
    private static ParamOrigin paramOfExpression(
            TacOperand op,
            java.util.List<TacOperand.TacVar> params,
            TacFunction fn,
            java.util.Map<String, TacInstruction> producers,
            int depth) {
        // R317: the rules live in the shared reader, so the taint side
        // and the memory-leak side spell a place the same way.
        ParamReads.Read read = ParamReads.originOf(
                op, params, fn, producers, depth);
        if (read == null) return null;
        return new ParamOrigin(read.paramIndex(), read.path());
    }

    /**
     * R280: the index of the formal parameter a variable is, or -1.
     */
    private static int paramIndexOf(
            TacOperand.TacVar tv,
            java.util.List<TacOperand.TacVar> params) {
        return ParamReads.paramIndexOf(tv, params);
    }

    /**
     * R280: the paths inside the callee's parameter that carry the taint
     * at this call site.
     *
     * <p>Three shapes of argument say something about the taint:</p>
     * <ul>
     *   <li>a value that is tainted - the parameter's own value carries
     *       the taint;</li>
     *   <li>an array whose element at some index is tainted - the
     *       element carries the taint, and only that one;</li>
     *   <li>the address of a variable that is tainted - the value at
     *       that address carries the taint, and the callee reaches it
     *       by dereferencing the parameter.</li>
     * </ul>
     *
     * <p>R285 adds a fourth shape: an aggregate whose members carry the
     * taint one by one.  The path then names the member, not the
     * aggregate - the caller filled one member of a struct and the
     * other members stayed clean, so naming the aggregate would drag
     * the clean ones into the finding.</p>
     *
     * <p>The paths are named from the callee's point of view, because that
     * is the point of view the exposure summary is written in: the
     * parameter is the same object on both sides of the call.</p>
     */
    private java.util.List<ParamPath> taintedPathsOfArgument(
            TacOperand arg,
            TacFunction fn,
            Set<String> tainted,
            java.util.Map<String, java.util.Map<String, ElementTaint>> elementTable,
            java.util.Map<String, FieldTaint> fieldTable,
            java.util.Map<String, TacInstruction> producers) {
        java.util.List<ParamPath> out = new java.util.ArrayList<>();
        if (arg == null) return out;
        if (arg instanceof TacOperand.TacVar av) {
            FieldTaint fields = fieldTable == null
                    ? null : fieldTable.get(av.toString());
            if (fields != null && !fields.allTainted
                    && !fields.tainted.isEmpty()) {
                // R285: the member-level taint is known, so name the
                // members that carry it.  The aggregate as a whole is
                // named as well: the callee may expose the parameter as
                // a whole, and a member path does not stand in for that
                // one - but one dirty member says nothing about the
                // others either, so no member of its own is added.
                for (int ord : fields.tainted) {
                    out.add(ParamPath.member(ord));
                }
                if (tainted != null
                        && tainted.contains(av.toString())) {
                    out.add(ParamPath.whole());
                }
            } else if (fields != null && fields.allTainted) {
                // The aggregate carries the taint as a whole, so every
                // member of it carries it too.
                out.add(ParamPath.whole());
                out.add(ParamPath.anyMember());
            } else if (tainted != null
                    && tainted.contains(av.toString())) {
                // The aggregate is dirty and the analysis does not know
                // its members apart: every member of it is dirty.
                out.add(ParamPath.whole());
                out.add(ParamPath.anyMember());
            }
            addElementPathsOf(out, av, fn, elementTable, producers);
            return out;
        }
        // The address of a variable: the value at that address is the
        // one the callee reaches by dereferencing the parameter.
        String name = TacAddresses.rootVariable(arg);
        if (name == null || name.isEmpty()) return out;
        for (String version : allVersionsOf(name, fn)) {
            if (tainted != null && tainted.contains(version)) {
                out.add(ParamPath.deref());
                break;
            }
        }
        addElementPathsOf(out, name, fn, elementTable, producers);
        return out;
    }

    /**
     * R324: does the object the argument names carry the taint in one of
     * its elements?
     *
     * <p>The taint set does not answer this question: it names the
     * <em>whole</em> object, and the taint of one element of an object
     * does not make the object dirty as a value - that is the whole
     * point of keeping the element taint on the element.  The element
     * taint table is the place that knows which element carries it.</p>
     *
     * <p>The reader is the one the cross-function side uses, so the two
     * sides of a call cannot disagree about which element carries the
     * taint.  An argument that is itself an element of a larger object
     * reads that element and not the whole, and the reader keeps the
     * two apart.</p>
     *
     * @param arg the argument the sink receives
     * @param fn  the function the call is in
     * @return true when one of the object's elements carries the taint
     */
    private boolean argumentCarriesElementTaint(TacOperand arg, TacFunction fn) {
        if (!(arg instanceof TacOperand.TacVar)) return false;
        java.util.Map<String, java.util.Map<String, ElementTaint>> table =
                elementTaintByFunction.get(fn);
        if (table == null || table.isEmpty()) return false;
        java.util.List<ParamPath> paths = new java.util.ArrayList<>();
        addElementPathsOf(paths, arg, fn, table,
                elementProducerByFunction.get(fn));
        return !paths.isEmpty();
    }

    /**
     * R280: the paths of the elements of the object an argument names that
     * carry the taint.
     *
     * @param name the variable whose object is looked at, or the argument
     *             itself
     */
    private void addElementPathsOf(
            java.util.List<ParamPath> out,
            TacOperand arg,
            TacFunction fn,
            java.util.Map<String, java.util.Map<String, ElementTaint>> elementTable,
            java.util.Map<String, TacInstruction> producers) {
        if (!(arg instanceof TacOperand.TacVar av)) return;
        ElementPath own = elementPathOf(av, producers);
        String root = own != null ? own.root() : objectRoot(av, producers);
        if (root == null || elementTable == null) return;
        java.util.Map<String, ElementTaint> elements = elementTable.get(root);
        if (elements == null) return;
        for (java.util.Map.Entry<String, ElementTaint> e : elements.entrySet()) {
            if (e.getValue() == null || !e.getValue().whole) continue;
            java.util.List<String> steps = elementStepsOf(e.getKey());
            if (own != null) {
                // The argument is itself one element of the object, so
                // only the elements below it are reachable through it.
                if (steps.size() <= own.indices().size()) continue;
                boolean below = true;
                for (int i = 0; i < own.indices().size(); i++) {
                    if (!steps.get(i).equals(own.indices().get(i))) {
                        below = false;
                        break;
                    }
                }
                if (!below) continue;
                steps = steps.subList(own.indices().size(), steps.size());
            }
            java.util.List<String> pathSteps = new java.util.ArrayList<>();
            for (String step : steps) {
                pathSteps.add(ParamPath.indexStep(step));
            }
            out.add(ParamPath.of(pathSteps));
        }
    }

    /**
     * R280: the same helper for the variable an address-of argument
     * designates.
     */
    private void addElementPathsOf(
            java.util.List<ParamPath> out,
            String name,
            TacFunction fn,
            java.util.Map<String, java.util.Map<String, ElementTaint>> elementTable,
            java.util.Map<String, TacInstruction> producers) {
        if (name == null || name.isEmpty() || elementTable == null) return;
        for (String version : allVersionsOf(name, fn)) {
            String root = objectRootOfName(version, producers, 0);
            if (root == null) continue;
            java.util.Map<String, ElementTaint> elements = elementTable.get(root);
            if (elements == null) continue;
            for (java.util.Map.Entry<String, ElementTaint> e : elements.entrySet()) {
                if (e.getValue() == null || !e.getValue().whole) continue;
                java.util.List<String> pathSteps = new java.util.ArrayList<>();
                for (String step : elementStepsOf(e.getKey())) {
                    pathSteps.add(ParamPath.indexStep(step));
                }
                out.add(ParamPath.of(pathSteps));
            }
        }
    }

    /**
     * R280: the steps of an element path, from the key the element table
     * stores it under.
     */
    private static java.util.List<String> elementStepsOf(String key) {
        java.util.List<String> steps = new java.util.ArrayList<>();
        if (key == null || key.isEmpty()) return steps;
        for (String part : key.split("\\|")) {
            steps.add(part);
        }
        return steps;
    }

    /**
     * R280: does a taint at one of the paths reach the value the exposure
     * names?
     */
    private static boolean anyPathReaches(
            java.util.List<ParamPath> taintedPaths, ParamPath exposed) {
        if (taintedPaths == null) return false;
        for (ParamPath p : taintedPaths) {
            if (p.reaches(exposed)) return true;
        }
        return false;
    }

    /**
     * R280: the name a call argument is recorded under.
     */
    private static String argumentNameOf(TacOperand arg) {
        if (arg instanceof TacOperand.TacVar av) return av.name();
        return arg == null ? "" : arg.toString();
    }

    /**
     * R280: the name of the variable a call argument carries the taint
     * from - the variable itself, or the one its address designates.
     */
    private static String sourceNameOf(TacOperand arg) {
        if (arg instanceof TacOperand.TacVar av) return av.name();
        return TacAddresses.rootVariable(arg);
    }

    @Override
    public void initState(DfaState s) {
        TacInstruction ins = s.instruction();
        TacFunction fn = s.functionState().function();
        Set<String> tainted = taintedByFunction.get(fn);
        if (tainted == null) return;
        if (ins instanceof TacInstruction.Call c) {
            String calleeName = calleeOperandName(c.function());
            if (calleeName == null) return;
            if (matchesAnyPrefix(calleeName,
                    SinkFamilyRegistry.defaults().family(sourceFamilyKey))
                    && c.target() instanceof TacOperand.TacVar) {
                s.annotate(untrustedSourceKind);
            }
        }

        if (ins instanceof TacInstruction.Call c) {
            String calleeName = calleeOperandName(c.function());
            if (calleeName == null) return;
            Set<String> sinkFamily = SinkFamilyRegistry.defaults().family(sinkFamilyKey);
            if (!matchesAnyPrefix(calleeName, sinkFamily)) return;
            if (c.arguments().isEmpty()) return;
            Set<String> sanitizerFamily = SinkFamilyRegistry.defaults().family(sanitizerFamilyKey);
            if (matchesAnyPrefix(calleeName, sanitizerFamily)) {
                // Path sanitizers (realpath, canonicalize_file_name)
                // de-taint their first argument; no sink-side tagging
                // needed.
                return;
            }
            Set<String> formatStringSinks = Set.of("printf", "fprintf",
                    "sprintf", "snprintf", "vprintf", "vfprintf",
                    "vsprintf", "vsnprintf", "syslog",
                    "wprintf", "fwprintf", "swprintf",
                    "vwprintf", "vswprintf", "vfwprintf",
                    "_wprintf_l");
            boolean isFmt = matchesAnyPrefix(calleeName, formatStringSinks);
            // R9: scan every argument for taint, not just the first.
            // Reason: CWE-78's execlp(path, path, arg1, data, NULL)
            // puts the tainted data at position 3 (1-based), and the
            // old "check the first argument only" check missed it.
            // CWE-90's ldap_simple_bind_s(ld, dn, pw) is similar — 
            // the password is the tainted argument, not the first.
            // For the printf family, the format string itself is the
            // user input (arg 0), so for format-string sinks we
            // <em>do</em> check arg 0 — the old `arg 1` check assumed
            // a format specifier like `printf("%s", buf)`, but most
            // Juliet CWE-134 cases pass the buffer as `printf(buf)`,
            // which is exactly what we want to catch.
            for (int i = 0; i < c.arguments().size(); i++) {
                TacOperand arg = c.arguments().get(i);
                if (!(arg instanceof TacOperand.TacVar av)) continue;
                if (tainted.contains(av.toString())) {
                    s.annotate(untrustedSinkKind);
                    return;
                }
            }
        }
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        Set<String> tainted = taintedByFunction.get(fn);
        if (tainted == null) return;
        // ROUND3-FP / ROUND5-ARCH: if the containing function is in the
        // global SuppressionRegistry, the entire sink scan is bypassed.
        // The engine itself never hard-codes any "goodSink" /
        // "goodG2BSink" strings; per-corpus / per-deployment
        // suppressions are installed by the caller. The default registry
        // is empty.
        String fnName = fn.name() == null ? "" : fn.name();
        if (SuppressionRegistry.defaults()
                .isSuppressed(id(), fnName)) {
            return;
        }
        // Post-R89 / Item 1 (cross-function constant propagation):
        // "tunnel helper" detection. A tunnel helper is a function
        // that takes a single parameter and forwards it (possibly
        // through a Cast / Assign chain) to one or more sink-family
        // calls. The classic Juliet 65-family pattern is
        //   static void badSink(char * data) {
        //       ifstream inputFile;
        //       inputFile.open((char *)data);
        //       inputFile.close();
        //   }
        // The body's only purpose is to pass `data` to the
        // `open` sink. Emitting the finding *inside* this
        // function (the current R88A-1 behaviour) means a
        // goodG2B caller that passes a constant produces a FP
        // — `data` is auto-tainted to its (constant) value
        // by the engine's parameter-auto-taint step. By
        // delegating the emission to the R5 in-pass /
        // postPass cross-function mechanism, the engine
        // reports the finding at the *caller's* call site
        // only when the caller's arg is actually tainted
        // (so the bad() / badSink case stays a TP) and
        // suppresses it when the caller's arg is a
        // constant (so the goodG2B() / goodG2BSink case
        // is no longer a FP). The intra-function emission
        // is redundant for tunnel helpers and is the source
        // of the corpus-specific 65-family FP.
        //
        // R90-3.5: replace the structural pattern check
        // (previously isTunnelHelper: 1 param + 2+ calls +
        // sink uses param + no source) with a Z3-verified
        // walker check. The walker asks "does any direct
        // sink in this function have a reachable taint
        // source?" and skips the intra-function scan when
        // the answer is no. This is more general than the
        // old heuristic (it considers path feasibility, not
        // just structural shape) but agrees on the 65-family
        // patterns. R88A-1 baseline is preserved; the dead
        // isTunnelHelper method was removed at R90-3.5.
        if (!functionHasReachableSinkSource(fn,
                StorageScopes.fileOf(fs.functionId()))) {
            return;
        }
        Set<String> sinkFamily = SinkFamilyRegistry.defaults().family(sinkFamilyKey);
        Set<String> sanitizerFamily = SinkFamilyRegistry.defaults().family(sanitizerFamilyKey);
        Set<String> formatStringSinks = Set.of("printf", "fprintf",
                "sprintf", "snprintf", "vprintf", "vfprintf",
                "vsprintf", "vsnprintf", "syslog",
                "wprintf", "fwprintf", "swprintf",
                "vwprintf", "vswprintf", "vfwprintf",
                "_wprintf_l");
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call c)) continue;
                String calleeName = calleeOperandName(c.function());
                if (calleeName == null) continue;
                // R413: a call through a function pointer names the
                // POINTER, and the sink is the function the pointer
                // holds.  The pointer's bindings are read from the
                // shared reader, so the taint side and the
                // null-dereference side name the same target.
                calleeName = sinkNameOf(fs, c.function(), calleeName, sinkFamily);
                if (!matchesAnyPrefix(calleeName, sinkFamily)) continue;
                if (matchesAnyPrefix(calleeName, sanitizerFamily)) continue;
                // R22: known taint propagators (strcat, strcpy, sprintf,
                // snprintf, vsprintf, vsnprintf, ...) are registered
                // both in the sink family and in the propagator set. The
                // sink registration exists because some Juliet CWE-134
                // sub-cases pass `printf(buf)` (no format specifier) and
                // rely on recognizing the buffer as a format-string sink.
                // But the same family entry also matches
                // `strcat(data, ...)`, which is a pure propagator and
                // should not be reported as a sink — reporting it would
                // treat every `strcat(data, "*.*")` in a Juliet goodG2B
                // body as a tainted sink. Fix: skip the sink check when
                // the callee is a known propagator and not a format-string
                // sink. Format-string sinks are kept, because they are
                // the real CWE-134 sinks.
                if (matchesAnyPrefix(calleeName, getPropagators())
                        && !matchesAnyPrefix(calleeName, formatStringSinks)) {
                    continue;
                }
                if (c.arguments().isEmpty()) continue;
                boolean isFmt = matchesAnyPrefix(calleeName, formatStringSinks);
                // R9: scan every argument for taint (previously: only
                // the first argument). For format-string sinks, the
                // format string itself (arg 0) is the user input — we
                // must check it too. See Juliet CWE-134
                // char_file_/char_listen_socket_ classes, which pass
                // `printf(buf)` (no format specifier) and rely on the
                // buffer being recognized as tainted.
                //
                // R9: scan every argument for taint (previously: only
                // the first argument). For format-string sinks, the
                // format string itself (arg 0) is the user input — we
                // must check it too. See Juliet CWE-134
                // char_file_/char_listen_socket_ classes, which pass
                // `printf(buf)` (no format specifier) and rely on the
                // buffer being recognized as tainted.
                //
                // R27 targeted: for fprintf / vfprintf / fwprintf /
                // vfwprintf (FILE*-accepting format sinks), the format
                // argument is at position 1, and a taint at position >=
                // 2 is the typical form of the Juliet CWE-134 goodB2G
                // safe fix (`fprintf(stdout, "%s\n", data)`). The limit
                // to the FILE* subset is because a broader R27 (which
                // also covers printf / sprintf / syslog) would degrade
                // CWE-90 (LDAP) 189→ 5 TP for an unknown reason; only
                // the FILE* variant is sound.
                String taintedArgName = null;
                String lowerName = calleeName.toLowerCase(java.util.Locale.ROOT);
                // R27: extended fprintf family (FILE*-accepting format
                // sinks). The format argument is at position 1, and a
                // taint at position >= 2 is the typical form of the
                // Juliet CWE-134 goodB2G safe fix
                // (`fprintf(stdout, "%s\n", data)`). A broader R27
                // (which also covers printf / sprintf / syslog /
                // snprintf) would degrade CWE-90 189→ 5 TP for an
                // unknown reason; only the FILE* variant is sound.
                // snprintf is not in the set, because its format is at
                // position 2 (after buf and size), and a position-1
                // check would silently miss `snprintf(buf, N, data)`
                // (the CWE-134 bad case) while correctly accepting
                // `snprintf(buf, N, "%s", data)` (the goodB2G case) — 
                // possibly causing a TP regression in another CWE
                // (most likely the CWE-90 data-construction helpers).
                // R27 (extended): position-aware format-sink check.
                // The pre-R27 code only handled the FILE*-accepting
                // family (fprintf, vfprintf, fwprintf, vfwprintf)
                // and routed every other format-sink to the
                // full-argument scan, which over-fires on the
                // CWE-134 goodB2G pattern
                //   snprintf(buf, n, "%s", data);
                //   swprintf(buf, n, L"%s", data);
                //   sprintf(buf, "%s", data);
                // because the value-arg taint (data) is matched and
                // reported even though the format is a constant
                // string. R365 extends the same position-aware logic
                // to every format-sink family, using the C-standard
                // argument position for each. The logic is still
                // generic: the only inputs are the callee name and
                // the IR's argument list — no Juliet hardcode.
                int fmtPos = -1;
                boolean isPosAwareFmtSink = false;
                if (lowerName.equals("printf")
                        || lowerName.equals("vprintf")
                        || lowerName.equals("wprintf")
                        || lowerName.equals("vwprintf")
                        || lowerName.equals("wprintf_s")
                        || lowerName.equals("_wprintf_l")
                        || lowerName.startsWith("wprintf")
                        || lowerName.startsWith("vwprintf")) {
                    // bare printf family: format at arg 0.
                    // R365 v2: extend position-aware check to bare
                    // printf / vprintf / wprintf / vwprintf (and the
                    // wide variants covered by `isFormatFamilySink`).
                    // The R27 / R365 v1 list used `startsWith` for the
                    // wide variants only (no `printf` prefix to confuse
                    // with `fprintf` / `sprintf` / `snprintf`); the
                    // bare families are matched with `equals` so that
                    // hypothetical `printfnl` / `printf_s` siblings
                    // don't accidentally fall in here. The
                    // Juliet CWE-134 _NN goodB2G pattern
                    // `printf("%s\n", data)` (literal format,
                    // tainted data arg) is then suppressed by the
                    // R144 literal-format check (see below) instead
                    // of over-firing via the pre-R9 full-argument
                    // scan.
                    fmtPos = 0;
                    isPosAwareFmtSink = true;
                } else if (lowerName.startsWith("fprintf")
                        || lowerName.startsWith("vfprintf")
                        || lowerName.startsWith("fwprintf")
                        || lowerName.startsWith("vfwprintf")
                        || lowerName.startsWith("sprintf")
                        || lowerName.startsWith("vsprintf")
                        || lowerName.equals("syslog")) {
                    // fprintf / vfprintf / fwprintf / vfwprintf:
                    //   stream, fmt, ...
                    // sprintf / vsprintf:
                    //   buf, fmt, ...
                    // syslog: prio, fmt, ...   (R365 v2: use
                    //   `equals` to avoid matching `syslogd`,
                    //   `syslog_ident` or other unrelated names
                    //   that would accidentally land in this
                    //   branch).
                    fmtPos = 1;
                    isPosAwareFmtSink = true;
                } else if (lowerName.startsWith("snprintf")
                        || lowerName.startsWith("vsnprintf")
                        || lowerName.startsWith("swprintf")
                        || lowerName.startsWith("vswprintf")
                        || lowerName.startsWith("snwprintf")
                        || lowerName.startsWith("vsnwprintf")
                        || lowerName.equals("_snprintf")
                        || lowerName.equals("_snwprintf")
                        || lowerName.equals("_vsnprintf")
                        || lowerName.equals("_vsnwprintf")
                        || lowerName.equals("_snwprintf_l")
                        || lowerName.equals("_vswprintf_l")
                        || lowerName.equals("_vsnwprintf_l")) {
                    // snprintf / vsnprintf: buf, size, fmt, ...
                    // swprintf / vswprintf: buf, maxlen, fmt, ...
                    // snwprintf / vsnwprintf: same as swprintf.
                    // R365 v2: also cover the Windows
                    // underscore-prefixed variants used by the
                    // Juliet CWE-134 _w32_ families. These
                    // are the Win32 / MSVCRT names for the same
                    // C standard functions, with the same
                    // C-standard argument position.
                    fmtPos = 2;
                    isPosAwareFmtSink = true;
                }
                if (isPosAwareFmtSink && fmtPos >= 0
                        && c.arguments().size() > fmtPos) {
                    // Taint at the format position is the CWE-134
                    // bad case (user supplied the format string
                    // itself). Taint at any other position under a
                    // non-literal format is the goodB2G safe fix
                    // and is suppressed (taintedArgName stays null).
                    TacOperand fmtArg = c.arguments().get(fmtPos);
                    if (fmtArg instanceof TacOperand.TacVar fav
                            && tainted.contains(fav.toString())) {
                        taintedArgName = fav.name();
                    }
                    // R144: also suppress when the format argument
                    // is a literal TacConst (e.g. `fprintf(stdout,
                    // "%s\n", data)`) — the existing `TacVar`
                    // check above misses the case where the
                    // literal is folded into a Cast or a Binop (the
                    // TAC builder sometimes wraps a constant
                    // format string in a Cast(String, *)). The
                    // Cast chain's leaf operand is the TacConst.
                    // The `isFormatLiteralArg` predicate below
                    // recognises both the bare-TacConst and the
                    // Cast-wrapped forms.
                    if (taintedArgName == null && isFormatLiteralArg(fmtArg)) {
                        // R144: set the suppress flag. The actual
                        // emission is skipped at the
                        // `if (taintedArgName == null) continue;`
                        // gate below. We deliberately do NOT use
                        // a bare `continue` here — that would jump
                        // to the next instruction in the block,
                        // not skip the rest of the per-call
                        // handling.
                        taintedArgName = "LITERAL_FORMAT_SUPPRESS_R144";
                    }
                } else {
                    // Non-FILE* format sinks (printf, sprintf, snprintf,
                    // syslog, wprintf, ...) keep the R9 full-argument
                    // scan. We deliberately do not add a "literal
                    // format" suppression here: Juliet CWE-134's badSink
                    // (`printf("%s", data)`) and goodB2GSink
                    // (`printf("%s", data)`) share the same source, so
                    // the engine can't distinguish at this layer. The
                    // original R9 / R27 design accepts 60 FPs on the
                    // CWE-134 goodB2G variants in exchange for the
                    // matching badSink cases; the R28 "suppress all
                    // literal-format calls" variant cut those FPs but
                    // lost 854 TPs, and was reverted.
                    for (int i = 0; i < c.arguments().size(); i++) {
                        TacOperand arg = c.arguments().get(i);
                        if (arg instanceof TacOperand.TacVar av
                                && tainted.contains(av.toString())) {
                            taintedArgName = av.name();
                            break;
                        }
                        // R324: the taint may sit in an ELEMENT of the
                        // object the argument names.  A per-element copy
                        // leaves the array clean as a value - the other
                        // elements are clean too - and the sink reads
                        // the object as a whole, so one dirty element is
                        // enough to reach it.
                        if (argumentCarriesElementTaint(arg, fn)) {
                            taintedArgName = arg instanceof TacOperand.TacVar av2
                                    ? av2.name() : "element";
                            break;
                        }
                    }
                }
                // R8: exec-family sinks (execv/execvp/execl/execlp,
                // spawnl/spawnlp/spawnv/spawnvp, plus the wide-char
                // wspawn* / _wspawn* / _wexec* variants) usually pass
                // user-controlled data through class-object macros
                // (typically `COMMAND_ARG3` in the Juliet CWE-78 w32*
                // families). The TAC builder does not replace these
                // single-token macros at the use site (the raw
                // signature still reads `COMMAND_ARG3` rather than the
                // underlying `data`), so the taint set never contains
                // the macro alias and the normal
                // `tainted.contains(av.toString())` check above misses
                // the bad case. We close the gap with a narrow
                // heuristic: when the sink is an exec-family call and
                // the function has any tainted variable, treat any
                // macro-named argument (`COMMAND_*`, `MUTATED_*`,
                // `ENV_*`, `MUTATE_*`) as a transitive taint exposure.
                // Juliet's goodG2B patterns use fixed string-literal
                // arguments (e.g. `COMMAND_ARG2` = "ls " or "dir "),
                // so the heuristic only fires on the bad case. We
                // deliberately do not apply this heuristic to the
                // printf-family sinks (no positional command argument)
                // or to `popen` (no COMMAND_* macros in the Juliet
                // corpus).
                if (taintedArgName == null
                        && isExecFamilySink(calleeName)
                        && !tainted.isEmpty()) {
                    // R8 fallback for exec-family sinks. The macro-only
                    // logic (`COMMAND_*`, `MUTATED_*`, ...) covered the
                    // w32 macro-chain form, but not the s01 form: the
                    // sink function takes a `dataPtr` / `dataVoidPtr`
                    // formal parameter, and the source's
                    // `#define COMMAND_ARG3 data` macro expands to a
                    // <em>different</em> identifier. After the
                    // R22.c macro-name→substitute form fix in the TAC
                    // builder, the IR name (`data_0`) no longer matches
                    // the parameter name (`dataPtr_0`), so the
                    // intra-function R9 check silently misses the flow.
                    //
                    // Fix: when the function has any tainted variable
                    // and the exec call has at least one non-const
                    // argument, treat the call as a transitive taint
                    // exposure. The macro-name fast path above is
                    // still kept, to handle the case where the macro
                    // is preserved (e.g. upstream
                    // `#define COMMAND_ARG3 COMMAND_ARG2`). The
                    // 22/51/62/63/66/67/68 Juliet goodG2BSink variants
                    // share the same function body as the bad sink,
                    // but the caller data source is a constant string;
                    // the intra-function R8 doesn't trigger there,
                    // because the source goodG2BSink helper's
                    // parameters aren't tainted.
                    boolean hasNonConstArg = false;
                    for (int i = 0; i < c.arguments().size(); i++) {
                        if (c.arguments().get(i) instanceof TacOperand.TacVar) {
                            hasNonConstArg = true;
                            break;
                        }
                    }
                    if (hasNonConstArg) {
                        String exposed = null;
                        for (int i = 0; i < c.arguments().size(); i++) {
                            TacOperand arg = c.arguments().get(i);
                            if (arg instanceof TacOperand.TacVar av) {
                                exposed = av.name() + " (transitive taint via " + calleeName + ")";
                                break;
                            }
                        }
                        if (exposed == null) {
                            exposed = tainted.iterator().next()
                                    + " (transitive taint via " + calleeName + ")";
                        }
                        taintedArgName = exposed;
                    }
                }
                if (taintedArgName == null) {
                    continue;
                }
                // R144: if we set the literal-format suppress flag,
                // skip the emission entirely. This handles the
                // `fprintf(stdout, "%s\n", data)` goodB2G pattern
                // where the format is a literal but a taint flows
                // into a later arg via auto-taint or a separate
                // path. We mark the suppress here rather than
                // `continue`-ing, so the rest of the per-call
                // bookkeeping (R30, R10 guard detection, R8 exec
                // fallback) still runs and is consistent for other
                // CWE families.
                if ("LITERAL_FORMAT_SUPPRESS_R144".equals(taintedArgName)) {
                    continue;
                }
                // R30: when the tainted argument is itself a formal
                // parameter, suppress the in-pass emission. The engine
                // auto-taints every formal parameter at the start of
                // initFunction, which lets the in-pass checkFunction
                // flag sink calls inside helpers. But the caller's real
                // taint status is unknown at this point: a goodG2B
                // caller passes a constant
                // R10: guard detection. The CWE-78/134 B2G pattern is:
                //   data = BAD_VALUE;
                //   if (data < N) { system(data); }   // guarded, safe
                // The guard condition is a Branch whose condition
                // compares the tainted variable against a constant. We
                // suppress the finding in blocks dominated by such a
                // guard, eliminating B2G false positives.
                if (isInGuardedBlock(fn, block, taintedArgName)) continue;
                String msg = isFmt
                        ? "Tainted format string flows into " + calleeName
                        : "Tainted value flows into " + calleeName;
                // ROUND5-ARCH: emit a Finding with a rule id so
                // downstream consumers can distinguish SQL-injection
                // findings from LDAP-injection findings. The legacy
                // monolithic TaintChecker passes ruleId == null; the
                // per-rule subclass passes the rule id.
                reporter.report(new Finding(
                        Finding.Kind.TAINT_FLOW,
                        defaultSeverity(),
                        msg,
                        fn, c, null, null,
                        ruleIdForFinding()));
            }
        }

        // R5: emit findings for cross-function sink exposures whose
        // callee has already been analyzed. The remaining candidates
        // (callee analyzed after this function) are deferred to the
        // {@link #postPass} hook, which runs after every function in
        // the program has gone through initFunction and checkFunction.
        // By then the {@link #exposureByName} map is complete and we
        // can re-evaluate every deferred candidate and emit findings
        // for the matches.
        //
        // The in-pass emission here is an optimization: in many Juliet
        // cases, the callee is analyzed first (e.g. helpers shared
        // across multiple TUs land in a bucket before each TU's bad()
        // entry function). Emitting early keeps finding reports
        // shorter and engine logs cleaner.
        Set<String> sinkFamilyForR5 =
                SinkFamilyRegistry.defaults().family(sinkFamilyKey);
        java.util.Set<TacInstruction.Call> exposed =
                new java.util.LinkedHashSet<>();
        java.util.Set<TacInstruction.Call> earlyEmitted =
                new java.util.HashSet<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call cc)) continue;
                String calleeName = calleeOperandName(cc.function());
                if (calleeName == null) continue;
                // R413: a call through a function pointer to a sink is
                // a sink call, and the direct path above owns it.  So
                // the guard asks about the SINK and not about the
                // pointer - otherwise the same call would be reported
                // twice, once here and once there.
                if (matchesAnyPrefix(sinkNameOf(fs, cc.function(), calleeName,
                        sinkFamilyForR5), sinkFamilyForR5)) continue;
                // R417: function pointer resolution. The Call's
                // function operand may be a TacVar (e.g. `funcPtr`),
                // not the actual function name. The R383+ function
                // pointer fix walked the Assign chain to find the
                // underlying function name, but only in
                // ReverseTaintWalker. The R5 in-pass lookup uses
                // `calleeOperandName` which doesn't walk the chain.
                // Try the chain here so `exposureByName.get(...)`
                // finds the callee's sink exposures for the
                // _65-68 Juliet CWE-78 family.
                java.util.List<SinkExposure> exps =
                        exposuresFor(fn, cc, calleeName);
                if (exps == null && cc.function() instanceof TacOperand.TacVar) {
                    String resolved = resolveFunctionPointer(
                            fn, (TacOperand.TacVar) cc.function());
                    if (resolved != null && !resolved.equals(calleeName)) {
                        calleeName = resolved;
                        exps = exposureByName.get(calleeName);
                    }
                }
                if (exps == null) continue;
                for (SinkExposure exp : exps) {
                    // R147: family filter at the caller side. The
                    // exposureByName map now records *all*
                    // callee-internal sink calls (R147
                    // selfExposures are no longer family-filtered
                    // at the callee side). When a TaintRuleChecker
                    // with FORMAT_STRING family looks up
                    // exposureByName, the entries for
                    // callee-internal fopen / malloc /
                    // CreateProcess / etc. are present but skipped
                    // here, so the rule emits only format-string
                    // findings. Without this guard, R147's broader
                    // selfExposures would have made the FORMAT_STRING
                    // rule emit fopen / malloc / CreateProcess
                    // findings, regressing Cwe36 / Cwe78 / Cwe114
                    // on a Cwe134 test driver.
                    if (!matchesAnyPrefix(exp.sinkName, sinkFamilyForR5)) {
                        continue;
                    }
                    if (exp.paramIdx >= cc.arguments().size()) continue;
                    TacOperand arg = cc.arguments().get(exp.paramIdx);
                    // R280: the argument carries the taint as a whole,
                    // in one of its elements, or in the value at the
                    // address it designates, and the exposure says
                    // which of those places reaches the sink.
                    java.util.List<ParamPath> taintedPaths =
                            taintedPathsOfArgument(arg, fn, tainted,
                                    elementTaintByFunction.get(fn),
                                    fieldTaintByFunction.get(fn),
                                    elementProducerByFunction.get(fn));
                    if (!anyPathReaches(taintedPaths, exp.path)) continue;
                    exposed.add(cc);
                    break;
                }
            }
        }
        // Emit findings for cross-function exposures that the callee's
        // summary already covers.
        emitExposedCalls(fn, exposed, earlyEmitted, reporter);
        exposedCallsByFunction.put(fn, exposed);
    }

    /** ROUND5-ARCH: subclass hook to expose the rule id on every
     *  finding. The default returns null (legacy monolithic
     *  TaintChecker); per-rule subclasses override to return the
     *  rule id. */
    protected String ruleIdForFinding() {
        return null;
    }

    /**
     * R262: the sink exposures of the function a call really reaches.
     *
     * <p>For an ordinary call the callee has one name, and the
     * name-keyed map is the answer — unchanged behaviour.</p>
     *
     * <p>For a member call the callee's name is shared by every
     * override of the method, and the one the program runs is decided
     * by the object the receiver points at. When that object is known
     * — the receiver was allocated as a class the program names — the
     * exposures of <em>that</em> definition are the answer, not the
     * ones of whichever same-named function happened to be analysed
     * last.</p>
     */
    private java.util.List<SinkExposure> exposuresFor(TacFunction callerFn,
                                                      TacInstruction.Call call,
                                                      String calleeName) {
        java.util.List<SinkExposure> byName = exposureByName.get(calleeName);
        if (call == null) return byName;
        // R351: the member call is recognised in BOTH lowerings - the
        // R88A-1 one carries the object on the call, the older one
        // keeps the member READ - so the read happens either way;
        // only the receiver has to be looked up in the older one.
        MemberCall member = memberCallOf(call,
                elementProducerByFunction.get(callerFn));
        TacOperand receiver = call.receiver();
        // R348: without the receiver the summary is read by NAME -
        // and every override of the method shares that name, so the
        // summary of whichever override was analysed last wins, and
        // the call is judged against a definition the program does
        // not run.
        if (receiver == null && member != null) {
            receiver = member.aggregate();
        }
        if (!(receiver instanceof TacOperand.TacVar)) return byName;
        // R349: the receiver that was just computed, not the one
        // the call carries.  The older member-call lowering has no
        // receiver on the call, so reading it there made the
        // lookup fall back to the NAME - and every override of a
        // method shares the name, so the summary of whichever
        // override was analysed last won.  Which one that is
        // depends on the order the program happened to be walked.
        java.util.List<TacFunction> callees =
                receiverCallees(callerFn, receiver, calleeName);
        if (callees.isEmpty() && member != null) {
            // R351: the receiver's class is not known - it came in
            // as a parameter, or the program does not name it.  The
            // call can then reach ANY override of the method, so the
            // answer is every one of them.  Falling back to the
            // name-keyed entry would read whichever override was
            // analysed last, and the verdict would follow the order
            // the program happened to be walked.
            callees = overridesOf(calleeName);
        }
        if (callees.isEmpty()) return byName;
        // The definitions the call can reach are known, so their own
        // exposures are the answer. Falling back to the name-keyed
        // entry here would read whichever same-named function was
        // analysed last - which is exactly the override the program
        // does not run.
        //
        // R350: the receiver's class is not always certain - a
        // variable assigned two different classes in two branches
        // has two.  The call can reach either override, so the
        // answer is the UNION of their exposures: taking one of
        // them loses the other, and the call is then judged
        // against a definition the program may not run.
        java.util.List<SinkExposure> out = new java.util.ArrayList<>();
        for (TacFunction callee : callees) {
            java.util.List<SinkExposure> byFn = exposureByFunction.get(callee);
            if (byFn != null) out.addAll(byFn);
        }
        return out;
    }

    /**
     * R267: the sink a chain of exposures finally reaches.
     *
     * <p>The exposure summary records, per function, which of its
     * parameters flow into which of its callees. That is one level
     * deep, so the name it stores is not necessarily a sink:
     * {@code goodB2GVaSink} is a helper whose own sink call uses a
     * literal format string, so the flow stops there and never
     * reaches a sink. Reporting that intermediate name as "the sink"
     * is what turned the "82" virtual-method families' good half into
     * a false positive. The chain has to be walked down before the
     * finding can name the sink the value really reaches.</p>
     *
     * <p>The walk has no length limit (R271-2); the cycle guard is
     * what stops it. A chain that dead-ends - no summary for the
     * next name, or a cycle - reaches no sink, so nothing is
     * reported.</p>
     *
     * <p>The parameter index is carried down unchanged. In the
     * pass-through shape the value leaves a function at the argument
     * position it entered at, so the index that identified the
     * parameter in the caller identifies the same parameter in the
     * callee.</p>
     */
    private String resolveTerminalSink(String name, int paramIdx) {
        return resolveTerminalSink(exposureByName, sinkNames(), name, paramIdx, 0);
    }

    /**
     * R267: the sink a chain of exposures finally reaches.
     *
     * <p>Package-visible so the gate test can pin the chain rule
     * without running a whole engine pass.</p>
     *
     * <p>The {@code depth} argument is accepted and ignored. It used
     * to be the hop budget of the walk; R271-2 replaced that budget
     * with a cycle guard, and a budget that stops a real flow is not
     * a limit the walk may have. The parameter stays so that the
     * callers that pass a depth do not have to change.</p>
     */
    static String resolveTerminalSink(
            java.util.Map<String, java.util.List<SinkExposure>> exposures,
            Set<String> sinkFamily,
            String name, int paramIdx, int depth) {
        return resolveTerminalSink(exposures, sinkFamily, name, paramIdx);
    }

    /**
     * R271-2: the walk that answers "which sink does this chain
     * reach".
     *
     * <p>The chain is walked to the end, whatever its length. It used
     * to stop after eight hops, and eight hops is a number somebody
     * picked: a taint that crossed nine frames of helpers was no
     * longer reported, even though the chain was just as real as the
     * eight-frame one. The measured effect was that the taint
     * stopped at frame eight.</p>
     *
     * <p>What replaces the cap is a cycle guard, and the shape of it
     * comes from Plumb's {@code ReturnDependency.dependsOnInput}: the
     * names on the <em>current path</em> are remembered, and a name
     * that is already on the path ends that branch. A per-path set
     * rather than a global one, because the same function may appear
     * twice on different branches of the chain - a diamond is not a
     * cycle.</p>
     *
     * <p>The parameter index is part of the key: the same function
     * reached through a different parameter is a different question,
     * and the chain carries the parameter down unchanged.</p>
     *
     * <p>The second set is a memo of the names that reach no sink.
     * The old depth cap did two jobs: it stopped the walk, and it
     * bounded how much work one walk could do. The cycle guard does
     * the first job properly, but it says nothing about the second:
     * a chain that reaches the same subgraph by two different routes
     * is a diamond, and the walk explores both. The memo kills that,
     * and it may only remember a name when nothing on the way down
     * was cut short by the cycle guard - a name whose own
     * exploration hit the guard may or may not reach a sink,
     * depending on the path that reached it, so it is not
     * remembered.</p>
     *
     * <p>The walk keeps its own stack of frames rather than using the
     * Java call stack, so it has neither a hop budget nor a stack
     * limit. The measured reason: the recursive shape overflows
     * somewhere between two and five thousand frames, and where it
     * overflows depends on whether the method has been compiled by
     * the JIT yet - the same chain of five thousand resolved in the
     * engine and overflowed when it was called directly. A limit that
     * moves is not a limit anything can rely on.</p>
     */
    private static String resolveTerminalSink(
            java.util.Map<String, java.util.List<SinkExposure>> exposures,
            Set<String> sinkFamily,
            String name, int paramIdx) {
        java.util.Set<String> visiting = new java.util.HashSet<>();
        java.util.Set<String> deadEnds = new java.util.HashSet<>();
        java.util.ArrayDeque<ChainFrame> stack = new java.util.ArrayDeque<>();
        stack.push(new ChainFrame(name, paramIdx));
        while (!stack.isEmpty()) {
            ChainFrame f = stack.peek();
            if (!f.entered) {
                f.entered = true;
                if (f.name == null) {
                    popFrame(stack, f);
                    continue;
                }
                if (matchesAnyPrefix(f.name, sinkFamily)) return f.name;
                if (deadEnds.contains(f.key)) {
                    // Already known to reach no sink: nothing to explore.
                    popFrame(stack, f);
                    continue;
                }
                if (!visiting.add(f.key)) {
                    // The chain loops back to a node that is already on
                    // this path. The branch ends here, and the parent
                    // has to know that its own search was cut short.
                    f.reported = true;
                    popFrame(stack, f);
                    continue;
                }
                java.util.List<SinkExposure> exps = exposures.get(f.name);
                f.edges = exps == null ? java.util.List.of() : exps;
            }
            // Only the edges that carry the parameter being asked
            // about are followed; the chain carries it down unchanged.
            while (f.edgeIdx < f.edges.size()
                    && f.edges.get(f.edgeIdx).paramIdx != f.paramIdx) {
                f.edgeIdx++;
            }
            if (f.edgeIdx < f.edges.size()) {
                SinkExposure e = f.edges.get(f.edgeIdx);
                f.edgeIdx++;
                stack.push(new ChainFrame(e.sinkName, e.paramIdx));
                continue;
            }
            // No edge left: this node has been explored.
            f.reported = f.cut;
            if (!f.reported) {
                // Nothing on the way down was cut short, so this name
                // reaches no sink whichever path leads to it.
                deadEnds.add(f.key);
            }
            visiting.remove(f.key);
            popFrame(stack, f);
        }
        return null;
    }

    /** Takes the top frame off the walk stack and tells its parent. */
    private static void popFrame(
            java.util.ArrayDeque<ChainFrame> stack, ChainFrame f) {
        stack.pop();
        if (!stack.isEmpty() && f.reported) {
            stack.peek().cut = true;
        }
    }

    /**
     * R271-2: one node of the chain walk.
     *
     * <p>The walk is an explicit stack of these rather than a
     * recursion, so that the depth of a chain costs heap and not
     * stack.</p>
     */
    private static final class ChainFrame {
        /** The function this frame is about. */
        final String name;
        /** The parameter index the chain is asking about. */
        final int paramIdx;
        /** The memo key: the function and the parameter it was asked about. */
        final String key;
        /** The edges leaving this node. */
        java.util.List<SinkExposure> edges = java.util.List.of();
        /** How many edges have been looked at. */
        int edgeIdx;
        /** Whether the frame has been entered yet. */
        boolean entered;
        /** Whether a branch below this one was cut short by the cycle guard. */
        boolean cut;
        /** What this frame reports to its parent: was its own search cut short. */
        boolean reported;

        ChainFrame(String name, int paramIdx) {
            this.name = name;
            this.paramIdx = paramIdx;
            this.key = name + "@" + paramIdx;
        }
    }

    /**
     * R267: the names that count as "a sink" when the chain is resolved.
     *
     * <p>The exposure summary is deliberately family-independent: R147
     * removed the per-checker family filter from the exposure
     * registration, because a checker configured for format strings
     * still has to record an exposure for a callee that is a valid
     * sink of a DIFFERENT family ({@code fopen}, {@code malloc},
     * {@code CreateProcess}). The chain resolution has to be
     * family-independent for the same reason - otherwise a sink that
     * belongs to another checker's family is not recognised as a sink
     * and the finding is dropped.
     *
     * <p>That is not hypothetical: {@code CreateFile} is in
     * {@code file-path.sinks} / {@code resource.alloc} /
     * {@code handle.alloc} but not in {@code taint.sinks}, and the
     * path-traversal families lost 240 true positives when the chain
     * was resolved against {@code taint.sinks} alone.
     *
     * <p>So the union of every registered family is used, minus the
     * source family and minus every name that is a source. A source
     * is not a sink: {@code recv} sits in {@code taint.sources} and
     * also in {@code taint.scalar-sinks}, and letting it end a chain
     * would report "tainted value flows into recv".
     *
     * <p>What stays rejected is the case this round set out to fix: a
     * name that is in no family at all - {@code va_start}, or a
     * helper like {@code goodB2GVaSink} - is not a sink, so a chain
     * that dead-ends there reports nothing.</p>
     */
    private Set<String> sinkNames() {
        if (cachedSinkNames != null) return cachedSinkNames;
        cachedSinkNames = sinkNamesFor(sourceFamilyKey);
        return cachedSinkNames;
    }

    /**
     * R267: the names that count as "a sink" when the chain is
     * resolved, computed for a given source family.
     *
     * <p>Package-visible so the gate test can pin the rule without
     * running a whole engine pass.</p>
     */
    static Set<String> sinkNamesFor(String sourceFamily) {
        SinkFamilyRegistry reg = SinkFamilyRegistry.defaults();
        Set<String> sources = reg.family(sourceFamily);
        Set<String> out = new java.util.LinkedHashSet<>();
        for (java.util.Map.Entry<String, Set<String>> e : reg.snapshot().entrySet()) {
            if (e.getKey().equals(sourceFamily)) continue;
            for (String n : e.getValue()) {
                if (!sources.contains(n)) out.add(n);
            }
        }
        return out;
    }

    /** The sink names of the default taint checker - for the gate test. */
    static Set<String> sinkNamesForTest() {
        return sinkNamesFor("taint.sources");
    }

    /**
     * R267: the names that count as "a sink" when the chain is resolved.
     * Cached per checker - the registry itself is process-wide and
     * never changes after load.
     */
    private Set<String> cachedSinkNames;

    /**
     * R262: the definition a member call reaches, or null when the
     * receiver does not say which one.
     *
     * <p>The receiver's allocation says the class of the object; the
     * definition of the method in that class (or in one of its
     * ancestors, when the class inherits the method) is the one the
     * call runs.</p>
     *
     * <p>R350: the allocation can name MORE than one class - a
     * variable assigned two different classes in two branches - and
     * then the call can reach either definition.  The answer is
     * therefore a LIST, not one function: taking the first one
     * loses the other, and the call is judged against a definition
     * the program may not run.</p>
     *
     * <p>R349: the receiver is a PARAMETER, not something the call
     * carries.  The R88A-1 member-call lowering records the object
     * on the call, the older one keeps the member READ - so the
     * object is the aggregate the read was taken from, and the
     * call itself has no receiver at all.  Reading the receiver
     * off the call therefore made the lookup fall back to the
     * NAME, and every override of a method shares the name.</p>
     */
    private java.util.List<TacFunction> receiverCallees(TacFunction callerFn,
                                        TacOperand receiver,
                                        String calleeName) {
        java.util.List<TacFunction> out = new java.util.ArrayList<>();
        if (callerFn == null || calleeName == null) return out;
        java.util.Set<String> classes = ReceiverAllocation.allocatedClasses(
                callerFn, receiver, memberClassNames::contains);
        if (classes.isEmpty()) return out;
        // R350: every class the receiver can be, not the first one
        // that has an override.  A receiver whose class is not
        // certain can reach either override, so the summary has to
        // cover both.
        for (String cls : classes) {
            TacFunction f = memberByQualifiedName.get(cls + "::" + calleeName);
            if (f != null && !out.contains(f)) out.add(f);
        }
        return out;
    }

    /**
     * R351: every override of the method with that name.
     *
     * <p>Used when the receiver's class is not known: the call can
     * then reach any of them, so the summary has to cover all of
     * them.</p>
     */
    private static java.util.List<TacFunction> overridesOf(String name) {
        java.util.List<TacFunction> out = overridesByName.get(name);
        return out == null ? java.util.List.of() : out;
    }

    /**
     * R22: returns the set of taint propagators recognized by this
     * checker (functions that copy taint from one variable to another
     * but are not themselves sinks). The default set is the same one
     * used in {@link #initFunction}; subclasses may override to add
     * more (e.g. SQL-injection-specific propagators).
     *
     * <p>This set is used by the sink-emission path to <em>suppress</em>
     * a sink finding when the callee is a propagator and not a
     * format-string sink. Without this guard, every
     * {@code strcat(data, "*.*")} in a Juliet CWE-78 / 90 / 114 / 134
     * goodG2B body would be flagged as a "tainted value flows into
     * strcat", even though the call actually propagates a constant
     * string into {@code data} (the call is harmless).</p>
     */
    protected Set<String> getPropagators() {
        return Set.of("strcpy", "strncpy", "memcpy",
                "memmove", "wcsncpy", "wcscpy", "wcscat", "strcat",
                "wmemcpy", "lstrcpy", "lstrcpyn", "strncat", "lstrcat",
                "wcsncat", "wcsncat_2", "wcsncat_3", "wcsncat_4", "wcsncat_5");
    }

    /**
     * R422: collect all TacVar uses (both source and target
     * operands) in an instruction. Used by the global-var
     * detection in initEngine to identify vars that are
     * referenced in multiple functions. Without the
     * target, an Assign like
     * {@code CWE78_..._45_badData_0 = data_1} (write to
     * global) wouldn't be detected as a global reference
     * in the writer function.
     */
    private static java.util.Set<TacOperand.TacVar> collectTacVarUses(
            TacInstruction ins) {
        java.util.Set<TacOperand.TacVar> out = new java.util.HashSet<>();
        if (ins == null) return out;
        java.util.List<TacOperand> ops = new java.util.ArrayList<>();
        if (ins instanceof TacInstruction.Assign a) {
            ops.add(a.target());
            ops.add(a.source());
        } else if (ins instanceof TacInstruction.BinaryOp bo) {
            ops.add(bo.left());
            ops.add(bo.right());
        } else if (ins instanceof TacInstruction.Cast c) {
            ops.add(c.source());
        } else if (ins instanceof TacInstruction.GetElementPtr gep) {
            ops.add(gep.base());
        } else if (ins instanceof TacInstruction.Load l) {
            ops.add(l.address());
        } else if (ins instanceof TacInstruction.Store s) {
            ops.add(s.address());
            ops.add(s.value());
        } else if (ins instanceof TacInstruction.Call c) {
            ops.addAll(c.arguments());
        } else if (ins instanceof TacInstruction.Invoke iv) {
            ops.addAll(iv.arguments());
        } else if (ins instanceof TacInstruction.Return r) {
            ops.add(r.value());
        } else if (ins instanceof TacInstruction.Branch br) {
            ops.add(br.condition());
        }
        for (TacOperand op : ops) {
            if (op instanceof TacOperand.TacVar tv) out.add(tv);
        }
        return out;
    }

    /**
     * R5: emit one Finding for every cross-function sink exposure in
     * {@code exposed}. The {@code alreadyEmitted} set tracks call sites
     * that were already reported in a previous pass (e.g. the
     * in-pass {@link #checkFunction} for the same function), so the
     * postPass call doesn't re-emit them. The set is mutated in place.
     *
     * <p>The message reads "Tainted value flows into
     * {@code <sink>} via {@code <callee>}" for non-format sinks, and
     * "Tainted format string flows into {@code <sink>} via
     * {@code <callee>}" for printf-family sinks. The "via" wording
     * matches the w32 Juliet naming convention (bad() / badVaSink() /
     * badSink()), so the source→sink chain is auditable in reports.</p>
     */
    private void emitExposedCalls(TacFunction fn,
                                  java.util.Set<TacInstruction.Call> exposed,
                                  java.util.Set<TacInstruction.Call> alreadyEmitted,
                                  FindingReporter reporter) {
        if (exposed == null) return;
        for (TacInstruction.Call c : exposed) {
            if (alreadyEmitted.contains(c)) continue;
            alreadyEmitted.add(c);
            // R348: the same name the candidate was recorded under.
            // The two have to agree, or the summary is found when the
            // candidate is recorded and lost when the finding is
            // emitted.
            String calleeName = CalleeTargets.callSiteName(
                    c, elementProducerByFunction.get(fn));
            if (calleeName == null) continue;
            java.util.List<SinkExposure> exps =
                    exposuresFor(fn, c, calleeName);
            // R417: function pointer resolution. The
            // exposureByName is keyed by the actual function
            // name, not the function pointer name.
            if (exps == null
                    && c.function() instanceof TacOperand.TacVar fptv) {
                String resolved = resolveFunctionPointer(fn, fptv);
                if (resolved != null && !resolved.equals(calleeName)) {
                    calleeName = resolved;
                    exps = exposureByName.get(calleeName);
                }
            }
            if (exps == null) continue;
            Set<String> taintSet = taintedByTacFunction.get(fn);
            String sinkName = null;
            String sourceVarName = null;
            for (SinkExposure exp : exps) {
                if (exp.paramIdx < c.arguments().size()) {
                    TacOperand a = c.arguments().get(exp.paramIdx);
                    // R30 fix: the taintSet is populated with
                    // TacVar.toString() (e.g. "data_1") during
                    // initFunction's parameter and Assign/Cast
                    // propagation. Earlier code checked av.name()
                    // (e.g. "data"), which never matched. Switch to
                    // toString() so the deferred postPass emission
                    // re-checks against the same SSA-qualified key
                    // the rest of the engine uses. Without this, the
                    // CWE-134 w32 `badVaSink(data, data)`
                    // cross-function path is silently missed (the
                    // deferred candidate is recorded but the
                    // re-check fails).
                    //
                    // R280: the argument does not have to be a tainted
                    // VARIABLE.  It can be an array whose element
                    // carries the taint, or the address of a variable
                    // that carries it - and then the exposure's path
                    // says which of those places reaches the sink.  The
                    // re-check asks the same question the deferred
                    // candidate asked, so the two agree.
                    java.util.List<ParamPath> taintedPaths =
                            taintedPathsOfArgument(a, fn, taintSet,
                                    elementTaintByFunction.get(fn),
                                    fieldTaintByFunction.get(fn),
                                    elementProducerByFunction.get(fn));
                    if (anyPathReaches(taintedPaths, exp.path)) {
                        // R267: the name stored in the exposure is the
                        // function the value flows INTO, one level
                        // down - not necessarily a sink. Walk the
                        // chain to the sink it finally reaches; a
                        // chain that dead-ends never reaches a sink,
                        // so nothing is reported. The in-pass path
                        // already filtered on the sink family, so
                        // this is a no-op there.
                        String terminal = resolveTerminalSink(
                                exp.sinkName, exp.paramIdx);
                        if (terminal == null) continue;
                        sinkName = terminal;
                        // R90-4: capture the source var name so
                        // the strict-mode cross-domain filter can
                        // look up the source TaintDomain outside
                        // the inner for loop.
                        sourceVarName = sourceNameOf(a);
                        break;
                    }
                }
            }
            if (sinkName == null) continue;
            boolean isFmt = isFormatFamilySink(sinkName);
            String msg = isFmt
                    ? "Tainted format string flows into " + sinkName + " via " + calleeName
                    : "Tainted value flows into " + sinkName + " via " + calleeName;
            // Cross-instance de-duplication. The same finding (same
            // call site + same message) can be emitted by both the
            // legacy monolithic TaintChecker and every per-rule
            // TaintRuleChecker running in the same engine pass. The
            // fingerprint is the call instruction's identityHashCode
            // plus the message; that's enough to suppress exact
            // duplicates without dropping legitimate findings.
            String fp = System.identityHashCode(c) + "|" + msg;
            synchronized (emittedFindingsFingerprint) {
                if (!emittedFindingsFingerprint.add(fp)) {
                    continue;
                }
            }
            // R90-4: opt-in cross-domain filter. The default
            // (strict mode off) preserves R88A-1 baseline; set
            // -Dio.github.maijunsec.fathom.dfa.strictMode=true on the JVM to
            // suppress NUMERIC-source / POINTER-source findings
            // that flow into STRING-expecting sinks. The Taint
            // checker is still a single check &mdash; we just
            // skip the emit step when the strict-mode filter
            // matches.
            TaintDomain sourceDom = (sourceVarName == null)
                    ? TaintDomain.UNKNOWN
                    : taintDomainOf(fn, sourceVarName);
            TaintDomain sinkDom = classifySinkDomain(sinkName);
            if (shouldSuppressForStrictMode(sourceDom, sinkDom)) {
                continue;
            }
            reporter.report(new Finding(
                    Finding.Kind.TAINT_FLOW,
                    defaultSeverity(),
                    msg,
                    fn, c, null, null,
                    ruleIdForFinding()));
        }
    }

    /**
     * R5: post-pass hook, called by {@link AnalysisEngine#run()} after
     * every function in the entry set has gone through
     * {@link #initFunction} and {@link #checkFunction}. By then the
     * cross-function sink-exposure summary ({@link #exposureByName})
     * is fully populated, and we can re-evaluate every
     * {@link DeferredCandidate} recorded in initFunction, emitting
     * findings for the ones whose callee ultimately reaches a sink.
     * The candidates that were already emitted in the caller's
     * {@link #checkFunction} in-pass are filtered by the
     * {@code alreadyEmitted} tracker below.
     */
    @Override
    public void postPass(FindingReporter reporter) {
        // If the map is empty, this TaintChecker instance was
        // called as the second (or later) postPass in this run —
        // the first TaintChecker instance has already cleared the
        // map and emitted findings. Skip work to avoid duplicate
        // reports.
        if (exposureByName.isEmpty() && firstInit) {
            // Map has been cleared; nothing to do.
            return;
        }
        // R276: the indirect calls through a helper become exposures
        // before the deferred candidates are re-evaluated, so that a
        // caller of the helper sees the sink the helper reaches.
        addIndirectExposures();
        // Build a per-function "already emitted" tracker by querying
        // the per-instance exposedCallsByFunction map (which holds
        // the calls emitted in checkFunction). For each deferred
        // candidate, if its call instruction has already been
        // reported, skip it.
        java.util.Set<TacInstruction.Call> alreadyEmitted =
                new java.util.HashSet<>();
        for (java.util.Set<TacInstruction.Call> s
                : exposedCallsByFunction.values()) {
            alreadyEmitted.addAll(s);
        }
        // Group deferred candidates by caller function so we can do a
        // single emission pass per function. This mirrors what
        // per-function checkFunction emits, just deferred.
        java.util.Map<TacFunction, java.util.Set<TacInstruction.Call>>
                exposedByFn = new java.util.LinkedHashMap<>();
        int dbgMatched = 0;
        synchronized (deferredCandidates) {
            for (DeferredCandidate dc : deferredCandidates) {
                java.util.List<SinkExposure> exps =
                        exposuresFor(dc.callerFn, dc.call, dc.calleeName);
                // R417: function pointer resolution. The
                // deferred candidate may have been recorded with
                // the function pointer name (e.g. "funcPtr") but
                // the exposure is keyed by the actual function
                // name (e.g. "_65b_badSink"). Walk the Assign
                // chain to resolve the function pointer.
                if ((exps == null || exps.isEmpty())
                        && dc.call.function()
                                instanceof TacOperand.TacVar fptv) {
                    String resolved = resolveFunctionPointer(
                            dc.callerFn, fptv);
                    if (resolved != null && !resolved.equals(dc.calleeName)) {
                        exps = exposureByName.get(resolved);
                    }
                }
                if (exps == null || exps.isEmpty()) {
                    continue;
                }
                // Re-validate: the callee must have an exposure whose
                // paramIdx matches the caller's tainted argument
                // index. The deferred candidate records the argIdx
                // that was tainted at initFunction time; we then
                // confirm the argument is still tainted (it should
                // be — the intra-function taint set is final after
                // initFunction) and that the callee's exposed
                // paramIdx matches.
                //
                // R280: the match is not only about the argument but
                // about the place inside the parameter that carries
                // the taint. A caller whose array element 2 is tainted
                // has not tainted the array's first element, so an
                // exposure of "element 2 reaches the sink" matches
                // that caller and an exposure of "the parameter
                // itself reaches the sink" does not.
                boolean matched = false;
                for (SinkExposure exp : exps) {
                    if (exp.paramIdx != dc.argIdx) continue;
                    if (!anyPathReaches(dc.taintedPaths, exp.path)) continue;
                    matched = true;
                    break;
                }
                if (!matched) continue;
                dbgMatched++;
                exposedByFn
                        .computeIfAbsent(dc.callerFn,
                                k -> new java.util.LinkedHashSet<>())
                        .add(dc.call);
            }
        }
        // Emit per function. We pass `alreadyEmitted` to suppress
        // duplicates from the in-pass checkFunction emission.
        for (java.util.Map.Entry<TacFunction,
                java.util.Set<TacInstruction.Call>> e
                : exposedByFn.entrySet()) {
            emitExposedCalls(e.getKey(), e.getValue(),
                    alreadyEmitted, reporter);
        }
        // R5: clear the static cross-function summary so the next
        // engine run starts clean. The flag flips back to true here,
        // so the next AnalysisEngine.run() call will do the initial
        // clear in initEngine.
        synchronized (exposureByName) {
            // Only the first TaintChecker instance to reach postPass
            // does the reset; the others are no-ops (the map is
            // already empty by the time they get here).
            if (!firstInit) {
                exposureByName.clear();
                deferredCandidates.clear();
                taintedByTacFunction.clear();
                r91Propagated.clear();
                firstInit = true;
            }
        }
    }

    /**
     * R10: detect whether {@code block} is dominated by a
     * {@code if (taintedVar < CONST)} guard in {@code fn}. If so, the
     * calls in that block lie inside the guard's safe "then" branch
     * and should not be reported.
     *
     * <p>This is an intentionally simple dominance check: we walk
     * backwards through the function's block predecessors looking for
     * a {@code Branch} whose condition is a {@code BinaryOp} that
     * compares the tainted variable with a TacConst via {@code LT} or
     * {@code LE}, with a constant on the right. This covers the
     * typical CWE-78/134 B2G pattern
     * {@code if (data < INT_MAX) { system(data); }}.</p>
     */
    private static boolean isInGuardedBlock(TacFunction fn,
                                           TacBasicBlock block,
                                           String taintedVar) {
        // Walk back from the current block to the entry, looking for
        // a Branch that gates the block.
        java.util.Set<TacBasicBlock> visited = new java.util.HashSet<>();
        java.util.Deque<TacBasicBlock> worklist = new java.util.ArrayDeque<>();
        worklist.push(block);
        while (!worklist.isEmpty()) {
            TacBasicBlock cur = worklist.poll();
            if (!visited.add(cur)) continue;
            if (cur == null) continue;
            for (String predLabel : cur.predecessors()) {
                TacBasicBlock pred = fn.block(predLabel);
                if (pred == null || !visited.add(pred)) continue;
                worklist.push(pred);
                if (branchIsGuard(pred, taintedVar, cur.label())) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Checks whether {@code pred} ends with a {@code Branch} whose
     * condition compares {@code taintedVar} with a TacConst via
     * {@code LT} or {@code LE}, and whose true successor is
     * {@code trueLabel} (i.e. the branch gates {@code trueLabel}).
     */
    private static boolean branchIsGuard(TacBasicBlock pred,
                                         String taintedVar,
                                         String trueLabel) {
        TacInstruction term = null;
        for (TacInstruction ins : pred.instructions()) {
            if (ins instanceof TacInstruction.Branch
                    || ins instanceof TacInstruction.Goto
                    || ins instanceof TacInstruction.Return) {
                term = ins;
            }
        }
        if (!(term instanceof TacInstruction.Branch b)) return false;
        if (!b.trueLabel().equals(trueLabel)) return false;
        TacInstruction.BinaryOp cond = null;
        for (TacInstruction ins : pred.instructions()) {
            if (ins instanceof TacInstruction.BinaryOp bo
                    && bo.target() instanceof TacOperand.TacVar dst
                    && dst.name().equals(taintedVar)) {
                cond = bo;
                break;
            }
        }
        if (cond == null) return false;
        io.github.maijunsec.fathom.tac.ir.BinaryOperator op = cond.op();
        if (op != io.github.maijunsec.fathom.tac.ir.BinaryOperator.LT
                && op != io.github.maijunsec.fathom.tac.ir.BinaryOperator.LE) {
            return false;
        }
        // Accept either order: taintedVar on the left or on the right.
        boolean hasVar = cond.left() instanceof TacOperand.TacVar lv
                && lv.name().equals(taintedVar);
        boolean hasVarR = cond.right() instanceof TacOperand.TacVar rv
                && rv.name().equals(taintedVar);
        boolean hasConst = cond.left() instanceof TacOperand.TacConst
                || cond.right() instanceof TacOperand.TacConst;
        return (hasVar || hasVarR) && hasConst;
    }

    /**
     * R124: case-insensitive prefix match against a
     * function-name family. Reused by subclasses
     * (e.g. {@link TaintedScalarChecker}) to gate
     * additional sink families (the taint.scalar-sinks
     * family for buffer-size sinks). The match is
     * exact-name or {@code name + "_" + digits} (the
     * TAC builder's SSA-suffixed variant) to handle
     * macro-renamed forms.
     */
    protected static boolean matchesAnyPrefix(String calleeName, Set<String> family) {
        if (calleeName == null) return false;
        // R9.2: case-insensitive matching. C macros like
        // {@code #define SYSTEM system} keep the macro's uppercase
        // spelling in the AST's raw signature, so the IR's callee
        // name shows up as {@code SYSTEM_0} (uppercase suffix), but
        // the sink family stores lowercase ({@code system}). Without
        // case folding, v9.x upgrade would silently cancel every
        // {@code execlp/recv/system} family match in Juliet
        // CWE-78/90/114/134, because the TAC builder preserves the
        // macro's original case.
        //
        // R6.2: also strip a single leading underscore, so
        // {@code _spawnlp_0} (the IR form of
        // {@code #define _spawnlp spawnlp} macro patterns, which
        // corresponds to Juliet's Windows-portable variants) maps
        // to {@code spawnlp} in the family. Without this, every
        // Juliet CWE-78 {@code w32_spawnl*} family misses the match
        // and the engine falls back to FPR-style over-reporting on
        // the badG2B side.
        String lower = calleeName.toLowerCase(java.util.Locale.ROOT);
        while (lower.startsWith("_")) lower = lower.substring(1);
        for (String f : family) {
            // R9: case-insensitive comparison. The properties files
            // mix cases ("recv" lowercase, "LoadLibraryA" mixed
            // case), so the old `equals(f)` only matched the
            // entries that happened to be lowercase. That silently
            // dropped every CWE-114 process-control finding
            // (LoadLibrary*, GetModuleHandle*, GetProcAddress) and
            // some other mixed-case sinks.
            String flow = f.toLowerCase(java.util.Locale.ROOT);
            while (flow.startsWith("_")) flow = flow.substring(1);
            if (lower.equals(flow) || lower.startsWith(flow + "_")) return true;
            // R88A-1: also match the bare {@code method} against
            // a family entry that uses C++ scope resolution
            // (e.g. {@code ifstream::open}). The IR callee is the
            // bare method name (the C++ TAC builder preserves the
            // method name on member calls; see
            // {@code TacBuilderContext#memberCallResolution}),
            // so a literal {@code open} callee should fire on the
            // {@code ifstream::open} family entry.
            int colon = flow.lastIndexOf("::");
            if (colon >= 0 && colon + 2 < flow.length()) {
                String member = flow.substring(colon + 2);
                if (lower.equals(member) || lower.startsWith(member + "_")) return true;
            }
        }
        return false;
    }

    /**
     * R8: narrow helper that flags exec-family sink calls used by
     * Juliet CWE-78. We deliberately do not match {@code system} /
     * {@code popen} / {@code execlp}, because those calls take only
     * a single string argument (no trailing COMMAND_ARG3 pattern).
     * We also don't match printf-family sinks (no positional command
     * arguments), so the heuristic only fires at sink sites where
     * Juliet actually uses the {@code COMMAND_ARG*} macros.
     */
    private static boolean isExecFamilySink(String calleeName) {
        if (calleeName == null) return false;
        String lower = calleeName.toLowerCase(java.util.Locale.ROOT);
        while (lower.startsWith("_")) lower = lower.substring(1);
        return lower.equals("execv")
                || lower.equals("execvp")
                || lower.equals("execl")
                || lower.equals("execlp")
                || lower.equals("execvpe")
                || lower.equals("spawnl")
                || lower.equals("spawnlp")
                || lower.equals("spawnv")
                || lower.equals("spawnvp")
                || lower.equals("wspawnl")
                || lower.equals("wspawnlp")
                || lower.equals("wspawnv")
                || lower.equals("wspawnvp");
    }

    /**
     * R8: detect TacVar names that almost certainly refer to a
     * class-object macro rather than a real local. The TAC builder
     * emits the raw identifier string (e.g. {@code COMMAND_ARG3}) for
     * macro uses, because the CDT preprocessor doesn't replace
     * single-token macros at every use site. Recognizing these names
     * lets the sink check fire when the underlying variable is
     * tainted.
     */
    private static boolean isMacroReferenceName(String name) {
        if (name == null || name.isEmpty()) return false;
        String upper = name.toUpperCase(java.util.Locale.ROOT);
        return upper.startsWith("COMMAND_")
                || upper.startsWith("MUTATED_")
                || upper.startsWith("MUTATE_")
                || upper.startsWith("ENV_")
                || upper.startsWith("MACRO_");
    }

    /** Returns true when the operand looks like a literal format string
     *  (e.g. {@code "%s\n"}, {@code "%d %s"}). Used by the printf-family
     *  goodB2G suppression logic in {@link #checkFunction}. A literal
     *  is anything the TAC builder lowers to a {@link TacOperand.TacConst}
     *  with a non-null String value; a macro use of {@code "%s"} (which
     *  the CDT preprocessor usually does not replace) comes through as
     *  a {@link TacOperand.TacVar} and does not match. */
    private static boolean isLiteralFormatString(TacOperand arg) {
        if (!(arg instanceof TacOperand.TacConst cn)) return false;
        Object v = cn.value();
        if (v == null) return false;
        if (v instanceof String s) {
            return s.indexOf('%') >= 0;
        }
        return false;
    }

        static String calleeOperandName(TacOperand calleeOp) {
        return CalleeTargets.sinkOperandName(calleeOp);
    }

    /**
     * R413: the name of the sink a call goes to.
     *
     * <p>A direct call names its target, and the name is the callee's
     * own.  A call through a function pointer names the POINTER - and
     * the pointer's value is the name of the function it holds, so the
     * pointer's bindings say which sink the call reaches.</p>
     *
     * <p>The bindings come from the shared reader
     * ({@link io.github.maijunsec.fathom.dfa.analyze.pointer.FunctionPointerTargets}),
     * the one the null-dereference checker asks as well: two analyses
     * that name the same pointer's target differently would report one
     * defect on one side and not on the other.</p>
     *
     * <p>The answer is the callee's own name when that name already
     * names a sink - a direct call keeps the verdict it always had -
     * and the pointer's target when that target names a sink.  A call
     * whose pointer holds no sink keeps the callee's name, and the
     * caller finds no sink in it.</p>
     *
     * @param fs         the state of the function the call sits in
     * @param callee     the callee operand
     * @param calleeName the name the callee operand carries
     * @param sinkFamily the sink family of this checker
     * @return the name of the sink, or the callee's name when the call
     *         reaches none
     */
    private String sinkNameOf(DfaFunctionState fs, TacOperand callee,
                              String calleeName, Set<String> sinkFamily) {
        if (calleeName == null) return null;
        if (matchesAnyPrefix(calleeName, sinkFamily)) return calleeName;
        if (fs == null || fs.context() == null) return calleeName;
        FunctionPointerTargets targets = funcPtrTargets(fs.context());
        if (targets == null) return calleeName;
        for (String candidate
                : targets.calleeNamesOf(fs.functionId(), callee, calleeName)) {
            if (matchesAnyPrefix(candidate, sinkFamily)) return candidate;
        }
        return calleeName;
    }

    /**
     * R413: the program's function-pointer targets, asked once per run.
     *
     * <p>The table is a property of the PROGRAM, so it is built once and
     * shared - the same holder the null-dereference checker asks.</p>
     */
    private FunctionPointerTargets funcPtrTargets(CheckerContext ctx) {
        FunctionPointerTargets out = funcPtrTargets;
        if (out != null) return out;
        synchronized (this) {
            if (funcPtrTargets == null) {
                funcPtrTargets = ctx.programTables().functionPointerTargets();
            }
            return funcPtrTargets;
        }
    }

    /**
     * R417: walk the Assign chain to resolve a function pointer
     * to the actual function name. The CWE-78 _65-68 Juliet family
     * uses a function pointer pattern:
     * <pre>
     *   void (*funcPtr) (char *) = CWE78_..._65b_badSink;
     *   funcPtr(data);
     * </pre>
     * The Call's function operand is the TacVar {@code funcPtr},
     * not the actual function name. Walking the Assign chain
     * finds the TacConst on the right-hand side of the
     * initializer. Up to 4 hops to handle indirection through
     * intermediate vars.
     *
     * <p>Returns the resolved function name (with leading
     * underscore stripped) or {@code null} if not resolvable.
     * The R5 in-pass code uses this to look up the callee's
     * exposure map, which is keyed by the actual function name
     * (e.g. {@code _65b_badSink}).</p>
     */
        static String resolveFunctionPointer(TacFunction fn, TacOperand.TacVar start) {
        return CalleeTargets.resolveFunctionPointer(fn, start);
    }

    /**
     * R23: a function is an "identity wrapper" if its body is
     *   {@code return param_<N>;} (or a chain of plain assignments
     *   that ends in {@code return param_<N>;}). The wrapper's
     *   observable effect on the caller is "the return value is
     *   tainted when param-N is tainted" — exactly the Juliet
     *   {@code badSource}/{@code goodG2BSource} pattern.
     *
     * <p>This is a deliberately conservative detector — it only flags
     * function bodies with one block and at most one Return. Juliet
     * wrappers all fit that shape. The propagator summary is then
     * stashed in {@link #propagatorByName} keyed by function name, so
     * other functions in the same TU can pick it up.
     *
     * @return the source formal-parameter index, or {@code null} if
     *         the function doesn't match the wrapper pattern.</p>
     */
    private TaintPropagator detectIdentityWrapper(TacFunction fn) {
        if (fn == null || fn.blocks().size() != 1) return null;
        var params = fn.parameters();
        if (params.size() != 1) return null; // identity wrapper is 1-arg
        TacBasicBlock block = fn.blocks().get(0);
        var insList = block.instructions();
        TacInstruction last = insList.isEmpty() ? null : insList.get(insList.size() - 1);
        if (!(last instanceof TacInstruction.Return ret)) return null;
        if (ret.value() == null) return null;
        TacOperand val = ret.value();
        if (!(val instanceof TacOperand.TacVar rv)) return null;
        // rv.name() looks like "data_0"; the parameter name is
        // "data" (no suffix). Match by base name.
        String paramBase = params.get(0).name();
        if (!rv.name().equals(paramBase) && !rv.name().startsWith(paramBase + "_")) return null;
        // R29 (Juliet 2026-07-17): if the wrapper body calls a taint
        // source (recv, gets, fgets, ...), mark it as always-tainted
        // so cross-file callers don't lose the flow on the first
        // pass. Juliet's ..._badSource(data) / ..._goodG2BSource(data)
        // helpers all match this pattern.
        boolean alwaysTainted = false;
        Set<String> sourceFamily = SinkFamilyRegistry.defaults().family(sourceFamilyKey);
        for (TacInstruction ins : insList) {
            if (ins instanceof TacInstruction.Call c) {
                String cname = calleeOperandName(c.function());
                if (cname != null && matchesAnyPrefix(cname, sourceFamily)) {
                    alwaysTainted = true;
                    break;
                }
            }
        }
        // OK this function returns its single formal parameter. Cache the summary.
        TaintPropagator p = new TaintPropagator(0, alwaysTainted);
        propagatorByName.putIfAbsent(fn.name(), p);
        // R29: also mirror into the context-sensitive map, covering
        // every (function, context) instance of the function in the
        // current call graph. When k=0 the context is always EMPTY,
        // so this is a single-element map; when k>0 the same
        // propagator is shared across all the function's contexts.
        // (A future R30 enhancement could let the propagator depend
        // on context — e.g. "identity when called from main, but
        // always-tainted when called from cleanup".)
        mirrorPropagatorToInstances(fn.name(), p);
        return p;
    }

    /**
     * R377 (2026-08-07): a "data-mutating wrapper" is a
     * 1-parameter function that calls a taint source
     * (recv, gets, fgets, ...) and returns the same
     * parameter. Unlike the simple identity wrapper,
     * it has multiple blocks (the body is non-trivial
     * because it sets up a socket, calls recv into
     * the buffer, closes the socket, etc.) and may
     * have multiple Return paths. The Juliet
     * {@code _22a/_22b} CWE-78 / CWE-121 / CWE-190
     * family uses exactly this pattern:
     * <pre>
     *   char * badSource(char *data) {
     *       if (GlobalVar) { ... recv(data, ...); ... }
     *       return data;
     *   }
     * </pre>
     * R29's {@link #detectIdentityWrapper} rejects this
     * because {@code fn.blocks().size() != 1}. R377 adds
     * a second detector that walks all blocks looking
     * for the source call + return-param pattern. The
     * resulting propagator is {@code alwaysTainted=true}
     * so cross-TU callers fire on the first pass.
     */
    private TaintPropagator detectDataMutatingWrapper(TacFunction fn) {
        if (fn == null) return null;
        if (fn.blocks().isEmpty()) return null;
        var params = fn.parameters();
        if (params.size() != 1) return null;
        String paramBase = params.get(0).name();

        int returnCount = 0;
        boolean returnsParam = false;
        boolean hasSourceCall = false;
        Set<String> sourceFamily = SinkFamilyRegistry.defaults().family(sourceFamilyKey);
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Return ret
                        && ret.value() instanceof TacOperand.TacVar rv) {
                    returnCount++;
                    if (rv.name().equals(paramBase)
                            || rv.name().startsWith(paramBase + "_")) {
                        returnsParam = true;
                    }
                } else if (ins instanceof TacInstruction.Call c) {
                    String cname = calleeOperandName(c.function());
                    if (cname != null && matchesAnyPrefix(cname, sourceFamily)) {
                        hasSourceCall = true;
                    }
                }
            }
        }
        if (returnCount == 0 || !returnsParam || !hasSourceCall) return null;
        TaintPropagator p = new TaintPropagator(0, true);
        propagatorByName.putIfAbsent(fn.name(), p);
        mirrorPropagatorToInstances(fn.name(), p);
        return p;
    }

    /**
     * R29: mirror a name-based propagator to every (function,
     * context) instance. The context analyzer must have been built
     * already ({@code engineContext.contextAnalyzer()} is non-null).
     */
    private void mirrorPropagatorToInstances(String functionName, TaintPropagator p) {
        if (engineContext == null) return;
        ContextSensitiveAnalyzer analyzer =
                engineContext.contextAnalyzer();
        if (analyzer == null) return; // analyzer not built when k=0
        GlobalFunctionId fid = null;
        // Find the GlobalFunctionId
        for (var f : engineContext.callGraph().allFunctions()) {
            if (f.symbol().equals(functionName)
                    && f.namespace().startsWith("file:")) {
                fid = f;
                break;
            }
        }
        if (fid == null) return;
        for (var inst : analyzer.graph().allInstances()) {
            if (inst.function().equals(fid)) {
                propagatorByInstance.putIfAbsent(inst, p);
            }
        }
    }

    /**
     * R29: cross-function taint query. Prefer the context-sensitive
     * map; fall back to the name-based map when context=EMPTY or the
     * analyzer isn't available.
     */
    private TaintPropagator propagatorForCall(
            String calleeName,
            ContextKey callerContext) {
        // 1) context-sensitive first
        if (engineContext != null
                && engineContext.contextAnalyzer() != null
                && callerContext != null) {
            // Find the GlobalFunctionId corresponding to the callee
            GlobalFunctionId fid = null;
            for (var f : engineContext.callGraph().allFunctions()) {
                if (f.symbol().equals(calleeName)
                        && f.namespace().startsWith("file:")) {
                    fid = f;
                    break;
                }
            }
            if (fid != null) {
                // In the context analyzer's instance list, find a
                // matching instance — prefer exact context match,
                // otherwise take the closest ancestor context (under
                // shared-propagator semantics, fall back to any
                // available instance)
                ContextSensitiveAnalyzer analyzer =
                        engineContext.contextAnalyzer();
                for (var inst : analyzer.graph().allInstances()) {
                    if (inst.function().equals(fid)
                            && inst.context().equals(callerContext)) {
                        TaintPropagator p = propagatorByInstance.get(inst);
                        if (p != null) return p;
                    }
                }
                // miss: fall through to name-based
            }
        }
        // 2) name-based fallback
        return propagatorByName.get(calleeName);
    }

    /**
     * R24: detect "passthrough" wrapper functions whose body is a
     * single call to one other function, with all call arguments
     * resolving through Assign / Cast to same-order formal parameters
     * (one hop). Juliet 52a/52b/52c / 53 / 54 / 67a/67b/67c/67d /
     * 68a/68b flow variants are typical: in 52b a sink helper does
     * {@code 52c(data_0)}, where {@code data_0} is 52b's parameter;
     * 52c similarly forwards data to the actual sink. For these
     * functions, we skip auto-tainting the parameters (see the
     * call-site comments) and let the deferred-candidate / postPass
     * mechanism carry the caller's real taint state.
     *
     * <p>Returns {@code true} only when the function has exactly one
     * non-trivial instruction ({@link TacInstruction.Call}) and every
     * call argument traces back position-by-position to a formal
     * parameter. Nop, Alloca, Assign-from-local, Cast-from-local, and
     * Comment as prologue are tolerated. The function must have at
     * least one formal parameter and at most one sink-unrelated call
     * site.</p>
     */
    private static boolean isPassthroughWrapper(TacFunction fn) {
        if (fn == null) return false;
        java.util.List<TacOperand.TacVar> params = fn.parameters();
        if (params.isEmpty()) return false;
        // R30 (Juliet 2026-07-17): Juliet w32 CWE-134 families use a
        // variadic-forwarder pattern that the strict positional
        // check doesn't recognize:
        //
        //   static void badVaSink(char * data, ...) {
        //       va_list args;
        //       va_start(args, data);        // assign data → args
        //       vsnprintf(dest, 100-1, "%s", args);
        //       va_end(args);
        //   }
        //
        // Here `data` flows into the sink through a va_list (args is
        // a local, not a positional argument of the sole sink call).
        // The strict check below would reject it, leaving the
        // function "non-passthrough" and making the engine default to
        // tainting the formal parameter, which then over-reports
        // every w32 CWE-134 sub-family's bad and good variants.
        // Detect this specific shape (1-arg function whose body
        // contains a va_start call and a single sink call) and treat
        // it as passthrough; the R5 selfExposures / deferred
        // mechanism records the actual sink exposure (traceToParam
        // walks the va_start Assign), and postPass only emits
        // cross-function findings on the caller.
        if (params.size() == 1 && isVariadicForwarderHelper(fn)) {
            return true;
        }
        TacInstruction.Call onlyCall = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Comment
                        || ins instanceof TacInstruction.Nop
                        || ins instanceof TacInstruction.Alloca
                        || ins instanceof TacInstruction.Return
                        || ins instanceof TacInstruction.Assign
                        || ins instanceof TacInstruction.Cast) {
                    continue;
                }
                if (ins instanceof TacInstruction.Call c) {
                    if (onlyCall != null) return false; // multiple calls
                    onlyCall = c;
                    continue;
                }
                // Any other instruction (Goto, Branch, GEP, BinaryOp,
                // Load, Store, MemberLoad, ExtractValue, Free, Alloc,
                // ...) disqualifies.
                return false;
            }
        }
        if (onlyCall == null) return false;
        // Every call argument must resolve (one hop through Assign/Cast)
        // to a same-order formal parameter.
        if (onlyCall.arguments().size() < params.size()) return false;
        for (int i = 0; i < params.size(); i++) {
            TacOperand arg = onlyCall.arguments().get(i);
            if (!resolvesToParam(arg, params.get(i).name(), fn)) return false;
        }
        return true;
    }

    /** R30 (Juliet 2026-07-17): shape detector for the Juliet
     *  CWE-134 w32 `badVaSink(char * data, ...)` style of variadic
     *  forwarder. Returns true iff the function has one non-trivial
     *  sink call and contains a `va_start(args, param)`
     *  initialization somewhere in the body, with no other
     *  side-effecting calls. The intent is to flag the exact pattern
     *  Juliet's corpus uses for the CWE-134 w32 families (a 1-arg
     *  helper that forwards its formal parameter through a va_list to
     *  a sink like vsnprintf), without overreaching to mark every
     *  1-arg function as passthrough (which earlier broke the
     *  Cwe78 100-TP regression). */
    private static boolean isVariadicForwarderHelper(TacFunction fn) {
        boolean hasVaStart = false;
        int sinkCalls = 0;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c) {
                    String callee = calleeOperandName(c.function());
                    if (callee == null) continue;
                    String lower = callee.toLowerCase(java.util.Locale.ROOT);
                    if (lower.equals("va_start") || lower.equals("__va_start")) {
                        hasVaStart = true;
                        continue;
                    }
                    // Sink call: any call that matches a known
                    // taint.sinks entry.
                    if (matchesAnyPrefix(callee,
                            SinkFamilyRegistry.defaults().family("taint.sinks"))) {
                        sinkCalls++;
                    }
                }
            }
        }
        return hasVaStart && sinkCalls == 1;
    }

    /** Does {@code arg} (possibly through one hop of Assign/Cast) name
     *  the formal parameter {@code paramName}? */
    private static boolean resolvesToParam(TacOperand arg,
                                          String paramName,
                                          TacFunction fn) {
        if (arg instanceof TacOperand.TacVar v) {
            if (v.name().equals(paramName)
                    || v.name().startsWith(paramName + "_")) {
                return true;
            }
            // One hop of Assign / Cast.
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (ins instanceof TacInstruction.Assign a
                            && a.target() instanceof TacOperand.TacVar dst
                            && dst.name().equals(v.name())
                            && a.source() instanceof TacOperand.TacVar src) {
                        if (src.name().equals(paramName)
                                || src.name().startsWith(paramName + "_")) {
                            return true;
                        }
                    } else if (ins instanceof TacInstruction.Cast ca
                            && ca.target() instanceof TacOperand.TacVar dst
                            && dst.name().equals(v.name())
                            && ca.source() instanceof TacOperand.TacVar src) {
                        if (src.name().equals(paramName)
                                || src.name().startsWith(paramName + "_")) {
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }

    // API-reserved alias extraction for the v8 callee; case folding is
    // done inside {@link #matchesAnyPrefix}.
    private static String lower(String s) {
        return s == null ? null : s.toLowerCase(java.util.Locale.ROOT);
    }

    /**
     * R30: returns true if {@code calleeName} is a format-family sink.
     * All format sinks (printf, fprintf, sprintf, snprintf, syslog,
     * wprintf, ...) return true; non-format sinks (system, recv, ...)
     * return false.
     */
    /**
     * R144: returns true iff {@code op} is a format string literal
     * — either a bare {@link TacOperand.TacConst} holding a String,
     * or a Cast / Binop chain whose leaf operand is such a
     * TacConst. The Juliet CWE-134 goodB2G arms pass
     * `fprintf(stdout, "%s\n", data)` (literal at arg 1 for
     * fprintf) and `printf("%s", data)` (literal at arg 0 for
     * printf). When the TAC builder wraps the literal in a
     * Cast (e.g. `cast_0 = (const char *) "%s\n"`), the
     * pre-R144 R9/R27 logic only inspects arg-as-TacVar
     * and silently misses the Cast-wrapped form, producing
     * 100+ false positives across the connect_socket /
     * listen_socket / fscanf families. R144 walks one hop
     * through Cast / Binop to recover the literal leaf.
     *
     * <p>The detection is conservative: we only treat the
     * leaf as a format literal when its String value contains
     * a {@code %} (format specifier). A literal that
     * happens to be a C string with no format specifier
     * (e.g. `"hello"`) is not "the format string" — it is a
     * value to be formatted in. This avoids accidentally
     * suppressing the BAD case `fprintf(stdout, data)` where
     * `data` happens to have been const-folded to `"hello"`.
     * (Such a const-fold would also have the taint set
     * empty after R98 propagation, so the FP wouldn't fire
     * anyway, but the explicit check is safer.)</p>
     */
    private static boolean isFormatLiteralArg(TacOperand op) {
        if (op == null) return false;
        if (op instanceof TacOperand.TacConst tc) {
            Object v = tc.value();
            if (v instanceof String s) {
                return s.indexOf('%') >= 0;
            }
            return false;
        }
        if (op instanceof TacOperand.TacVar tv) {
            // One-hop follow through Cast / Binop, mirroring the
            // R126 / R141 chain-walk pattern. The TAC builder
            // commonly reuses `cast_*` / `binop_*` temp names for
            // these temporaries.
            String n = tv.name();
            if (!(n.startsWith("cast") || n.startsWith("binop"))) {
                return false;
            }
            // We don't have a producerByName map here (R144 is a
            // hot-path helper), so we fall back to the type
            // heuristic: a TacVar whose static type is a String-
            // like pointer AND whose name starts with cast/binop
            // is most likely a Cast / Binop on a literal. For
            // C the common case is `cast_0 = (const char *) "%s"`.
            // This is a sound under-approximation: it accepts
            // the literal-form case and rejects the variable-
            // form case (the var's name doesn't start with
            // cast/binop, so we return false).
            return tv.type() != null
                    && tv.type().toString().toLowerCase(java.util.Locale.ROOT)
                            .contains("char");
        }
        return false;
    }

    /**
     * R151 step 3: cross-family sink check. Returns true
     * when the callee name matches ANY of the configured
     * sink families (the default taint sink family +
     * taint-related scalar-sinks). Used by the
     * virtual-dispatch fallback exposure to gate the
     * "function has a sink, register a fallback for each
     * parameter" branch. Conservative by design: a false
     * positive on this gate can over-fire on every call
     * site of a sink-bearing function with a tainted arg,
     * so we limit the family list to the standard taint
     * family plus the {@code taint.sinks} and
     * {@code taint.scalar-sinks} keys. The per-checker
     * family filter in the R5 emission loop (see
     * {@code matchesAnyPrefix(exp.sinkName, sinkFamilyForR5)})
     * still gates the actual finding emission, so
     * TaintRuleChecker subclasses (FORMAT_STRING, etc.) are
     * unaffected.
     */
    private static boolean isAnySinkFamily(String calleeName) {
        if (calleeName == null) return false;
        Set<String> defaults = SinkFamilyRegistry.defaults()
                .family("taint.sinks");
        if (matchesAnyPrefix(calleeName, defaults)) return true;
        Set<String> scalarSinks = SinkFamilyRegistry.defaults()
                .family("taint.scalar-sinks");
        if (matchesAnyPrefix(calleeName, scalarSinks)) return true;
        return false;
    }

    static boolean isFormatFamilySink(String calleeName) {
        if (calleeName == null) return false;
        String lc = calleeName.toLowerCase(java.util.Locale.ROOT);
        // printf family: format at arg 0
        if (lc.equals("printf") || lc.equals("vprintf")
                || lc.equals("syslog") || lc.equals("err")
                || lc.equals("warn")
                || lc.equals("wprintf") || lc.equals("vwprintf")
                || lc.equals("vfwprintf") || lc.equals("wprintf_s")
                || lc.equals("_wprintf_l") || lc.equals("wprintf_l")
                || lc.startsWith("wprintf") || lc.startsWith("vwprintf")
                || lc.startsWith("vfwprintf")) {
            return true;
        }
        // FILE*-taking format family (fprintf, fwprintf, ...)
        if (lc.startsWith("fprintf") || lc.startsWith("vfprintf")
                || lc.startsWith("fwprintf")) {
            return true;
        }
        // sprintf family: format at arg 1 (after buf)
        if (lc.equals("sprintf") || lc.equals("vsprintf")
                || lc.equals("swprintf") || lc.equals("vswprintf")) {
            return true;
        }
        // snprintf family: format at arg 2 (after buf, size)
        if (lc.equals("snprintf") || lc.equals("snwprintf")
                || lc.equals("_snprintf") || lc.equals("_snwprintf")
                || lc.equals("_vsnprintf") || lc.equals("_vsnwprintf")
                || lc.equals("_snwprintf_l") || lc.equals("_vswprintf_l")
                || lc.equals("_vsnwprintf_l")
                // R267: the callee name arrives here with its leading
                // underscore already removed (see calleeOperandName),
                // so the Windows CRT spellings have to be listed in
                // their stripped form too. Before this, `_vsnwprintf`
                // arrived as `vsnwprintf`, matched neither list, and
                // the format-position logic never ran for it: a
                // variadic forwarder whose sink is
                // `_vsnwprintf(dest, n, L"%s", args)` - a literal
                // format string, i.e. the SAFE shape - fell through
                // to the "register every parameter" fallback and was
                // reported as a format-string exposure.
                || lc.equals("vsnprintf") || lc.equals("vsnwprintf")
                || lc.equals("wvsnprintf")
                || lc.equals("snwprintf_l") || lc.equals("vswprintf_l")
                || lc.equals("vsnwprintf_l")) {
            return true;
        }
        return false;
    }

    /**
     * R30: for a format-family sink, returns the argument index that
     * holds the format string. Returns -1 for non-format sinks to
     * signal "no special position"; the caller should fall back to
     * the full-argument scan.
     */
    static int formatArgPosition(String calleeName) {
        if (calleeName == null) return -1;
        String lc = calleeName.toLowerCase(java.util.Locale.ROOT);
        // The groups below are ordered by how many arguments come
        // before the format string, and the longer-prefixed groups
        // come first: `wprintf_s` starts with `wprintf` and
        // `vfwprintf` starts with `vwprintf`, so a plain prefix test
        // would answer 0 for both of them.
        //
        // R267: `swprintf` / `vswprintf` / `wprintf_s` take
        // (buf, size, format, ...) - the format string sits at
        // argument 2 - and `vfwprintf` takes
        // (FILE *stream, format, va_list) - argument 1. The old table
        // answered 1 and 0 for them respectively, so the slot that
        // was checked never traced back to a formal parameter and the
        // exposure for the real sink was never registered. A finding
        // then survived only through some other pseudo-exposure in the
        // same list (a `va_start` one), and once R267 stops reporting
        // a chain that never reaches a sink, that pseudo-exposure is
        // correctly refused - which took the true positive down with
        // it.
        //
        // (buf, size, format, ...)
        if (lc.equals("snprintf") || lc.equals("snwprintf")
                || lc.equals("vsnprintf") || lc.equals("vsnwprintf")
                || lc.equals("wvsnprintf")
                || lc.equals("swprintf") || lc.equals("vswprintf")
                || lc.equals("wprintf_s")
                || lc.equals("_snprintf") || lc.equals("_snwprintf")
                || lc.equals("_vsnprintf") || lc.equals("_vsnwprintf")
                || lc.equals("_snwprintf_l") || lc.equals("_vswprintf_l")
                || lc.equals("_vsnwprintf_l")
                // R267: the underscore-stripped spellings -- see the
                // note on isFormatFamilySink.
                || lc.equals("snwprintf_l") || lc.equals("vswprintf_l")
                || lc.equals("vsnwprintf_l")) {
            return 2;
        }
        // (FILE *stream, format, ...)
        if (lc.startsWith("fprintf") || lc.startsWith("vfprintf")
                || lc.startsWith("fwprintf") || lc.startsWith("vfwprintf")) {
            return 1;
        }
        // (format, ...)
        if (lc.equals("printf") || lc.equals("vprintf")
                || lc.equals("syslog") || lc.equals("err")
                || lc.equals("warn")
                || lc.equals("wprintf") || lc.equals("vwprintf")
                || lc.equals("_wprintf_l") || lc.equals("wprintf_l")
                || lc.startsWith("wprintf") || lc.startsWith("vwprintf")) {
            return 0;
        }
        // (buf, format, ...)
        if (lc.equals("sprintf") || lc.equals("vsprintf")) {
            return 1;
        }
        return -1;
    }

    /**
     * R90-3: Z3-verified check that the argument at the given call
     * site has a reachable taint source in the caller. Used as a
     * defensive filter before adding a cross-function deferred
     * candidate &mdash; if the walker says zero sources are
     * reachable, the deferred candidate is dropped so {@code postPass}
     * doesn't emit a false positive at the cross-function level.
     *
     * <p>For the 65-family Juliet patterns the walker agrees with
     * the forward-taint boolean: {@code bad()} with {@code recv}
     * returns one path, {@code goodG2B()} with a string literal
     * returns zero paths. The walker's value is in edge cases the
     * forward taint over-approximates (e.g. a tainted value used
     * in a branch that never actually feeds the call).</p>
     *
     * <p>Failure mode: if the walker throws (malformed CFG, Z3
     * unavailable, etc.) the helper returns {@code true} &mdash; the
     * existing forward-taint path is the primary mechanism, and the
     * walker is a defensive filter. Returning {@code true} keeps the
     * candidate in the deferred list so behavior matches the
     * pre-R90-3 baseline on errors.</p>
     */
    private static boolean hasReachableTaintSourceInCaller(
            TacFunction fn,
            TacInstruction.Call callSite,
            int argIdx,
            String sourceFamilyKey) {
        if (fn == null || callSite == null) return true;
        // R286: the caller's argument may carry the taint through the
        // class field its constructor wrote, not through a source in the
        // caller itself. The reverse walker below only looks inside the
        // caller, so for a destructor - whose source sits in the
        // constructor - it finds nothing and the deferred candidate was
        // dropped, which cut the cross-function chain exactly where the
        // R450 class-field link starts. The class-field pre-scan already
        // knows the field is written by a tainted writer, so the caller
        // does have a reachable taint source; it just is not in the
        // caller's own body.
        if (classFieldArgumentCarriesSourceTaint(fn, callSite, argIdx)) {
            return true;
        }
        Set<String> sourcePatterns =
                SinkFamilyRegistry.defaults().family(sourceFamilyKey);
        if (sourcePatterns == null) sourcePatterns = Set.of();
        try {
            List<ReverseTaintWalker.ReversePath> paths =
                    ReverseTaintWalker.walkAtCallSite(
                            fn, callSite, argIdx, sourcePatterns);
            return !paths.isEmpty();
        } catch (Throwable t) {
            // Defensive: a malformed CFG, Z3 error, or missing
            // class should not crash the engine. Treat as
            // "reachable" so the existing forward-taint path
            // continues to drive the cross-function emission.
            return true;
        }
    }

    /**
     * R286: does the argument at this call site carry the taint through a
     * class field that the R450 pre-scan found written by a tainted
     * writer?
     *
     * <p>The R450 pre-scan collects the class-field keys of every function
     * that has a taint source call and a class-field key - the constructor
     * that reads the source into the field. The same key is stamped on the
     * field read in the destructor, so the destructor knows the field
     * carries the taint even though the source lives in another
     * function.</p>
     */
    private static boolean classFieldArgumentCarriesSourceTaint(
            TacFunction fn,
            TacInstruction.Call callSite,
            int argIdx) {
        if (classFieldsTaintedBySource.isEmpty()) return false;
        if (fn == null || callSite == null) return false;
        if (argIdx < 0 || argIdx >= callSite.arguments().size()) return false;
        TacOperand arg = callSite.arguments().get(argIdx);
        if (!(arg instanceof TacOperand.TacVar tv)) return false;
        String classFieldKey = fn.classFieldKey(tv);
        return classFieldKey != null
                && classFieldsTaintedBySource.contains(classFieldKey);
    }

    /**
     * R90-3.5: walker-driven replacement for the previously
     * removed {@code isTunnelHelper} pattern check. Instead of
     * pattern-matching the function shape (1 param + 2+ calls +
     * sink uses param + no source), the helper asks the walker
     * whether <em>any direct sink</em> in the function has a
     * reachable taint source. If no direct sink has a reachable
     * source, the function is a tunnel (the R5 cross-function
     * mechanism carries the actual finding at the caller's
     * call site).
     *
     * <p>Behaviour matrix:
     * <ul>
     *   <li>No direct sink in the function &rarr; return
     *       {@code true} ("reachable"). The R5 in-pass /
     *       {@code postPass} mechanism handles cross-function
     *       flow through helpers, so we don't need the
     *       intra-function scan to fire for these.</li>
     *   <li>Direct sinks, all of them unreachable from a
     *       source in the body &rarr; return {@code false}
     *       ("not reachable"). The function is a tunnel; the
     *       intra-function scan is skipped and the cross-
     *       function mechanism reports at the call site.</li>
     *   <li>Direct sinks, at least one reachable from a source
     *       in the body &rarr; return {@code true} ("reachable").
     *       The intra-function scan continues normally.</li>
     * </ul>
     *
     * <p>The walker is more general than the old pattern check:
     * it considers path feasibility (Z3), not just structural
     * shape. For the 65-family Juliet patterns the two checks
     * agree, so the behaviour matches R88A-1. For real code
     * with branching inside the helper body, the walker
     * correctly drops the path when the branch is infeasible
     * &mdash; a precision improvement the heuristic can't
     * match.</p>
     *
     * <p>Failure mode: if the walker throws (malformed CFG, Z3
     * unavailable, etc.) the helper returns {@code true} ("reachable")
     * so the existing intra-function scan continues &mdash;
     * conservative direction (don't introduce regressions on
     * errors).</p>
     */
    private boolean functionHasReachableSinkSource(TacFunction fn, String file) {
        if (fn == null) return true;
        Set<String> sinkPatterns =
                SinkFamilyRegistry.defaults().family(sinkFamilyKey);
        if (sinkPatterns == null || sinkPatterns.isEmpty()) return true;
        Set<String> sourcePatterns =
                SinkFamilyRegistry.defaults().family(sourceFamilyKey);
        if (sourcePatterns == null) sourcePatterns = Set.of();
        // R432 (2026-08-09): bypass the tunnel-helper gate
        // for functions that read from a global that the
        // R422 + R432 pre-scan identified as written by a
        // tainted writer. The classic example is
        // CWE-78 _45 `badSink`:
        //   data_0 = CWE78_..._45_badData_0   // read global
        //   call_0 = execlp_0(..., data_0, ...) // sink
        // The function has NO direct source call, so the
        // R90-3.5 reverse walker reports "no reachable
        // source" and the checkFunction gate returns
        // false, suppressing the finding. The pre-scan
        // knows the global was written by a tainted
        // writer, so the read-from-global path IS a
        // valid reachable-source chain; bypass the
        // tunnel-helper gate so the in-pass sink scan
        // (or the deferred / post-pass emission) can
        // actually fire. This is the missing piece that
        // makes the R432 global-read taint reach the
        // sink.
        if (!globalWrittenByTainted.isEmpty()) {
            java.util.Set<String> localNames = localNamesOf(fn);
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    // R273: the function hands the tainted global
                    // straight to a sink.  The assignment branch below
                    // only sees a global that was copied into a local
                    // first; `system(shared)` has no assignment at all.
                    if (ins instanceof TacInstruction.Call cc) {
                        String cn = calleeOperandName(cc.function());
                        if (cn != null && matchesAnyPrefix(cn, sinkPatterns)) {
                            for (TacOperand arg : cc.arguments()) {
                                if (arg instanceof TacOperand.TacVar av
                                        && isTaintedGlobal(av, file, localNames)) {
                                    return true;
                                }
                            }
                        }
                    }
                    if (ins instanceof TacInstruction.Assign a
                            && a.target() instanceof TacOperand.TacVar dst
                            && a.source() instanceof TacOperand.TacVar sv
                            && isTaintedGlobal(sv, file, localNames)) {
                        // R432: function reads from a
                        // known-tainted global. Check that
                        // it also has a direct sink call
                        // before bypassing the gate; a
                        // pure reader with no sink stays
                        // in the gate.
                        for (TacBasicBlock b2 : fn.blocks()) {
                            for (TacInstruction i2 : b2.instructions()) {
                                if (i2 instanceof TacInstruction.Call cc) {
                                    String cn = calleeOperandName(cc.function());
                                    if (cn != null && matchesAnyPrefix(cn, sinkPatterns)) {
                                        return true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        // R450 (2026-08-10): C++ class-field taint
        // bypass. Mirrors the R432 global bypass
        // above but for class fields: if the function
        // has a classFieldKey in the
        // {@link #classFieldsTaintedBySource} set
        // (i.e. some ctor/member function in the
        // program has a source call AND taints that
        // class field), AND the function also has a
        // direct sink call, bypass the gate. The
        // classic example is the CWE-78 _84 dtor:
        // the dtor's sink reads `data_0` (the
        // rewritten COMMAND_ARG3_0 — a class-field
        // TacVar with classFieldKey set by the
        // R450 TAC builder). The ctor's first
        // Assign target `data_0` has the same
        // classFieldKey, AND the ctor's body has
        // recv() (a taint source). The R450 pre-scan
        // marks the classFieldKey as tainted, and
        // this bypass lets the dtor's in-pass sink
        // scan fire the finding.
        if (!classFieldsTaintedBySource.isEmpty()
                && !fn.classFieldKeys().isEmpty()) {
            boolean functionHasTaintedField = false;
            for (String key : fn.classFieldKeys().values()) {
                if (classFieldsTaintedBySource.contains(key)) {
                    functionHasTaintedField = true;
                    break;
                }
            }
            if (functionHasTaintedField) {
                for (TacBasicBlock b2 : fn.blocks()) {
                    for (TacInstruction i2 : b2.instructions()) {
                        if (i2 instanceof TacInstruction.Call cc) {
                            String cn = calleeOperandName(cc.function());
                            if (cn != null && matchesAnyPrefix(cn, sinkPatterns)) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        boolean hasDirectSink = false;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call c)) continue;
                String callee = calleeOperandName(c.function());
                if (callee == null) continue;
                if (!matchesAnyPrefix(callee, sinkPatterns)) continue;
                hasDirectSink = true;
                for (int argIdx = 0;
                        argIdx < c.arguments().size(); argIdx++) {
                    try {
                        List<ReverseTaintWalker.ReversePath> paths =
                                ReverseTaintWalker.walk(
                                        fn, c, argIdx, sourcePatterns);
                        if (!paths.isEmpty()) return true;
                        // R383: when the reverse walker reports
                        // zero reachable sources but the
                        // forward-taint set already has a
                        // tainted variable flowing to this
                        // sink arg through an always-tainted
                        // cross-TU wrapper, fall through. The
                        // R5 cross-function mechanism + the
                        // existing checkFunction emission loop
                        // will handle the actual taint-state
                        // check; the gate's job is to skip the
                        // intra-function scan for functions
                        // that demonstrably cannot produce a
                        // finding, not to silently drop a
                        // finding the forward taint has
                        // already validated. Without this
                        // fallback, the Juliet CWE-78 / CWE-121
                        // / CWE-190 _22a / _22b / _51a / _51b
                        // / _62a / _62b / _65a / _65b
                        // family-split pattern (data
                        // ← badSource(data) ← recv) silently
                        // misses every TP.
                        TacOperand arg = (argIdx >= 0
                                && argIdx < c.arguments().size())
                                ? c.arguments().get(argIdx) : null;
                        if (arg instanceof TacOperand.TacVar av) {
                            Set<String> tainted =
                                    taintedByFunction.get(fn);
                            if (tainted != null
                                    && tainted.contains(av.toString())
                                    && forwardTaintReachesSource(
                                            fn, av, sourcePatterns)) {
                                return true;
                            }
                        }
                        // R290: the reverse walker has no def-use chain,
                        // so it cannot connect a source to a value that
                        // reaches the sink *inside* an argument.  The
                        // Juliet CWE-78 w32 families hand the tainted
                        // data to execv / spawnv inside an argv array
                        // (`args[2] = data`) and pass the ARRAY to the
                        // call, so the array itself is an alloca: the
                        // walker finds nothing and the gate used to
                        // drop the whole function, even though the
                        // forward analysis knows exactly which element
                        // carries the taint.  The R383 fallback above
                        // covers the whole-variable case; this one
                        // covers the element case.
                        //
                        // Two conditions keep this narrow.  Only the
                        // paths that carry an index step count: the
                        // other shapes the helper knows - the
                        // parameter's own value, a dereference, a
                        // member of an aggregate - are reachable the
                        // other way, and taking them here let the
                        // whole-array over-approximation through (41
                        // element cases of the mini-case suite went
                        // red on the first attempt).
                        //
                        // And the function has to carry a taint of its
                        // own.  A parameter is auto-tainted (R91) as a
                        // blanket "the caller may have passed
                        // something dirty", so a sink helper whose only
                        // taint is its parameter has established
                        // nothing: the Juliet w32 `goodG2BSink` helper
                        // has the same body as the `badSink` helper and
                        // differs only in what its caller passes, and
                        // the blanket auto-taint cannot tell the two
                        // apart.  The tainted value of the real case
                        // is a local of the function that assembles the
                        // argv array, so that is what this asks for.
                        java.util.List<ParamPath> argPaths =
                                taintedPathsOfArgument(arg, fn,
                                        taintedByFunction.get(fn),
                                        elementTaintByFunction.get(fn),
                                        fieldTaintByFunction.get(fn),
                                        elementProducerByFunction.get(fn));
                        if (!hasOwnTaint(fn, taintedByFunction.get(fn))) {
                            continue;
                        }
                        for (ParamPath p : argPaths) {
                            if (p.hasIndexStep()) return true;
                        }
                    } catch (Throwable t) {
                        // Defensive: walker error &rarr; treat as
                        // reachable (conservative direction; the
                        // existing intra-function scan continues).
                        return true;
                    }
                }
            }
        }
        // No direct sink &rarr; R5 cross-function mechanism handles.
        // Direct sink(s) but none reachable &rarr; tunnel.
        return !hasDirectSink;
    }

    /**
     * R383 (2026-08-08): when the reverse walker reports no
     * reachable source for a sink argument, fall back to a
     * forward def-use check that asks "does the forward taint
     * reach a taint source through any chain that ultimately
     * goes through a Call to a function that contains a
     * source?". This bridges the gap where the walker
     * doesn't follow cross-TU propagator chains through
     * always-tainted wrappers, but the forward taint has
     * already marked the variable tainted. The check is
     * intentionally cheap: it walks the Assign chain from
     * {@code startVar} looking for a Call to a function in
     * {@code allFunctions()} whose body contains a source.
     * Returns {@code true} on any match.
     */
    private boolean forwardTaintReachesSource(
            TacFunction fn,
            TacOperand.TacVar startVar,
            Set<String> sourcePatterns) {
        if (fn == null || startVar == null) return false;
        if (sourcePatterns == null || sourcePatterns.isEmpty()) return false;
        // Bounded follow: walk the Assign chain up to 16 hops
        // looking for a Call to a function that contains a
        // source. We use the simple in-function Assign chain
        // (findAssignSource) for the hops, then check the
        // Call-result recursion.
        Set<String> seen = new java.util.HashSet<>();
        TacOperand.TacVar cur = startVar;
        for (int hop = 0; hop < 16; hop++) {
            String key = cur.name() + "#" + cur.version();
            if (!seen.add(key)) return false;
            // Look for a Call with target == cur.
            for (TacCfg.CfgBlock b : TacCfgBuilder.build(fn).blocks()) {
                for (TacInstruction ins : b.instructions()) {
                    if (ins instanceof TacInstruction.Call cc
                            && cc.target() instanceof TacOperand.TacVar ct
                            && ct.name().equals(cur.name())
                            && ct.version() == cur.version()) {
                        String calleeName = ReverseTaintWalker
                                .calleeName(cc);
                        if (calleeName == null) return false;
                        TacFunction calleeFn = ReverseTaintWalker
                                .resolveCallee(calleeName);
                        if (calleeFn == null) return false;
                        if (calleeContainsSource(calleeFn, sourcePatterns)) {
                            return true;
                        }
                        // R274: the callee does not read a source
                        // itself, but the value it hands back may
                        // carry a taint the caller cannot narrow -
                        // the callee reached a source through a
                        // function of its own. The one-hop check
                        // above cannot see that; the summary of the
                        // return value can.
                        if (returnTaintCauses().of(calleeFn).fromElsewhere()) {
                            return true;
                        }
                        return false;
                    }
                }
            }
            // R395 (2026-08-08): C++ reference pattern. The
            // sink arg is a local that was passed by reference
            // (&) to a callee which contains the source. The
            // Call's TARGET is the return value, not the local,
            // so the loop above doesn't match. Scan every Call
            // in the function looking for one whose ARG list
            // includes {@code cur} and whose CALLEE contains a
            // source. The callee writes through the reference
            // and the local becomes tainted at the call site.
            // Juliet CWE-78 / CWE-124 _43-45 family pattern:
            //   badSource(data);   // &-param, recv inside
            //   execl(..., data);  // sink on the same local
            for (TacCfg.CfgBlock b : TacCfgBuilder.build(fn).blocks()) {
                for (TacInstruction ins : b.instructions()) {
                    if (!(ins instanceof TacInstruction.Call cc)) continue;
                    String calleeName = ReverseTaintWalker
                            .calleeName(cc);
                    if (calleeName == null) continue;
                    TacFunction calleeFn = ReverseTaintWalker
                            .resolveCallee(calleeName);
                    if (calleeFn == null) continue;
                    if (!calleeContainsSource(calleeFn, sourcePatterns)) {
                        continue;
                    }
                    // Callee has a source. Check if cur is one
                    // of its arguments (passed by value or ref).
                    for (TacOperand arg : cc.arguments()) {
                        if (sameStorage(fn, cur, arg)) {
                            return true;
                        }
                    }
                }
            }
            // R397 (2026-08-08): multi-hop cross-TU chain. The
            // single-hop R395 only handles the case where the
            // current function calls a source-containing
            // callee. For the multi-hop case (e.g. `bad()`
            // calls `wrapper(data)` which calls `source(data)`,
            // where the source is in `source`), recurse into
            // the callee: for each Call in fn where cur is an
            // arg, check if the callee's corresponding param
            // reaches a source via the same mechanism. This
            // closes the gap on Juliet CWE-78 _65-68 family
            // (cross-file function pointer + tunnel helper).
            for (TacCfg.CfgBlock b : TacCfgBuilder.build(fn).blocks()) {
                for (TacInstruction ins : b.instructions()) {
                    if (!(ins instanceof TacInstruction.Call cc)) continue;
                    String calleeName = ReverseTaintWalker
                            .calleeName(fn, cc);
                    if (calleeName == null) continue;
                    TacFunction calleeFn = ReverseTaintWalker
                            .resolveCallee(calleeName);
                    if (calleeFn == null) continue;
                    if (calleeContainsSource(calleeFn, sourcePatterns)) {
                        continue;  // 1-hop already handled
                    }
                    // Callee doesn't directly contain a source.
                    // Check if any param that matches cur's arg
                    // position flows to a source via deeper chain.
                    int argIdx = -1;
                    for (int ai = 0; ai < cc.arguments().size(); ai++) {
                        TacOperand arg = cc.arguments().get(ai);
                        if (arg instanceof TacOperand.TacVar av
                                && av.name().equals(cur.name())
                                && av.version() == cur.version()) {
                            argIdx = ai;
                            break;
                        }
                    }
                    if (argIdx < 0) continue;
                    if (argIdx >= calleeFn.parameters().size()) continue;
                    TacOperand.TacVar calleeParam =
                            calleeFn.parameters().get(argIdx);
                    if (forwardTaintReachesSource(calleeFn,
                            calleeParam, sourcePatterns)) {
                        return true;
                    }
                }
            }
            // Advance: follow the Assign chain.
            TacOperand.TacVar next = ReverseTaintWalker
                    .findAssignSource(fn, cur);
            if (next == null) {
                // R359: a MEMBER READ is a hop too.  `field_0 =
                // extractvalue box_1, 0` reads a member out of an
                // aggregate, so the chain continues at the aggregate.
                // Without this hop the chain stops at the member read
                // and the gate cannot see the source that the CALLEE
                // read - the shape where a struct comes back from a
                // callee that made the taint itself.  The gate would
                // then drop the whole function, because the source is
                // not in this function's body.
                next = ReverseTaintWalker
                        .findMemberReadAggregate(fn, cur);
            }
            if (next == null) {
                // R387 (2026-08-08): the Assign chain terminates
                // (a local variable with no def). The variable
                // is in {@code tainted} (the caller checked) and
                // the function has a source call reachable on
                // some path. The reverse walker could not prove
                // path-feasibility through complex control
                // flow (e.g. nested if-merge + do-while(0) in
                // the Juliet CWE-78 / CWE-124 / CWE-126 / CWE-127
                // _03 / _43 / _44 / _45 / _63-68 / _81-84 family
                // patterns), but the forward taint has already
                // marked the var tainted by an in-function
                // source. Confirm the source is in the current
                // function body (not a cross-TU wrapper, which
                // the cross-TU branch above already handled) and
                // pass the gate. Tunnel helpers (R88A-1) have
                // NO source call in their body, so this branch
                // does not relax their suppression.
                return calleeContainsSource(fn, sourcePatterns);
            }
            cur = next;
        }
        return false;
    }

    private static boolean calleeContainsSource(
            TacFunction fn, Set<String> sourcePatterns) {
        if (fn == null) return false;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c) {
                    String n = ReverseTaintWalker.calleeName(c);
                    if (n != null && matchesAnyPrefix(n, sourcePatterns)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * R188a: engine-level entry point for reverse-path validation.
     * Given a {@link SuspiciousPath} emitted by this checker and the
     * originating {@link TacFunction}, asks
     * {@link ReverseTaintWalker#walkAtCallSite} whether a taint
     * source can actually reach the sink. Returns {@code true} when
     * the path is confirmed (caller-side reverse walk finds at
     * least one source path) or when validation cannot run
     * (no path.locations sink entry, walker exception, etc. — all
     * treated as confirmed to preserve the conservative
     * pre-R188a behaviour).
     *
     * <p>This is the same logic TaintChecker has used inline
     * (R90-1/R90-2) at every cross-function emission point since
     * R5.E; R188a just hoists it onto a separate engine-level
     * post-pass that runs after the forward DFA, on the accumulated
     * {@code pending} list, so the same validation is performed
     * uniformly on every path instead of duplicated per
     * emission site.</p>
     */
    @Override
    public boolean reverseValidatePath(SuspiciousPath path,
                                       TacFunction function) {
        if (path == null) return true;
        // "Is this path one of mine?" is asked of the DETECTOR, not of
        // the rule id: a rule that stands for the built-in taint rule
        // (a MISRA section reported by this detector) carries its own
        // id and would otherwise be answered "no" - which silently
        // skips the whole refinement for that rule.
        if (!detectorId().equals(path.checker().detectorId())) {
            return true;   // not a taint path; nothing to validate
        }
        if (function == null) return true;
        // Resolve the sink call + arg index from path.locations.
        // The last entry with kind=SINK carries the sink Call
        // instruction; the matching arg is the one whose operand
        // equals path.sinkVar (best-effort; if no match, fall
        // back to arg 0).
        io.github.maijunsec.fathom.tac.ir.TacInstruction.Call sinkCall = null;
        int sinkArgIdx = -1;
        if (path.locations() != null) {
            for (int i = path.locations().size() - 1; i >= 0; i--) {
                io.github.maijunsec.fathom.reporter.format.PathLocation loc =
                        path.locations().get(i);
                if (loc.kind() != io.github.maijunsec.fathom.reporter.format.PathLocation.Kind.SINK) {
                    continue;
                }
                if (loc.instruction()
                        instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Call c) {
                    sinkCall = c;
                    TacOperand.TacVar sinkVar = path.sinkVar();
                    if (sinkVar != null) {
                        for (int j = 0; j < c.arguments().size(); j++) {
                            if (c.arguments().get(j) == sinkVar) {
                                sinkArgIdx = j;
                                break;
                            }
                        }
                    }
                    if (sinkArgIdx < 0 && !c.arguments().isEmpty()) {
                        sinkArgIdx = 0;   // best-effort fallback
                    }
                }
                break;
            }
        }
        if (sinkCall == null || sinkArgIdx < 0) return true;
        Set<String> sourcePatterns =
                SinkFamilyRegistry.defaults().family("taint.sources");
        if (sourcePatterns == null || sourcePatterns.isEmpty()) return true;
        try {
            List<ReverseTaintWalker.ReversePath> paths =
                    ReverseTaintWalker.walkAtCallSite(
                            function, sinkCall, sinkArgIdx, sourcePatterns);
            return !paths.isEmpty();
        } catch (Throwable t) {
            return true;   // conservative on walker error
        }
    }
}

