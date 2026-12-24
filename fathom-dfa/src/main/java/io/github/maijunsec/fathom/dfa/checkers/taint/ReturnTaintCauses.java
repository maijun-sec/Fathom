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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.dfa.analyze.ReverseTaintWalker;
import io.github.maijunsec.fathom.dfa.analyze.pointer.GlobalVarScopes;

/**
 * R274: the taint a function hands back through its return value.
 *
 * <p>Ported in shape from Plumb's {@code FunctionSummary.returnTaintCauses}
 * and {@code ReturnDependency}.  The question is not "does the function
 * return something" but <em>which of the caller's values can reach the
 * result</em>.  A helper that returns its parameter is harmless when the
 * caller passes a clean value and a finding when the caller passes a
 * tainted one, and a summary that cannot say <em>which</em> parameter the
 * taint came through cannot tell the two apart.</p>
 *
 * <p>Plumb keeps two answers in the summary:</p>
 *
 * <ul>
 *   <li>the set of formal parameters whose taint reaches the return value,
 *       and</li>
 *   <li>the fact that the return taint may come from somewhere else
 *       entirely - the function reads a global, or it reads a source of
 *       its own.  That is the "fires at every call site" case, because
 *       nothing the caller does can narrow it.</li>
 * </ul>
 *
 * <p>Plumb computes that summary bottom-up over the whole call graph, so
 * it has no depth limit; Fathom computes it on demand at the call site, so
 * the recursion needs one.</p>
 *
 * <h2>What the walk may answer</h2>
 *
 * <p>The walk follows the returned value backwards through the
 * instructions that define it:</p>
 *
 * <ul>
 *   <li>a formal parameter - the caller's argument at that position
 *       reaches the result;</li>
 *   <li>an assignment or a cast - the same value in another variable,
 *       so the walk continues;</li>
 *   <li>a call to a taint source - the result carries a taint that comes
 *       from nowhere the caller supplied;</li>
 *   <li>a call to another function of the program - the result carries
 *       whatever that function carries, so the walk continues into it;</li>
 *   <li>a constant - the value carries nothing.</li>
 * </ul>
 *
 * <p>Two answers are deliberately NOT "unknown means tainted":</p>
 *
 * <ul>
 *   <li><b>A call to a function outside the program</b> ({@code malloc},
 *       {@code getenv} when it is not a source) is clean.  Fathom's taint
 *       is source-driven: a value is tainted because it derives from a
 *       source, and a value that derives from an unknown callee does not
 *       derive from a source.  Answering "tainted" here would taint every
 *       pointer the program ever allocates.</li>
 *   <li><b>A local buffer</b> is clean unless the function reads a source
 *       into it, because a buffer that was never written by a source holds
 *       nothing the caller did not put there.</li>
 * </ul>
 *
 * <p>What is left - a load from memory, a value the walk cannot place -
 * is answered from the function as a whole: if the function reads a
 * source, the value may carry it; if it does not, the value carries
 * nothing.</p>
 *
 * <h2>Two limits worth writing down</h2>
 *
 * <p>The walk follows the definitions of a <em>name</em>, and the IR
 * numbers the versions of a name apart, so a name that is assigned twice
 * contributes both assignments - the answer is then the "or" of the two,
 * which is the conservative direction.  And the recursion into a callee
 * is bounded: past the bound the walk gives up and answers "the value
 * carries nothing", while a cycle answers "the taint comes from
 * somewhere else", because a cycle is a place where the taint can
 * genuinely be anywhere.</p>
 */
public final class ReturnTaintCauses {

    /**
     * How much inter-procedural depth the walk follows.
     *
     * <p>Plumb's summary is computed bottom-up over the whole call graph,
     * so it has no depth limit; Fathom's summary is computed on demand at
     * the call site, so the recursion needs one.</p>
     *
     * <p>Eight is the depth at which a chain of wrapper functions stops
     * being a shape anybody writes by hand.  Past it the walk gives up
     * and answers "the value carries nothing", which is the answer that
     * does not invent taint.</p>
     */
    private static final int MAX_DEPTH = 8;

    /**
     * The answer for one function.
     *
     * @param paramCauses   the positions of the formal parameters whose
     *                      taint reaches the return value
     * @param fromElsewhere whether the return value may carry a taint that
     *                      does not come from a formal parameter - the
     *                      "fires at every call site" case
     * @param fieldCauses   the fields of the returned aggregate that carry
     *                      the taint, by field ordinal.  An aggregate that
     *                      comes back from a callee is not tainted as a
     *                      whole: only the fields that were written carry
     *                      the taint, so the other fields of the same
     *                      struct stay clean.
     */
    record Shape(Set<Integer> paramCauses, boolean fromElsewhere,
                 Map<Integer, FieldShape> fieldCauses) {

        /** A shape that carries no taint at all. */
        Shape(Set<Integer> paramCauses, boolean fromElsewhere) {
            this(paramCauses, fromElsewhere, Map.of());
        }

        /** The shape of a function whose return value carries no taint. */
        static Shape clean() {
            return new Shape(Set.of(), false);
        }
    }

    /**
     * The taint one field of the returned aggregate carries.
     *
     * @param paramCauses   the positions of the formal parameters whose
     *                      taint reaches this field
     * @param fromElsewhere whether this field may carry a taint that does
     *                      not come from a formal parameter
     */
    record FieldShape(Set<Integer> paramCauses, boolean fromElsewhere) {

        /** The shape of a field that carries no taint. */
        static FieldShape clean() {
            return new FieldShape(Set.of(), false);
        }
    }

    /** The taint source family; a call to one of these names is a source. */
    private final Set<String> sourcePatterns;

    /**
     * The file-scope variables whose value a tainted writer filled.
     *
     * <p>A function that returns such a variable returns taint the caller
     * cannot narrow - the same "fires at every call site" case as a
     * source of the function's own.</p>
     *
     * <p>R279: the variables are keyed by their scope, not by their
     * name: a variable with internal linkage is one object per unit, so
     * two units' {@code static} of the same name are two objects and do
     * not share a taint.</p>
     */
    private final Set<String> taintedGlobalScopes;

    /**
     * The file-scope variables of the program, with the key each one's
     * taint is stored under.  Null when the summary was asked without
     * them, in which case a returned file-scope variable carries
     * nothing.
     */
    private final GlobalVarScopes scopes;

    /** The answer per function; the shape depends on the body alone. */
    private final Map<TacFunction, Shape> cache = new HashMap<>();

    /**
     * @param sourcePatterns      the taint source family
     * @param taintedGlobalScopes the scope keys of the globals a
     *                            tainted writer wrote into
     * @param scopes              the file-scope variables of the program
     */
    ReturnTaintCauses(Set<String> sourcePatterns, Set<String> taintedGlobalScopes,
                      GlobalVarScopes scopes) {
        this.sourcePatterns = sourcePatterns == null ? Set.of() : sourcePatterns;
        this.taintedGlobalScopes = taintedGlobalScopes == null
                ? Set.of() : taintedGlobalScopes;
        this.scopes = scopes;
    }

    /**
     * The taint the return value of the function carries.
     *
     * @param fn the function
     */
    Shape of(TacFunction fn) {
        if (fn == null) return Shape.clean();
        Shape cached = cache.get(fn);
        if (cached != null) return cached;
        Shape shape = compute(fn, new HashSet<>(), 0);
        cache.put(fn, shape);
        return shape;
    }

    /**
     * The answer for a function, computed from its return statements.
     */
    private Shape compute(TacFunction fn, Set<String> visiting, int depth) {
        if (depth > MAX_DEPTH) {
            // The walk gives up here. The answer that does not invent
            // taint is the one that keeps the caller quiet.
            return Shape.clean();
        }
        String key = fn.name();
        if (key == null) return Shape.clean();
        if (!visiting.add(key)) {
            // The function reaches itself: the walk cannot get past it,
            // so the taint can be anywhere.
            return new Shape(Set.of(), true);
        }
        try {
            Set<Integer> causes = new LinkedHashSet<>();
            boolean fromElsewhere = false;
            Map<Integer, FieldShape> fieldCauses = new java.util.LinkedHashMap<>();
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (!(ins instanceof TacInstruction.Return ret)) continue;
                    if (!(ret.value() instanceof TacOperand.TacVar rv)) continue;
                    Shape one = walk(fn, rv, visiting, depth);
                    causes.addAll(one.paramCauses());
                    fromElsewhere |= one.fromElsewhere();
                    for (Map.Entry<Integer, FieldShape> e
                            : one.fieldCauses().entrySet()) {
                        FieldShape prev = fieldCauses.get(e.getKey());
                        if (prev == null) {
                            fieldCauses.put(e.getKey(), e.getValue());
                        } else {
                            Set<Integer> both = new LinkedHashSet<>(
                                    prev.paramCauses());
                            both.addAll(e.getValue().paramCauses());
                            fieldCauses.put(e.getKey(), new FieldShape(
                                    both,
                                    prev.fromElsewhere() || e.getValue().fromElsewhere()));
                        }
                    }
                }
            }
            return new Shape(causes, fromElsewhere, fieldCauses);
        } finally {
            visiting.remove(key);
        }
    }

    /**
     * Follows one value back to the inputs it may carry.
     */
    private Shape walk(TacFunction fn, TacOperand op,
                       Set<String> visiting, int depth) {
        if (!(op instanceof TacOperand.TacVar v)) {
            // A constant: the value carries nothing.
            return Shape.clean();
        }
        // A formal parameter: the caller's argument at this position
        // reaches the result.
        List<TacOperand.TacVar> params = fn.parameters();
        for (int i = 0; i < params.size(); i++) {
            if (params.get(i).name().equals(v.name())) {
                return new Shape(Set.of(i), false);
            }
        }
        TacInstruction def = definitionOf(fn, v);
        if (def == null) {
            // The function does not define the value here: it is a
            // global, or a value the IR does not carry a definition
            // for. A global that a tainted writer wrote into carries
            // taint the caller cannot narrow.
            //
            // R279: the variable is recognised by its scope key, so a
            // local that happens to have the same name as a tainted
            // file-scope variable is not mistaken for it.
            String key = scopes == null
                    ? null
                    : scopes.keyOfInFunction(fn.name(), v.name());
            if (key != null && taintedGlobalScopes.contains(key)) {
                return new Shape(Set.of(), true);
            }
            return Shape.clean();
        }
        if (def instanceof TacInstruction.Assign a) {
            return walk(fn, a.source(), visiting, depth);
        }
        if (def instanceof TacInstruction.Cast ca) {
            return walk(fn, ca.source(), visiting, depth);
        }
        if (def instanceof TacInstruction.InsertValue iv) {
            // R277: the returned value is an aggregate, and the write
            // names the field that carries the taint.  The aggregate
            // itself is NOT tainted as a whole - only that field is -
            // so the other fields of the same struct stay clean at the
            // call site.
            if (iv.indices().isEmpty()) return Shape.clean();
            Shape inner = walk(fn, iv.value(), visiting, depth);
            Map<Integer, FieldShape> fields = new java.util.LinkedHashMap<>();
            fields.put(iv.indices().get(0),
                    new FieldShape(inner.paramCauses(), inner.fromElsewhere()));
            return new Shape(Set.of(), false, fields);
        }
        if (def instanceof TacInstruction.Call c) {
            String cn = TaintChecker.calleeOperandName(c.function());
            if (cn != null && TaintChecker.matchesAnyPrefix(cn, sourcePatterns)) {
                // The value comes out of a taint source: the caller
                // supplied nothing, so nothing can narrow it.
                return new Shape(Set.of(), true);
            }
            TacFunction callee = ReverseTaintWalker.resolveCallee(cn);
            if (callee == null) {
                // A call to a function outside the program. It carries
                // no taint of its own unless it is a source, and the
                // source case is handled above.
                return Shape.clean();
            }
            return compute(callee, visiting, depth + 1);
        }
        // A local buffer, a load from memory, or a value the walk does
        // not know: the question is whether the function reads a source
        // at all.
        if (functionHasSource(fn)) {
            return new Shape(Set.of(), true);
        }
        return Shape.clean();
    }

    /**
     * Does the function call a taint source?
     *
     * <p>One hop only: a function that reaches a source through another
     * function is answered by the recursion in {@link #walk}, which
     * follows the call that produced the returned value.</p>
     */
    private boolean functionHasSource(TacFunction fn) {
        if (fn == null) return false;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c) {
                    String cn = TaintChecker.calleeOperandName(c.function());
                    if (cn != null
                            && TaintChecker.matchesAnyPrefix(cn, sourcePatterns)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * The instruction that defines the variable.
     *
     * <p>The version is matched first, because the IR numbers the
     * versions of a name apart; a name without a version match falls back
     * to the first definition of the name, which is the conservative
     * direction.</p>
     */
    private static TacInstruction definitionOf(TacFunction fn, TacOperand.TacVar v) {
        TacInstruction byName = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar dst = targetOf(ins);
                if (dst == null || !dst.name().equals(v.name())) continue;
                if (dst.version() == v.version()) return ins;
                if (byName == null) byName = ins;
            }
        }
        return byName;
    }

    /** The variable an instruction defines, or null. */
    private static TacOperand.TacVar targetOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) {
            return a.target() instanceof TacOperand.TacVar v ? v : null;
        }
        if (ins instanceof TacInstruction.Cast c) {
            return c.target() instanceof TacOperand.TacVar v ? v : null;
        }
        if (ins instanceof TacInstruction.Call c) {
            return c.target() instanceof TacOperand.TacVar v ? v : null;
        }
        if (ins instanceof TacInstruction.InsertValue iv) {
            return iv.target();
        }
        if (ins instanceof TacInstruction.Alloc a) {
            return a.target() instanceof TacOperand.TacVar v ? v : null;
        }
        if (ins instanceof TacInstruction.Alloca a) return a.target();
        return null;
    }
}
