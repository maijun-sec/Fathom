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
package org.fathom.dfa.analyze;

import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;

/**
 * R277: the taint a function writes into the storage its formal
 * parameters name.
 *
 * <p>Ported in shape from Plumb's {@code SideEffect.writesParamIndices} and
 * {@code FieldOp}.  The question is not "does the function write" but
 * <em>which of the caller's locations the write lands on</em>.  A helper
 * that fills a buffer the caller passed in changes the caller's world, and
 * a summary that cannot say <em>which</em> parameter was written cannot
 * tell that apart from a helper that writes a buffer of its own.</p>
 *
 * <p>Plumb keeps the written parameter indices and the fields it writes;
 * Fathom keeps the same two things plus the <em>cause</em> of the taint,
 * because the cause is what decides whether the write matters at a given
 * call site:</p>
 *
 * <ul>
 *   <li>a write of a value the callee received from a formal parameter
 *       matters only when the caller passed a tainted value there;</li>
 *   <li>a write of a value the callee read from a source of its own
 *       matters at every call site - nothing the caller does can narrow
 *       it.</li>
 * </ul>
 *
 * <p>The two shapes the walk recognises are the ones the TAC produces:</p>
 *
 * <ul>
 *   <li>a <b>store</b> whose address is a formal parameter - {@code *(slot) = v;}
 *       the whole pointee is written;</li>
 *   <li>a <b>store</b> whose value is an <b>insert-value</b> - {@code b->text = v;}
 *       lowers to {@code *(b) = insertvalue(load(b), v, 0)}, so the write names
 *       one field of the pointee;</li>
 *   <li>a <b>source call</b> whose argument is a formal parameter - a source
 *       that fills a buffer writes into the buffer, so the parameter's
 *       pointee receives the taint of the source.</li>
 * </ul>
 */
final class ParamWriteTaintCauses {

    /** The taint comes from a source of the callee's own, not from a parameter. */
    static final int SOURCE = -1;

    /** The write covers the whole pointee, not one field of it. */
    static final int NO_FIELD = -1;

    /** No cause could be found - the write carries nothing. */
    private static final int NO_CAUSE = -2;

    /**
     * One write.
     *
     * @param written the formal parameter whose pointee is written
     * @param field   the field ordinal of the aggregate that is written, or
     *                {@link #NO_FIELD} when the whole pointee is
     * @param cause   the formal parameter the taint comes from, or
     *                {@link #SOURCE} for a source of the callee's own
     * @param path    the element path <em>inside</em> the pointee that is
     *                written - empty when the whole pointee is written.
     *                An entry is either the text of a literal index, or
     *                {@code "$"} followed by the index of a formal
     *                parameter that carries the index.
     */
    record Link(int written, int field, int cause, List<String> path) {

        /** A write of the whole pointee of the parameter. */
        Link(int written, int field, int cause) {
            this(written, field, cause, List.of());
        }
    }

    /** The answer for one function. */
    record Shape(Set<Link> links) {

        /** The shape of a function that writes no taint through a parameter. */
        static Shape none() {
            return new Shape(Set.of());
        }

        boolean isEmpty() {
            return links.isEmpty();
        }
    }

    /** The taint source family; a call to one of these names is a source. */
    private final Set<String> sourcePatterns;

    /** The answer per function; the shape depends on the body alone. */
    private final Map<TacFunction, Shape> cache = new HashMap<>();

    ParamWriteTaintCauses(Set<String> sourcePatterns) {
        this.sourcePatterns = sourcePatterns == null ? Set.of() : sourcePatterns;
    }

    /**
     * The writes the function performs through its formal parameters.
     *
     * @param fn the function
     */
    Shape of(TacFunction fn) {
        if (fn == null) return Shape.none();
        Shape cached = cache.get(fn);
        if (cached != null) return cached;
        Shape shape = compute(fn);
        cache.put(fn, shape);
        return shape;
    }

    /** The answer for a function, computed from its body. */
    private Shape compute(TacFunction fn) {
        List<TacOperand.TacVar> params = fn.parameters();
        if (params.isEmpty()) return Shape.none();
        Set<Link> links = new LinkedHashSet<>();
        boolean hasSource = functionHasSource(fn);
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Store st) {
                    addStoreLink(fn, st, params, hasSource, links);
                } else if (ins instanceof TacInstruction.Call c) {
                    addSourceLink(c, params, links);
                }
            }
        }
        return new Shape(links);
    }

    /**
     * A store through a formal parameter.
     *
     * <p>The written parameter is the one the store's address names.  The
     * cause is the value the store writes: a formal parameter when the
     * value is one, and the callee's own source when the value comes from
     * somewhere the caller cannot narrow.</p>
     *
     * <p>R277: the store may also write at a path <em>inside</em> the
     * pointee - {@code slot[1] = v;} lowers to a store whose address is a
     * GEP of the parameter.  The path the GEP carries is relative to the
     * pointee, so the caller has to re-root it onto its own storage; the
     * summary keeps it as it stands.</p>
     */
    private void addStoreLink(TacFunction fn, TacInstruction.Store st,
                               List<TacOperand.TacVar> params, boolean hasSource,
                               Set<Link> links) {
        int written = parameterIndex(st.address(), params);
        List<String> path = List.of();
        if (written < 0) {
            GepWrite gw = writtenThroughGep(fn, st, params);
            if (gw == null) return;
            written = gw.parameter();
            path = gw.path();
        }
        int field = NO_FIELD;
        TacOperand value = st.value();
        if (value instanceof TacOperand.TacVar v) {
            TacInstruction def = definitionOf(fn, v);
            if (def instanceof TacInstruction.InsertValue iv
                    && !iv.indices().isEmpty()) {
                // `b->text = v` - the write names one field of the pointee.
                field = iv.indices().get(0);
                value = iv.value();
            }
        }
        int cause = causeOf(fn, value, params, hasSource, 0);
        if (cause == NO_CAUSE) return;
        links.add(new Link(written, field, cause, path));
    }

    /**
     * R277: the store writes at a path inside the pointee of a parameter.
     *
     * <p>{@code slot[1] = v;} lowers to {@code *(gep(slot, 1)) = v;}.  The
     * GEP's base is the parameter and its indices are the path inside the
     * pointee.  An index the callee cannot express - neither a literal nor
     * one of its own formal parameters - makes the write unplaceable, so
     * the link is dropped rather than guessed.</p>
     *
     * @return the written parameter and the relative path, or null
     */
    private GepWrite writtenThroughGep(TacFunction fn, TacInstruction.Store st,
                                       List<TacOperand.TacVar> params) {
        if (!(st.address() instanceof TacOperand.TacVar av)) return null;
        return relativePathOf(fn, av, params, 0);
    }

    /**
     * R278: the path of the written address, relative to a parameter.
     *
     * <p>The path is walked from the address outwards, the same way the
     * element path of a read is: a GEP appends its indices to the path of
     * its base, and a load continues the path of the address it read from.
     * That is what makes a path of more than one step visible -
     * {@code slot[1][2] = v;} lowers to</p>
     *
     * <pre>
     *   gep_0 = gep slot_0, 1
     *   load_0 = *(gep_0)
     *   gep_1 = gep load_0, 2
     *   *(gep_1) = v_0
     * </pre>
     *
     * <p>and the path inside the pointee is {@code [1, 2]}: the outer GEP
     * contributes the last step, because the path of a read is built the
     * same way round.</p>
     *
     * <p>The walk only succeeds when it ends at a formal parameter.  A
     * path through a local array is a path of the callee's own storage,
     * which the caller has no say over, so it is not a write through a
     * parameter at all.</p>
     */
    private GepWrite relativePathOf(TacFunction fn, TacOperand addr,
                                    List<TacOperand.TacVar> params, int depth) {
        if (addr == null || depth > 8) return null;
        if (!(addr instanceof TacOperand.TacVar av)) return null;
        TacInstruction def = definitionOf(fn, av);
        if (def instanceof TacInstruction.GetElementPtr g) {
            GepWrite inner = relativePathOf(fn, g.base(), params, depth + 1);
            if (inner == null) return null;
            java.util.List<String> rel = new java.util.ArrayList<>(inner.path());
            for (TacOperand idx : g.indices()) {
                String text = indexText(fn, idx, params);
                if (text == null) return null;
                rel.add(text);
            }
            return new GepWrite(inner.parameter(), List.copyOf(rel));
        }
        if (def instanceof TacInstruction.Load ld) {
            // The address was read from memory, so the path continues
            // from the place it was read from.
            return relativePathOf(fn, ld.address(), params, depth + 1);
        }
        int base = parameterIndexOf(fn, addr, params, 0);
        if (base < 0) return null;
        return new GepWrite(base, List.of());
    }

    /** R277: the parameter whose pointee is written, and the path inside it. */
    private record GepWrite(int parameter, List<String> path) { }

    /**
     * R277: how an index of a relative path is written down.
     *
     * <p>A literal index keeps its text; an index the callee receives as a
     * formal parameter is written as {@code "$"} and the parameter index,
     * so the call site can substitute the value the caller passed.</p>
     */
    private String indexText(TacFunction fn, TacOperand idx,
                              List<TacOperand.TacVar> params) {
        if (idx instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Integer || v instanceof Long) {
                return c.toString();
            }
            return null;
        }
        if (idx instanceof TacOperand.TacVar v) {
            int p = parameterIndex(v, params);
            if (p >= 0) return "$" + p;
        }
        return null;
    }

    /**
     * The index of the formal parameter the operand is, following a cast.
     */
    private int parameterIndexOf(TacFunction fn, TacOperand op,
                                 List<TacOperand.TacVar> params, int depth) {
        if (op == null || depth > 4) return -1;
        if (!(op instanceof TacOperand.TacVar v)) return -1;
        int idx = parameterIndex(v, params);
        if (idx >= 0) return idx;
        TacInstruction def = definitionOf(fn, v);
        if (def instanceof TacInstruction.Cast c) {
            return parameterIndexOf(fn, c.source(), params, depth + 1);
        }
        return -1;
    }

    /**
     * A source that writes into a formal parameter.
     *
     * <p>Fathom's taint is source-driven and its source rule taints every
     * argument of a source call, so the summary says the same thing: the
     * parameter's pointee receives the taint of the source.</p>
     */
    private void addSourceLink(TacInstruction.Call c,
                               List<TacOperand.TacVar> params, Set<Link> links) {
        String cn = TaintChecker.calleeOperandName(c.function());
        if (cn == null || !TaintChecker.matchesAnyPrefix(cn, sourcePatterns)) return;
        for (TacOperand arg : c.arguments()) {
            int written = parameterIndex(arg, params);
            if (written >= 0) links.add(new Link(written, NO_FIELD, SOURCE));
        }
    }

    /**
     * Where the taint of a written value comes from.
     *
     * <p>The walk follows the definitions of the value, the way
     * {@link ReturnTaintCauses} follows a returned value: a formal
     * parameter is the caller's value, a call to a source is a taint the
     * caller cannot narrow, and a value the walk cannot place is answered
     * from the function as a whole.</p>
     */
    private int causeOf(TacFunction fn, TacOperand value,
                        List<TacOperand.TacVar> params, boolean hasSource,
                        int depth) {
        if (value == null || depth > 8) return NO_CAUSE;
        if (!(value instanceof TacOperand.TacVar v)) return NO_CAUSE;
        int idx = parameterIndex(v, params);
        if (idx >= 0) return idx;
        TacInstruction def = definitionOf(fn, v);
        if (def == null) return hasSource ? SOURCE : NO_CAUSE;
        if (def instanceof TacInstruction.Assign a) {
            return causeOf(fn, a.source(), params, hasSource, depth + 1);
        }
        if (def instanceof TacInstruction.Cast c) {
            return causeOf(fn, c.source(), params, hasSource, depth + 1);
        }
        if (def instanceof TacInstruction.Call c) {
            String cn = TaintChecker.calleeOperandName(c.function());
            if (cn != null && TaintChecker.matchesAnyPrefix(cn, sourcePatterns)) {
                return SOURCE;
            }
            return hasSource ? SOURCE : NO_CAUSE;
        }
        // A load from memory, or a value the walk does not know: the
        // question is whether the function reads a source at all.
        return hasSource ? SOURCE : NO_CAUSE;
    }

    /** The index of the formal parameter the operand is, or -1. */
    private static int parameterIndex(TacOperand op, List<TacOperand.TacVar> params) {
        if (!(op instanceof TacOperand.TacVar v)) return -1;
        for (int i = 0; i < params.size(); i++) {
            if (params.get(i).name().equals(v.name())) return i;
        }
        return -1;
    }

    /**
     * Does the function call a taint source?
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
     * <p>The version is matched first, because the IR numbers the versions
     * of a name apart; a name without a version match falls back to the
     * first definition of the name, which is the conservative direction.</p>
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
        if (ins instanceof TacInstruction.Load ld) {
            // R278: the path of a write may continue from a load - the
            // address that was read from is where the path lives.
            return ld.target() instanceof TacOperand.TacVar v ? v : null;
        }
        if (ins instanceof TacInstruction.Alloca a) return a.target();
        if (ins instanceof TacInstruction.GetElementPtr g) {
            // The GEP's target is already a TacVar, so an instanceof on
            // it would be an unconditional pattern - a Java 21 form the
            // module does not compile with.
            return g.target();
        }
        return null;
    }
}
