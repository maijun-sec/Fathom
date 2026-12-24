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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.analyze;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * R317: the one reader of <em>where inside a formal parameter a value
 * sits</em>.
 *
 * <h3>Why one reader</h3>
 *
 * <p>Two checkers answered this question and answered it differently.
 * The taint side walked the producer chain of an expression and spelled
 * a step on a pointer as an index step; the memory-leak side built a
 * table of every variable in the function and spelled the same step as
 * a dereference followed by an index step.  Two spellings of one shape
 * drift apart, and the drift shows up as a flow that is silent on one
 * side and reported on the other: the caller says "element 0" and the
 * callee says "the thing element 0 points at", and the two never
 * meet.</p>
 *
 * <p>This class is the reader both sides use now.  The rules are
 * here, once:</p>
 *
 * <h3>The rules</h3>
 *
 * <ul>
 *   <li><b>A formal parameter itself</b> - the whole path.  The
 *       parameter's own value is one place.</li>
 *   <li><b>A copy</b> ({@code Assign}, {@code Cast}) - the source's
 *       origin.  The copy carries what the source carried, and the
 *       taint of a parameter reaches a copy of it.</li>
 *   <li><b>An index step</b> - an element pointer, or an element read
 *       through a container's member call.  A step on a pointer is an
 *       index step and <em>not</em> a dereference: {@code p[i]} is the
 *       element at {@code p + i}, which is what the caller says too -
 *       the caller has the array and says "element i" while the callee
 *       has the pointer to its first element and says the same
 *       thing.</li>
 *   <li><b>A member step</b> - a member read out of an aggregate.  The
 *       member is named by its ordinal, because that is the one
 *       identity both sides of a call agree on.</li>
 *   <li><b>A dereference step</b> - a load of the parameter itself.
 *       The load reads the value the parameter points at, one
 *       dereference below it.  A load of an <em>element address</em>
 *       reads the element itself: the element is a place of its own,
 *       and what it holds is not one step further in.</li>
 * </ul>
 *
 * <p>Two entry points, one rule set: {@link #originOf} walks the
 * producer chain of one expression, and {@link #of} builds the table
 * of every variable in the function.  The walk is what the taint side
 * asks; the table is what the memory-leak side asks.</p>
 *
 * <h3>R317: which convention won</h3>
 *
 * <p>The two sides spelled a step on a pointer differently, and the
 * difference decided whether a flow was seen at all.  The taint side
 * said "element 0"; the memory-leak side said "the thing element 0
 * points at".  A caller with an array says "element 0" - the array's
 * first element - and a callee with a pointer to that array says
 * "element 0" as well, because the pointer's first element <em>is</em>
 * the array's first element.  The memory-leak side's spelling put the
 * two one level apart, and the two sides of the call never met.</p>
 *
 * <p>So the rule is the taint side's, and it is now the rule of both:
 * <b>a step on a pointer is an index step</b>, with no dereference in
 * front of it.  The load of an element address reads the element - a
 * load of the object itself reads what the pointer in it points at,
 * one dereference below.</p>
 *
 * <p>A third walk lives here too: {@link #placeOf} answers "which
 * <em>place</em> holds this value" - the object and the path inside
 * it - where {@link #originOf} answers "whose value is this".  The
 * two differ on a copy, and they have to: the value of a copy is the
 * value of its source, but a copy has a slot of its own.</p>
 */
public final class ParamReads {

    /**
     * Where a value came from: a formal parameter, and the path inside
     * it that the value sits at.
     *
     * @param paramIndex the index of the formal parameter
     * @param path       where inside the parameter the value sits
     */
    public record Read(int paramIndex, ParamPath path) { }

    /**
     * R317: the place a value sits at - the object it belongs to, and
     * the path inside that object.
     *
     * <p>The question {@link Read} asks is "which formal parameter does
     * this come from"; this one asks "which <em>place</em> does this
     * live in".  The second question is what the release side needs: a
     * release of {@code s.field} is a release of the <em>place</em>
     * {@code s.field}, and the name of the temporary the front end
     * read that member into says nothing about it.</p>
     *
     * @param root the object the value belongs to
     * @param path where inside that object the value sits
     */
    public record Place(TacOperand.TacVar root, ParamPath path) {

        /** The place of the object's own value. */
        public static Place of(TacOperand.TacVar root) {
            return new Place(root, ParamPath.whole());
        }
    }

    /** How many rounds the fixed point may take. */
    private static final int MAX_ROUNDS = 16;

    /** The default bound of the producer-chain walk. */
    public static final int MAX_DEPTH = 4;

    private final TacFunction fn;
    private final Map<String, TacInstruction> producers;
    private final Map<String, Read> reads;

    private ParamReads(TacFunction fn, Map<String, TacInstruction> producers) {
        this.fn = fn;
        this.producers = producers;
        this.reads = computeReads();
    }

    /**
     * The reader of a function.
     *
     * @param fn the function
     * @return the reader
     */
    public static ParamReads of(TacFunction fn) {
        return of(fn, producerMap(fn));
    }

    /**
     * The reader of a function, with a producer map the caller already
     * has.
     *
     * @param fn        the function
     * @param producers the instruction that defined each variable
     * @return the reader
     */
    public static ParamReads of(TacFunction fn,
            Map<String, TacInstruction> producers) {
        return new ParamReads(fn, producers);
    }

    /**
     * The table of every variable of the function: where the value it
     * holds came from.
     */
    public Map<String, Read> reads() {
        return reads;
    }

    /**
     * Where a variable of the function came from, or null when it did
     * not come from a parameter.
     */
    public Read readOf(String varName) {
        return varName == null ? null : reads.get(varName);
    }

    // ─── the walk ─────────────────────────────────────────────────────

    /**
     * Where an expression came from: the formal parameter it comes
     * from, and the path inside it.
     *
     * @param op      the expression
     * @param params  the formal parameters of the function
     * @param fn      the function
     * @param producers the instruction that defined each variable
     * @param depth   how far the walk may go
     * @return the origin, or null when the expression does not come
     *         from a parameter
     */
    public static Read originOf(TacOperand op,
            List<TacOperand.TacVar> params,
            TacFunction fn,
            Map<String, TacInstruction> producers,
            int depth) {
        if (depth > MAX_DEPTH) return null;
        if (op == null) return null;
        if (!(op instanceof TacOperand.TacVar tv)) return null;
        int direct = paramIndexOf(tv, params);
        if (direct >= 0) return new Read(direct, ParamPath.whole());
        TacInstruction producer = producers == null ? null : producers.get(tv.toString());
        if (producer == null) return null;
        if (producer instanceof TacInstruction.Assign a) {
            return originOf(a.source(), params, fn, producers, depth + 1);
        }
        if (producer instanceof TacInstruction.Cast c) {
            return originOf(c.source(), params, fn, producers, depth + 1);
        }
        if (producer instanceof TacInstruction.GetElementPtr g) {
            Read base = originOf(g.base(), params, fn, producers, depth + 1);
            if (base == null) return null;
            List<String> steps = new ArrayList<>(base.path().steps());
            steps.addAll(elementPath(g, producers).steps());
            return new Read(base.paramIndex(), ParamPath.of(steps));
        }
        return null;
    }

    /**
     * The path of the element an element pointer points at.
     *
     * <p>The two sides of a call have to name the same element, so a
     * constant index becomes the number itself.  An index that is not
     * a constant keeps its name - the two sides then agree only when
     * they use the same variable, which is the honest outcome.</p>
     */
    public static ParamPath elementPath(TacInstruction.GetElementPtr gep,
            Map<String, TacInstruction> producers) {
        if (gep.indices().size() != 1) {
            List<String> steps = new ArrayList<>();
            for (TacOperand idx : gep.indices()) {
                steps.add(ParamPath.indexStep(idx.toString()));
            }
            return ParamPath.of(steps);
        }
        TacOperand idx = gep.indices().get(0);
        if (idx instanceof TacOperand.TacConst tc) {
            Object v = tc.value();
            if (v instanceof Integer i) return ParamPath.index(String.valueOf(i));
            if (v instanceof Long l) return ParamPath.index(String.valueOf(l));
            return ParamPath.index(ParamPath.UNRESOLVED_INDEX);
        }
        if (idx instanceof TacOperand.TacVar v) {
            // A constant that came through a temporary still names a
            // position that both sides of the call can agree on.
            TacInstruction p = producers == null ? null : producers.get(v.toString());
            if (p instanceof TacInstruction.Cast c
                    && c.source() instanceof TacOperand.TacConst tc
                    && tc.value() instanceof Integer i) {
                return ParamPath.index(String.valueOf(i));
            }
            return ParamPath.index(v.toString());
        }
        return ParamPath.index(ParamPath.UNRESOLVED_INDEX);
    }

    /**
     * Where a value that reaches a sink came from: the formal
     * parameter it comes from, and the path inside it.
     *
     * <p>The same rules as {@link #originOf}, plus the three shapes
     * that read a value out of memory or out of a container: a load, a
     * member read, and an element read through a member call.</p>
     */
    public static Read sinkArgOriginOf(TacOperand op,
            List<TacOperand.TacVar> params,
            TacFunction fn,
            Map<String, TacInstruction> producers,
            int depth) {
        if (depth > MAX_DEPTH) return null;
        if (op == null) return null;
        if (!(op instanceof TacOperand.TacVar tv)) return null;
        int direct = paramIndexOf(tv, params);
        if (direct >= 0) return new Read(direct, ParamPath.whole());
        TacInstruction producer = producers == null ? null : producers.get(tv.toString());
        if (producer == null) return null;
        if (producer instanceof TacInstruction.Assign a) {
            return sinkArgOriginOf(a.source(), params, fn, producers, depth + 1);
        }
        if (producer instanceof TacInstruction.Cast c) {
            return sinkArgOriginOf(c.source(), params, fn, producers, depth + 1);
        }
        if (producer instanceof TacInstruction.Load ld) {
            // The value was read from memory: what it holds is the
            // content of the location the address names.
            return addressOriginOf(ld.address(), params, fn, producers, depth + 1);
        }
        if (producer instanceof TacInstruction.ExtractValue ev) {
            // A member read out of a formal parameter names the member
            // the value sits in.  The aggregate the member is read
            // from is the parameter itself when the struct was passed
            // by value, and then the value sits one member step below
            // the parameter.  The member is named by its ordinal: two
            // names can be the same location - the members of a union
            // share one slot - and the ordinal is the one identity
            // both sides of a call agree on.
            if (ev.indices().isEmpty()) return null;
            Read base = originOf(ev.aggregate(), params, fn, producers, depth + 1);
            if (base == null) return null;
            List<String> steps = new ArrayList<>(base.path().steps());
            steps.add(ParamPath.memberStep(ev.indices().get(0)));
            return new Read(base.paramIndex(), ParamPath.of(steps));
        }
        if (producer instanceof TacInstruction.GetElementPtr g) {
            // R317: an element pointer is deliberately NOT an origin
            // here.  The taint side asks a different question about an
            // element - "which element of the object does the sink
            // argument name" - and it answers it with the element
            // machinery of its own.  Folding the element pointer into
            // this walk would give the sink argument an origin it
            // never had, and every one of those is a finding.
            return null;
        }
        if (producer instanceof TacInstruction.Call mc) {
            // R281: the result of a call through a member is one element
            // of the object the member was read from.  A C++ container
            // reads its elements that way - `list.back()` is a call
            // through the container's own member - so the element the
            // value sits in is one step below the parameter.
            MemberCalls.MemberCall member = MemberCalls.of(mc, producers);
            if (member == null) return null;
            String key = ContainerElements.readerKey(
                    member.memberName(), mc.arguments());
            if (key == null) return null;
            Read base = originOf(member.aggregate(), params, fn, producers, depth + 1);
            if (base == null) return null;
            List<String> steps = new ArrayList<>(base.path().steps());
            steps.add(ParamPath.indexStep(key));
            return new Read(base.paramIndex(), ParamPath.of(steps));
        }
        return null;
    }

    /**
     * Where the value an address names came from.
     *
     * <p>A load reads the content of the location its address names.
     * When the address is the parameter itself, the location is the
     * value the parameter points at - one dereference below it.  When
     * the address is an element address, the location is one element
     * of the object the parameter points at, and the element is a
     * place of its own.</p>
     */
    public static Read addressOriginOf(TacOperand address,
            List<TacOperand.TacVar> params,
            TacFunction fn,
            Map<String, TacInstruction> producers,
            int depth) {
        Read origin = originOf(address, params, fn, producers, depth);
        if (origin == null) return null;
        if (origin.path().isWhole()) {
            return new Read(origin.paramIndex(), ParamPath.deref());
        }
        return origin;
    }

    // ─── the place ────────────────────────────────────────────────────

    /**
     * Where a value sits: the object it belongs to, and the path
     * inside that object.
     *
     * <p>The rules are the ones of {@link #originOf}, but the walk
     * stops at any object - a local, a global, a parameter - instead of
     * at a formal parameter, and it answers with the object rather
     * than with an index into the parameter list.</p>
     *
     * <p>The two shapes that the release side cares about:</p>
     * <ul>
     *   <li>a member read: {@code s.field} - the place is the member
     *       of the aggregate, one member step below it;</li>
     *   <li>an element read: {@code s[0]} - the place is the element
     *       of the array, one index step below it.</li>
     * </ul>
     *
     * <p><b>A copy is a place of its own.</b>  {@link #originOf} asks
     * "whose value is this" and follows a copy - the value of a copy
     * is the value of its source.  This walk asks "which slot holds
     * this", and a copy has a slot of its own: {@code q = p} puts the
     * same block in two slots, and a release of either of them gives
     * back the same block - but the two slots are two places, and the
     * release side asks about places.</p>
     *
     * @param op        the expression
     * @param fn        the function
     * @param producers the instruction that defined each variable
     * @param depth     how far the walk may go
     * @return the place, or null when the expression does not come
     *         from a place the walk can name
     */
    public static Place placeOf(TacOperand op,
            TacFunction fn,
            Map<String, TacInstruction> producers,
            int depth) {
        if (depth > MAX_DEPTH) return null;
        if (!(op instanceof TacOperand.TacVar tv)) return null;
        TacInstruction producer =
                producers == null ? null : producers.get(tv.toString());
        if (producer == null) {
            // A local, a global, a parameter: the value lives in the
            // variable's own slot.
            return Place.of(tv);
        }
        if (producer instanceof TacInstruction.GetElementPtr g) {
            Place base = placeOf(g.base(), fn, producers, depth + 1);
            if (base == null) return null;
            return new Place(base.root(),
                    append(base.path(), elementPath(g, producers).steps()));
        }
        if (producer instanceof TacInstruction.ExtractValue ev) {
            if (ev.indices().isEmpty()) return null;
            Place base = placeOf(ev.aggregate(), fn, producers, depth + 1);
            if (base == null) return null;
            return new Place(base.root(), append(base.path(),
                    List.of(ParamPath.memberStep(ev.indices().get(0)))));
        }
        if (producer instanceof TacInstruction.Load ld) {
            // The load reads the content of the location its address
            // names.  When the address is the object itself, the
            // content is what the pointer in it points at - one
            // dereference below.  When the address is a place inside
            // the object - an element, a member - the content is that
            // place's own content, and the place does not move.
            Place addr = placeOf(ld.address(), fn, producers, depth + 1);
            if (addr == null) return null;
            if (addr.path().isWhole()) {
                return new Place(addr.root(), ParamPath.deref());
            }
            return addr;
        }
        if (producer instanceof TacInstruction.InsertValue) {
            // A new aggregate: the value is a new one, and the place it
            // belongs to is the aggregate itself.
            return Place.of(tv);
        }
        if (producer instanceof TacInstruction.Call call) {
            // The element a member call reads out of a container is a
            // place inside the container.
            MemberCalls.MemberCall member = MemberCalls.of(call, producers);
            if (member == null) return Place.of(tv);
            String key = ContainerElements.readerKey(
                    member.memberName(), call.arguments());
            if (key == null) return Place.of(tv);
            Place base = placeOf(member.aggregate(), fn, producers, depth + 1);
            if (base == null) return null;
            return new Place(base.root(), append(base.path(),
                    List.of(ParamPath.indexStep(key))));
        }
        // An allocation, an alloca, a free, a copy: the value lives in
        // the variable's own slot.
        return Place.of(tv);
    }

    /**
     * R380: the value a place holds - the one that was written into it.
     *
     * <p>The inverse of {@link #placeOf}: that one asks where a value
     * sits, this one asks what a place holds.  A place is a variable
     * and a path inside it, and the value in it is the one the last
     * write into that place put there.</p>
     *
     * <p>Two shapes write into a place:</p>
     * <ul>
     *   <li>an element: the indexed store of an array
     *       ({@code array[i] = value}) and the store through the
     *       address of the element ({@code *(p + i) = value});</li>
     *   <li>a member: the aggregate built with the member filled in
     *       ({@code insertvalue}).</li>
     * </ul>
     *
     * <p>Only a place with ONE step is read: an element of an element,
     * or a member of an element, is a place of its own, and the walk
     * does not go there.</p>
     *
     * @param fn        the function
     * @param root      the object the place sits in
     * @param path      the path inside the object
     * @param producers the instruction that defined each variable
     * @param before    the write has to be before this instruction
     * @return the value the place holds, or null when it is unknown
     */
    public static TacOperand valueAtPlace(TacFunction fn,
            TacOperand.TacVar root, ParamPath path,
            Map<String, TacInstruction> producers,
            TacInstruction before) {
        if (fn == null || root == null || path == null) return null;
        List<String> steps = path.steps();
        if (steps.size() != 1) return null;
        if (!path.isMember() && !path.hasIndexStep()) return null;
        String step = steps.get(0);
        TacOperand found = null;
        // R384: a container's append writes a value into one of its
        // elements, and the element it fills is named by the shared
        // reader of the container vocabulary.
        Map<TacInstruction, ContainerElements.Append> appends =
                ContainerElements.appendsOf(fn, producers, before);
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins == before) return found;
                TacOperand value = valueWrittenInto(ins, root, step, producers,
                        appends);
                if (value != null) found = value;
            }
        }
        return found;
    }

    /**
     * R380: the value one instruction writes into the place, or null.
     */
    private static TacOperand valueWrittenInto(TacInstruction ins,
            TacOperand.TacVar root, String step,
            Map<String, TacInstruction> producers,
            Map<TacInstruction, ContainerElements.Append> appends) {
        if (ins instanceof TacInstruction.InsertValue iv) {
            // The target of an insertvalue is already a variable, so
            // there is no pattern to match (and a conditional pattern
            // does not compile on Java 17).
            TacOperand.TacVar tv = iv.target();
            if (!tv.name().equals(root.name())) return null;
            if (iv.indices().isEmpty()) return null;
            if (!ParamPath.memberStep(iv.indices().get(0)).equals(step)) {
                return null;
            }
            return iv.value();
        }
        if (ins instanceof TacInstruction.ArrayStore as) {
            if (!(as.base() instanceof TacOperand.TacVar bv)) return null;
            if (!bv.name().equals(root.name())) return null;
            if (!ParamPath.indexStep(as.index().toString()).equals(step)) {
                return null;
            }
            return as.value();
        }
        if (ins instanceof TacInstruction.Store st) {
            if (!(st.address() instanceof TacOperand.TacVar av)) return null;
            TacInstruction producer =
                    producers == null ? null : producers.get(av.toString());
            if (!(producer instanceof TacInstruction.GetElementPtr gep)) {
                return null;
            }
            if (!(gep.base() instanceof TacOperand.TacVar bv)) return null;
            if (!bv.name().equals(root.name())) return null;
            for (String s : elementPath(gep, producers).steps()) {
                if (s.equals(step)) return st.value();
            }
            return null;
        }
        if (ins instanceof TacInstruction.Call call) {
            // R384: a container's append puts a value into one of its
            // elements.  The element is named by the append's ordinal -
            // the first append fills element 0 - and the container's
            // final append fills the element its back() reads.
            ContainerElements.Append append = appends == null ? null
                    : appends.get(call);
            if (append == null) return null;
            if (!append.container().equals(root.name())) return null;
            boolean positional = ParamPath.indexStep(
                    String.valueOf(append.index())).equals(step);
            boolean last = append.last()
                    && ParamPath.indexStep(ContainerElements.LAST).equals(step);
            if (!positional && !last) return null;
            return append.value();
        }
        return null;
    }

    /**
     * The formal parameter a variable is, or -1 when it is not one.
     *
     * <p>The name and the SSA suffix: the parameter {@code data} and
     * the variable {@code data_0} are the same parameter, and the
     * front end renames them apart.</p>
     */
    public static int paramIndexOf(TacOperand.TacVar tv,
            List<TacOperand.TacVar> params) {
        if (tv == null || params == null) return -1;
        for (int i = 0; i < params.size(); i++) {
            TacOperand.TacVar p = params.get(i);
            if (tv.name().equals(p.name())
                    || tv.name().startsWith(p.name() + "_")) {
                return i;
            }
        }
        return -1;
    }

    // ─── the fixed point ──────────────────────────────────────────────

    /**
     * The table of every variable of the function.
     *
     * <p>The same rules as the walk, applied until nothing changes: a
     * variable that is read out of a parameter carries the parameter's
     * path, however many copies and reads it took to get there.</p>
     */
    private Map<String, Read> computeReads() {
        Map<String, Read> out = new LinkedHashMap<>();
        List<TacOperand.TacVar> params = fn.parameters();
        if (params != null) {
            for (int i = 0; i < params.size(); i++) {
                out.put(params.get(i).toString(),
                        new Read(i, ParamPath.whole()));
            }
        }
        boolean grew = true;
        int rounds = 0;
        while (grew && rounds < MAX_ROUNDS) {
            grew = false;
            rounds++;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    String target = definedName(ins);
                    if (target == null) continue;
                    Read read = readOf(ins, out);
                    if (read == null) continue;
                    Read old = out.get(target);
                    if (!read.equals(old)) {
                        out.put(target, read);
                        grew = true;
                    }
                }
            }
        }
        return out;
    }

    /**
     * Where the value an instruction produces came from.
     *
     * <p>The rules, one kind of instruction at a time.</p>
     */
    private Read readOf(TacInstruction ins, Map<String, Read> reads) {
        if (ins instanceof TacInstruction.Load load) {
            if (!(load.address() instanceof TacOperand.TacVar av)) return null;
            Read base = reads.get(av.toString());
            if (base == null) return null;
            if (base.path().isWhole()) {
                // The address is the parameter itself: the load reads
                // the value the parameter points at.
                return new Read(base.paramIndex(), ParamPath.deref());
            }
            // The address is something else - an element address, or a
            // copy of the parameter.  The element is a place of its
            // own, and what it holds is not one step further in.
            return base;
        }
        if (ins instanceof TacInstruction.GetElementPtr gep) {
            if (!(gep.base() instanceof TacOperand.TacVar bv)) return null;
            Read base = reads.get(bv.toString());
            if (base == null) return null;
            List<String> steps = new ArrayList<>();
            for (TacOperand idx : gep.indices()) {
                steps.add(ParamPath.indexStep(idx.toString()));
            }
            return new Read(base.paramIndex(), append(base.path(), steps));
        }
        if (ins instanceof TacInstruction.ExtractValue ev) {
            if (!(ev.aggregate() instanceof TacOperand.TacVar av)) return null;
            Read base = reads.get(av.toString());
            if (base == null) return null;
            if (ev.indices().isEmpty()) return null;
            return new Read(base.paramIndex(), append(base.path(),
                    List.of(ParamPath.memberStep(ev.indices().get(0)))));
        }
        if (ins instanceof TacInstruction.Assign a) {
            if (!(a.source() instanceof TacOperand.TacVar sv)) return null;
            return reads.get(sv.toString());
        }
        if (ins instanceof TacInstruction.BinaryOp bo) {
            // R345: pointer arithmetic keeps the ORIGIN.  `p + 1` is
            // a value that came from `p`, one step further into the
            // same buffer - and the step itself is a SEPARATE fact
            // (the offset), so the path inside the parameter does not
            // change.
            //
            // Without this the advanced version of a variable had no
            // origin at all: `data = *dataPtr; data++; free(data);`
            // put the read at `data_0` and the release at `data_1`,
            // and the two never met - so a callee that released a
            // pointer it read out of a parameter, at an offset, was
            // invisible (the Juliet CWE-761 flows 63 and 64).
            if (bo.op() != io.github.maijunsec.fathom.tac.ir.BinaryOperator.PLUS
                    && bo.op() != io.github.maijunsec.fathom.tac.ir.BinaryOperator.MINUS) {
                return null;
            }
            if (!(bo.target() instanceof TacOperand.TacVar tv)) return null;
            if (!isPointerType(tv.type())) return null;
            if (!(bo.left() instanceof TacOperand.TacVar lv)) return null;
            return reads.get(lv.toString());
        }
        if (ins instanceof TacInstruction.Cast c) {
            if (!(c.source() instanceof TacOperand.TacVar sv)) return null;
            return reads.get(sv.toString());
        }
        if (ins instanceof TacInstruction.Call call) {
            // The element a member call reads out of a container is a
            // place inside the parameter, and the member's name says
            // which one: `back()` reads the last element, `at(2)`
            // reads the third.  The same vocabulary the taint side
            // uses (ContainerElements), so the two say the same thing.
            MemberCalls.MemberCall member = MemberCalls.of(call, producers);
            if (member == null) return null;
            if (!ContainerElements.isReader(member.memberName())) return null;
            if (!(member.aggregate() instanceof TacOperand.TacVar av)) {
                return null;
            }
            Read base = reads.get(av.toString());
            if (base == null) return null;
            String key = ContainerElements.readerKey(
                    member.memberName(), call.arguments());
            if (key == null) return null;
            return new Read(base.paramIndex(), append(base.path(),
                    List.of(ParamPath.indexStep(key))));
        }
        return null;
    }

    // ─── the shared helpers ───────────────────────────────────────────

    /**
     * The instruction that defined each variable of a function.
     *
     * <p>One map for the whole program would be the cheapest thing to
     * build, but the variables of two functions can share a name and
     * their definitions are different - so the map is per
     * function.</p>
     */
    public static Map<String, TacInstruction> producerMap(TacFunction fn) {
        Map<String, TacInstruction> out = new HashMap<>();
        if (fn == null) return out;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand target = targetOf(ins);
                if (target instanceof TacOperand.TacVar tv) {
                    out.put(tv.toString(), ins);
                }
            }
        }
        return out;
    }

    /**
     * The variable an instruction defines, or null.
     */
    public static TacOperand targetOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) return a.target();
        if (ins instanceof TacInstruction.Cast c) return c.target();
        if (ins instanceof TacInstruction.Load l) return l.target();
        if (ins instanceof TacInstruction.GetElementPtr g) return g.target();
        if (ins instanceof TacInstruction.ExtractValue e) return e.target();
        if (ins instanceof TacInstruction.InsertValue i) return i.target();
        if (ins instanceof TacInstruction.Alloca a) return a.target();
        if (ins instanceof TacInstruction.Alloc a) return a.target();
        if (ins instanceof TacInstruction.Call c) return c.target();
        // R345: a binary operation produces a variable too - it is the
        // TEMPORARY a pointer arithmetic leaves behind (`data + 1`).
        // The list used to stop before it, so the origin walk never
        // saw the arithmetic: the variable the arithmetic produced had
        // no origin, and the variable that took it had none either.
        //
        // A unary operation is not here: it produces a value, not a
        // pointer, and no reader of this table asks about one.
        if (ins instanceof TacInstruction.BinaryOp b) return b.target();
        return null;
    }

    /**
     * The BASE names of the variables a function declares.
     *
     * <p>R344: the Alloca is <em>not</em> the list of a function's
     * objects.  The front end emits an Alloca for the FIRST local of a
     * class type and lets the constructor call define the rest, so a
     * table built from the AllocAs misses every object but the first -
     * and the object a rule is about is often the second one.  What
     * says "this function declares it" is the DEFINITION: a variable
     * some instruction of the function defines.</p>
     *
     * <p>A formal parameter is not one: the function did not create it,
     * and two references may well be two names for one object - so an
     * assignment between two parameters is not an assignment between
     * two objects.</p>
     *
     * <p>The names are the BASE names, not the versioned ones: the
     * constructor call defines {@code b_0} and the assignment later
     * defines {@code b_1}, and both are the one object {@code b}.</p>
     */
    public static Set<String> declaredNames(TacFunction fn) {
        Set<String> out = new LinkedHashSet<>();
        if (fn == null) return out;
        Set<String> params = new LinkedHashSet<>();
        for (TacOperand.TacVar p : fn.parameters()) {
            params.add(p.name());
        }
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand target = targetOf(ins);
                if (!(target instanceof TacOperand.TacVar tv)) continue;
                out.add(tv.name());
            }
        }
        out.removeAll(params);
        return out;
    }

    /**
     * The versioned name of the variable an instruction defines, or
     * null.
     *
     * <p>Two versions of one variable are two different places, so the
     * name carries the version.</p>
     */
    public static String definedName(TacInstruction ins) {
        TacOperand target = targetOf(ins);
        if (target instanceof TacOperand.TacVar tv) return tv.toString();
        return null;
    }

    /**
     * Is this operand a pointer - something a step on it moves along?
     *
     * <p>A standard-library container is neither: the TAC gives it no
     * usable type, and the element of it is read with a pointer
     * arithmetic step anyway.</p>
     */
    public static boolean isPointerValued(TacOperand base) {
        if (!(base instanceof TacOperand.TacVar v)) return false;
        return isPointerType(v.type());
    }

    /**
     * Does this type name a pointer?
     */
    public static boolean isPointerType(TacType t) {
        if (t instanceof TacType.Qualified q) return isPointerType(q.inner());
        return t instanceof TacType.Pointer;
    }

    /**
     * A path with more steps.
     */
    public static ParamPath append(ParamPath base, List<String> steps) {
        List<String> all = new ArrayList<>(base.steps());
        all.addAll(steps);
        return ParamPath.of(all);
    }
}
