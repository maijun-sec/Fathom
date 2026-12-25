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

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.CfgLiveness;
import io.github.maijunsec.fathom.dfa.analyze.ParamPath;
import io.github.maijunsec.fathom.dfa.analyze.ParamReads;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * R315: the one reader of the memory operations of the IR.
 *
 * <p>The release side of the memory checkers used to answer the
 * "is this a release, and of what" question in four places, each
 * with its own copy of the name matching.  Two readers of one shape
 * drift apart, and the drift shows up as a flow that is silent on one
 * side and reported on the other, so the readers live here now and
 * the checkers delegate.</p>
 *
 * <p>What the readers answer:</p>
 * <ul>
 *   <li>{@link #calleeName} - the name of a call's callee.  The IR
 *       names a call target {@code "free_0"} and tells the calls of
 *       one function apart by the trailing number, so the reader
 *       strips it.</li>
 *   <li>{@link #isFreeCall} / {@link #isAllocCall} - whether a call
 *       releases memory or produces an allocation.</li>
 *   <li>{@link #freeOperandOf} - the variable a release releases.</li>
 *   <li>{@link #freedParamsOf} - which parameters of a callee it
 *       releases, and at which level.  The level is the R314
 *       distinction: a callee that releases its parameter releases
 *       <em>the parameter</em>, and a callee that releases
 *       {@code *param} releases <em>what the parameter points at</em>,
 *       one level deeper, and the caller is the one that owns the
 *       object.</li>
 *   <li>{@link #definingInstruction} / {@link #isAllocationSource} -
 *       which instruction produced a value, and whether that value
 *       came from an allocation.</li>
 * </ul>
 *
 * <p>The allocation matcher is the case-sensitive prefix match the
 * double-free checker has always used.  The leak checker's matcher
 * also folds case and strips leading underscores, and the two are
 * deliberately <em>not</em> merged here: merging them would change
 * what each checker reports, and that is a round of its own.</p>
 */
public final class MemoryOps {

    /** The calls that release memory. */
    public static final Set<String> FREE_CALLS = Set.of(
            "free", "free_0", "_free",
            "delete", "operator delete", "operator delete[]");

    /**
     * The level of a parameter a callee releases.
     *
     * <p>R317: the level is a <em>reading</em> of the path, not the
     * path itself.  The file-scope table asks whether the release
     * gives back the file-scope object or the thing it points at, and
     * a release of a value that sits <em>inside</em> the object - a
     * member, an element - gives back neither: it is a different
     * object, and the file-scope object is untouched.</p>
     */
    public enum Level {
        /** The callee releases the parameter itself. */
        DIRECT,
        /** The callee releases what the parameter points at. */
        DEREF
    }

    /**
     * The level a path names, or null when the path names a value that
     * sits inside the object rather than the object itself.
     *
     * @param path the path inside the parameter
     * @return the level, or null
     */
    public static Level levelOf(ParamPath path) {
        if (path == null) return null;
        if (path.isWhole()) return Level.DIRECT;
        if (path.isDeref()) return Level.DEREF;
        return null;
    }

    private MemoryOps() {}

    /**
     * The name of a call's callee.
     *
     * <p>The IR names every call target "call" and tells the calls of
     * one function apart by a trailing number, so the number is
     * stripped: the callee of {@code malloc_0(64)} is
     * {@code "malloc"}.  A name that does not end in a number is
     * returned unchanged.</p>
     */
    public static String calleeName(TacOperand calleeOp) {
        if (calleeOp instanceof TacOperand.TacConst cn) {
            return cn.value() instanceof String s ? s : null;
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

    /**
     * Whether a call releases memory.
     */
    public static boolean isFreeCall(TacInstruction.Call c) {
        return isFreeCall(c, FREE_CALLS);
    }

    /**
     * Whether a call releases memory, judged by the given names.
     *
     * <p>A name matches when it is one of the names or when it starts
     * with one of them followed by an underscore - the IR's own
     * numbering of the calls.</p>
     */
    public static boolean isFreeCall(TacInstruction.Call c, Set<String> free) {
        String name = calleeName(c.function());
        if (name == null) return false;
        for (String f : free) {
            if (name.equals(f) || name.startsWith(f + "_")) return true;
        }
        return false;
    }

    /**
     * Whether a call produces an allocation.
     */
    public static boolean isAllocCall(TacInstruction.Call c, Set<String> alloc) {
        String name = calleeName(c.function());
        if (name == null) return false;
        for (String prefix : alloc) if (name.startsWith(prefix)) return true;
        return false;
    }

    /**
     * The variable a release releases, or null when the instruction is
     * not a release.
     *
     * <p>The TAC builder lowers C {@code free(p)} as a call whose
     * callee name is the literal "free" (or "free_0"), and C++
     * {@code delete p} as a {@link TacInstruction.Free}.  Both are
     * releases of their argument.</p>
     */
    public static TacOperand.TacVar freeOperandOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Free f
                && f.operand() instanceof TacOperand.TacVar v) {
            return v;
        }
        if (ins instanceof TacInstruction.Call c
                && isFreeCall(c)
                && !c.arguments().isEmpty()
                && c.arguments().get(0) instanceof TacOperand.TacVar cv) {
            return cv;
        }
        return null;
    }

    /**
     * R377: does the callee write a RELEASED object into a reference
     * parameter?
     *
     * <p>A C++ reference parameter is the caller's own variable: what
     * the callee writes into it lands in the caller's variable.  When
     * the callee writes a value it has already released into such a
     * parameter, the caller's variable holds a released pointer - and
     * the caller's own release of that variable is the second release
     * of one block.</p>
     *
     * <p>The discriminator is the parameter's TYPE.  A by-value pointer
     * parameter that the callee reassigns holds the callee's OWN value
     * and the caller's variable is untouched; a reference parameter
     * holds the caller's variable.  The reference survives in the type
     * ({@code char*&}), so the type is what decides - and the two cases
     * are the difference between a real finding and a manufactured
     * one.</p>
     *
     * <p>The write is read as a new SSA version of the parameter: the
     * callee's {@code data = ...} is {@code data_1} when the
     * parameter is {@code data_0}, and the release of that new version
     * is the release of a value the callee wrote.</p>
     *
     * @param callee the callee
     * @return the indices of the reference parameters the callee writes
     *         a released object into
     */
    public static Set<Integer> releasedReferenceWrites(TacFunction callee) {
        List<TacOperand.TacVar> params = callee.parameters();
        if (params == null || params.isEmpty()) return Set.of();
        Set<Integer> out = new java.util.LinkedHashSet<>();
        for (int i = 0; i < params.size(); i++) {
            TacOperand.TacVar p = params.get(i);
            if (!(p.type() instanceof TacType.Reference)) continue;
            for (TacBasicBlock block : callee.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    TacOperand.TacVar v = freeOperandOf(ins);
                    if (v == null) continue;
                    if (!v.name().equals(p.name())) continue;
                    if (v.version() <= p.version()) continue;
                    out.add(i);
                }
            }
        }
        return out;
    }

    /**
     * R376: does the function release the value it returns?
     *
     * <p>A function that frees a pointer and then returns it hands the
     * caller a pointer that is <em>already released</em>.  The caller's
     * own release of that pointer is then the second release of one
     * block - and the call graph never says so, because the release
     * happened inside the callee.</p>
     *
     * <p>The match is on the SSA identity - the name and the version -
     * so a function that frees a pointer, allocates a new one and
     * returns THAT is not a match: the value it returns was not
     * released.  The same holds for a function that frees what its
     * parameter points at: it releases the <em>pointee</em>, not the
     * pointer it returns.</p>
     *
     * @param callee the function that returns the value
     * @return true when the callee releases the value it returns
     */
    public static boolean releasesReturnedValue(TacFunction callee) {
        if (callee == null) return false;
        Set<TacOperand.TacVar> returned = new java.util.LinkedHashSet<>();
        for (TacBasicBlock block : callee.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Return r
                        && r.value() instanceof TacOperand.TacVar v) {
                    returned.add(v);
                }
            }
        }
        if (returned.isEmpty()) return false;
        for (TacBasicBlock block : callee.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar v = freeOperandOf(ins);
                if (v == null) continue;
                for (TacOperand.TacVar r : returned) {
                    if (r.name().equals(v.name())
                            && r.version() == v.version()) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * R439: the instructions of a function that take a variable as their
     * source.
     *
     * <p>The key is the source variable's versioned name and the value
     * is the instructions that read it: an assignment that copies it,
     * or a cast that moves it without making a new object (R437).</p>
     *
     * <p>The table was the double-free checker's own; it lives here
     * because the use-after-free checker asks the same question - which
     * variables hold the value a call produced - and two readers of one
     * shape drift apart.</p>
     *
     * @param fn the function
     * @return the instructions that take a variable as their source
     */
    public static Map<String, List<TacInstruction>> sourceUses(TacFunction fn) {
        Map<String, List<TacInstruction>> out = new LinkedHashMap<>();
        if (fn == null) return out;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand source = sourceOf(ins);
                if (!(source instanceof TacOperand.TacVar sv)) continue;
                out.computeIfAbsent(sv.toString(), k -> new java.util.ArrayList<>())
                        .add(ins);
            }
        }
        return out;
    }

    /**
     * A variable that holds a value, and the instruction that defines it.
     *
     * <p>The defining instruction is the place at which the value
     * <em>becomes</em> the variable's value - the position a use after
     * that instruction is a use after the value was released.</p>
     */
    public record Holder(TacOperand.TacVar var, TacInstruction definedBy) { }

    /**
     * R439: the variables that hold a value, and the instructions that
     * define them.
     *
     * <p>The value a call produced reaches the caller's variables
     * through copies: an assignment binds it to a variable, and a cast
     * moves it without making a new object (R437).  Every variable on
     * that chain holds the value, so a use of any of them is a use of
     * the value the callee already released.</p>
     *
     * <p>The walk is bounded by {@code maxDepth}: a longer chain is cut
     * off, and the part that is cut off is simply not seen.  The value
     * itself is <em>not</em> in the answer - the caller knows which
     * instruction produced it.</p>
     *
     * @param fn       the function the copies live in
     * @param value    the value to follow
     * @param uses     the table of {@link #sourceUses}
     * @param maxDepth how many copies deep the walk goes
     * @return the variables that hold the value, and their definitions
     */
    public static List<Holder> holdersOf(TacFunction fn,
                                         TacOperand.TacVar value,
                                         Map<String, List<TacInstruction>> uses,
                                         int maxDepth) {
        List<Holder> out = new java.util.ArrayList<>();
        if (value == null || uses == null) return out;
        Set<String> seen = new java.util.LinkedHashSet<>();
        List<TacOperand.TacVar> frontier = new java.util.ArrayList<>();
        frontier.add(value);
        for (int depth = 0; depth < maxDepth && !frontier.isEmpty(); depth++) {
            List<TacOperand.TacVar> next = new java.util.ArrayList<>();
            for (TacOperand.TacVar v : frontier) {
                if (!seen.add(v.toString())) continue;
                for (TacInstruction def : uses.getOrDefault(v.toString(), List.of())) {
                    TacOperand target = targetOf(def);
                    if (!(target instanceof TacOperand.TacVar tv)) continue;
                    out.add(new Holder(tv, def));
                    next.add(tv);
                }
            }
            frontier = next;
        }
        return out;
    }

    /**
     * The parameters a callee releases, and the path inside each of
     * them at which it releases.
     *
     * <p>The key is the parameter's <em>index</em>, not its name: the
     * callee's parameter name and the caller's variable name are
     * unrelated, and matching them by name was the accident that made
     * the old summary work at all.</p>
     *
     * <p>R317: the value is a <em>path</em>, not a level.  The old
     * answer had two values - "the parameter itself" and "what the
     * parameter points at" - and every release of a value that sits
     * <em>inside</em> the parameter had no answer at all: a callee
     * that releases {@code box->slot} releases the member of the
     * object the parameter points at, and the caller has to name that
     * same member to see the two releases as the two releases of one
     * block.</p>
     *
     * <p>The path is read with {@link ParamReads#placeOf}, so the
     * callee and the caller spell a place the same way - the rule
     * lives in one reader.</p>
     *
     * @param callee the function that releases
     * @return the path inside each released parameter
     */
    public static Map<Integer, ParamPath> freedParamsOf(TacFunction callee) {
        Map<Integer, ParamPath> freed = new LinkedHashMap<>();
        for (FreedParam f : freedParamSitesOf(callee).values()) {
            freed.put(f.paramIndex(), f.path());
        }
        return freed;
    }

    /**
     * R341: one release of one of the callee's parameters.
     *
     * @param paramIndex the parameter's index
     * @param path       the path inside the parameter the release gives back
     * @param at         the release instruction
     */
    public record FreedParam(int paramIndex, ParamPath path,
                             TacInstruction at) { }

    /**
     * R341: the parameters a callee releases, with the release SITE.
     *
     * <p>The same walk as {@link #freedParamsOf}, and it keeps the
     * instruction.  A caller that binds its own argument to the
     * callee's statement has to know HOW the callee released it: a
     * {@code free} and a {@code delete} are different releases, and
     * only one of them is the CWE-761 shape.</p>
     *
     * <p>The walk lives here, so the two answers cannot drift apart.</p>
     */
    public static Map<Integer, FreedParam> freedParamSitesOf(TacFunction callee) {
        Map<Integer, FreedParam> freed = new LinkedHashMap<>();
        List<TacOperand.TacVar> params = callee.parameters();
        if (params == null || params.isEmpty()) return freed;
        Map<String, TacInstruction> producers = ParamReads.producerMap(callee);
        // R379: the summary asks WHICH PARAMETER this release reaches,
        // so it reads the ORIGIN of the released value - not the PLACE
        // the value sits in.  The two readers differ on a copy: a copy
        // is a place of its own (R317), but the value it carries is
        // the source's value.  The corpus shape is a copy of a load:
        // `char *data = *dataPtr; free(data);` - the place reader stops
        // at the local and the summary says nothing at all, while the
        // origin reader says "the content of the parameter".  The
        // reader is the shared one (ParamReads), so the two sides of a
        // call spell the release the same way.
        ParamReads reads = ParamReads.of(callee, producers);
        for (TacBasicBlock block : callee.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar v = freeOperandOf(ins);
                if (v == null) continue;
                ParamReads.Read read = reads.readOf(v.toString());
                if (read == null) continue;
                int pi = read.paramIndex();
                if (pi < 0 || pi >= params.size()) continue;
                freed.putIfAbsent(pi, new FreedParam(pi, read.path(), ins));
            }
        }
        return freed;
    }

    /**
     * The index of the parameter a variable is, or null when it is not
     * a parameter.
     *
     * <p>The SSA identity is the comparison - the name and the version
     * - because the TAC names every call target "call" and tells them
     * apart by version.</p>
     */
    public static Integer paramIndex(List<TacOperand.TacVar> params,
            TacOperand.TacVar v) {
        for (int i = 0; i < params.size(); i++) {
            TacOperand.TacVar p = params.get(i);
            if (p.name().equals(v.name()) && p.version() == v.version()) {
                return i;
            }
        }
        return null;
    }

    /**
     * The argument list of a call-like instruction.  A
     * {@code VariadicCall} keeps its fixed arguments and its variadic
     * arguments apart; only the fixed ones map to parameters.
     */
    public static List<TacOperand> argumentsOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Call c) return c.arguments();
        if (ins instanceof TacInstruction.Invoke v) return v.arguments();
        if (ins instanceof TacInstruction.VariadicCall v) return v.fixedArgs();
        return List.of();
    }

    /**
     * The variable an instruction defines, or null.
     *
     * <p>R340: the reader is {@link ParamReads#targetOf}, the shared
     * one.  This method used to know three instruction kinds of its
     * own - Assign, Cast and Call - and the C++ {@code new} was not
     * among them: the TAC builder lowers {@code p = new T} to an
     * {@code Alloc} and an assignment, so a reader that does not know
     * the {@code Alloc} cannot find the definition of the variable the
     * allocation produced.</p>
     *
     * <p>Two readers of one shape with two answers is how "the
     * variable was re-allocated between the two releases" came to be
     * answered "no" for a {@code new} - and a {@code new} between two
     * {@code delete}s is a new generation, not a second release of
     * the first one.</p>
     */
    public static TacOperand targetOf(TacInstruction ins) {
        return ParamReads.targetOf(ins);
    }

    /**
     * The value an instruction stores, or null.
     */
    public static TacOperand sourceOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) return a.source();
        if (ins instanceof TacInstruction.Cast c) return c.source();
        return null;
    }

    /**
     * The instruction that defines a variable, or null when there is
     * none or when there is more than one.
     *
     * <p>The lookup compares the <em>SSA identity</em> - the name and
     * the version - and not the name alone.  The TAC names every call
     * target "call" and tells them apart by version, so a lookup by
     * name is ambiguous: four instructions are called "call", and the
     * definition of the third one is not found at all.</p>
     */
    public static TacInstruction definingInstruction(TacFunction fn,
            TacOperand.TacVar v) {
        if (fn == null || v == null) return null;
        TacInstruction found = null;
        for (TacBasicBlock b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                TacOperand target = targetOf(ins);
                if (!(target instanceof TacOperand.TacVar tv)) continue;
                if (!tv.name().equals(v.name()) || tv.version() != v.version()) {
                    continue;
                }
                if (found != null) return null;   // ambiguous
                found = ins;
            }
        }
        return found;
    }

    /**
     * Whether the value an operand holds came from an allocation.
     *
     * <p>The assignment's source may be the allocation's result
     * directly ({@code p = malloc(n)}) or one cast away - {@code p =
     * (char *)malloc(n)} lowers to a call, a cast and an assignment,
     * so the assignment's source is the cast.</p>
     *
     * <p>R340: a C++ {@code new} is an allocation too, and it is not
     * a call.  The TAC builder lowers {@code p = new T} to an
     * {@link TacInstruction.Alloc} and an assignment, so the
     * assignment's source is the allocation's result.  Without this
     * the reader knew {@code malloc} and not {@code new}, and the
     * question "was the variable re-allocated between the two
     * releases?" was answered "no" for a {@code new} between two
     * {@code delete}s.</p>
     */
    public static boolean isAllocationSource(TacFunction fn, TacOperand source,
            Set<String> alloc) {
        if (!(source instanceof TacOperand.TacVar srcVar)) return false;
        TacInstruction def = definingInstruction(fn, srcVar);
        if (def instanceof TacInstruction.Call call
                && isAllocCall(call, alloc)) {
            return true;
        }
        // R340: the C++ `new` form.
        if (def instanceof TacInstruction.Alloc) {
            return true;
        }
        if (def instanceof TacInstruction.Cast ca
                && ca.source() instanceof TacOperand.TacVar v2) {
            TacInstruction def2 = definingInstruction(fn, v2);
            if (def2 instanceof TacInstruction.Call call2
                    && isAllocCall(call2, alloc)) {
                return true;
            }
            if (def2 instanceof TacInstruction.Alloc) {
                return true;
            }
        }
        return false;
    }

    /**
     * R382: a release of the CONTENT of a file-scope object.
     *
     * <p>A file-scope object is a place like any other, and a release
     * of the value it holds is a release of that value - not of the
     * object.  The object is named by its source name, because the two
     * sides of a call may live in two translation units and only the
     * name is common to both.</p>
     *
     * @param globalName the source name of the file-scope variable
     * @param released   the variable the release releases
     */
    public record GlobalRelease(String globalName,
                                TacOperand.TacVar released) { }

    /**
     * R382: a file-scope object the function put a RELEASED value into.
     *
     * @param globalName the source name of the file-scope variable
     * @param stored     the value that was stored - the released pointer
     * @param store      the instruction that stored it
     * @param release    the instruction that released it
     */
    public record ReleasedGlobalStore(String globalName,
                                      TacOperand.TacVar stored,
                                      TacInstruction store,
                                      TacInstruction release) { }

    /**
     * R382: the file-scope objects whose content the function releases.
     *
     * <p>The value a release gives back comes from a file-scope object
     * when the value was read out of one: {@code char *d = g; free(d);}
     * releases what {@code g} holds.  The reader follows the copy back
     * to the object, through the casts the front end puts between the
     * read and the release.</p>
     *
     * @param fn the function
     * @return the releases of the content of a file-scope object
     */
    public static List<GlobalRelease> releasedGlobalsOf(TacFunction fn) {
        List<GlobalRelease> out = new java.util.ArrayList<>();
        if (fn == null) return out;
        Map<String, TacInstruction> producers = ParamReads.producerMap(fn);
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar v = freeOperandOf(ins);
                if (v == null) continue;
                String gname = globalNameOfOrigin(fn, v, producers);
                if (gname == null) continue;
                out.add(new GlobalRelease(gname, v));
            }
        }
        return out;
    }

    /**
     * R382: the file-scope objects the function put a released value into.
     *
     * <p>The statement is the function's own: it released the value and
     * then stored it, so the object holds a pointer to a block that was
     * given back already.  Only the <em>same</em> variable counts - a
     * variable that was reallocated after the release holds another
     * block, and that one was not given back.</p>
     *
     * @param fn the function
     * @return the stores of a released value into a file-scope object
     */
    public static List<ReleasedGlobalStore> releasedGlobalStores(
            TacFunction fn) {
        List<ReleasedGlobalStore> out = new java.util.ArrayList<>();
        if (fn == null) return out;
        Map<String, TacInstruction> producers = ParamReads.producerMap(fn);
        Map<String, TacInstruction> releasedAt = new LinkedHashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar v = freeOperandOf(ins);
                if (v != null) {
                    releasedAt.putIfAbsent(v.toString(), ins);
                    continue;
                }
                if (!(ins instanceof TacInstruction.Assign a)) continue;
                TacOperand target = a.target();
                if (!(target instanceof TacOperand.TacVar tv)) continue;
                String gname = fn.globalRefOf(tv);
                if (gname == null) continue;
                TacOperand source = a.source();
                if (!(source instanceof TacOperand.TacVar sv)) continue;
                TacOperand.TacVar origin = releasedOriginOf(sv, releasedAt, producers);
                if (origin == null) continue;
                TacInstruction release = releasedAt.get(origin.toString());
                out.add(new ReleasedGlobalStore(gname, origin, ins, release));
            }
        }
        return out;
    }

    /**
     * R382: the released variable a stored value came from.
     *
     * <p>The value that goes into the object may be a COPY of the
     * released one - {@code char *e = d; g = e;} - and the copy carries
     * what the source carried.  The walk follows the copies back to the
     * variable that was released.</p>
     */
    private static TacOperand.TacVar releasedOriginOf(TacOperand.TacVar v,
            Map<String, TacInstruction> releasedAt,
            Map<String, TacInstruction> producers) {
        TacOperand current = v;
        for (int depth = 0; depth < 8; depth++) {
            if (!(current instanceof TacOperand.TacVar tv)) return null;
            if (releasedAt.containsKey(tv.toString())) return tv;
            TacInstruction producer = producers.get(tv.toString());
            if (producer == null) return null;
            if (producer instanceof TacInstruction.Assign a) {
                current = a.source();
                continue;
            }
            if (producer instanceof TacInstruction.Cast c) {
                current = c.source();
                continue;
            }
            return null;
        }
        return null;
    }

    /**
     * R382: the file-scope object a released value came out of.
     *
     * <p>The walk follows the copies of the value back to the object it
     * was read from; a value that came from anywhere else names
     * nothing.</p>
     */
    private static String globalNameOfOrigin(TacFunction fn,
            TacOperand.TacVar v, Map<String, TacInstruction> producers) {
        TacOperand current = v;
        for (int depth = 0; depth < 8; depth++) {
            if (!(current instanceof TacOperand.TacVar tv)) return null;
            String g = fn.globalRefOf(tv);
            if (g != null) return g;
            TacInstruction producer = producers.get(tv.toString());
            if (producer == null) return null;
            if (producer instanceof TacInstruction.Assign a) {
                current = a.source();
                continue;
            }
            if (producer instanceof TacInstruction.Cast c) {
                current = c.source();
                continue;
            }
            return null;
        }
        return null;
    }

    /**
     * R383: a redefinition of a name.
     *
     * @param at     the instruction that redefines the name
     * @param source the value the redefinition assigns, or null when the
     *               instruction does not assign one
     */
    public record Redefinition(TacInstruction at, TacOperand source) { }

    /**
     * R383: the redefinitions of a name that happen after a release.
     *
     * <p>A redefinition counts only when it can happen after the
     * release <em>on a path</em>.  The two arms of a branch are
     * exclusive, so an allocation in the other arm does not happen after
     * a release in this one - and the control-flow family of CWE-415
     * (the release in one arm, then the release of the merged value)
     * was silenced by exactly such an allocation: the release in the
     * first arm was followed, in the order of the instruction stream,
     * by the allocation of the other arm, and the two releases looked
     * like two releases of two different blocks.</p>
     *
     * <p>The order in the instruction stream is kept: a redefinition
     * that comes before the release does not happen after it.  When the
     * CFG cannot answer, the redefinition counts - an unknown answer
     * must not hide a defect.</p>
     *
     * @param fn      the function
     * @param cfg     the CFG reader of the function, or null
     * @param release the release
     * @param v       the released variable
     * @return the redefinitions that happen after the release
     */
    public static List<Redefinition> redefinitionsAfter(TacFunction fn,
            CfgLiveness cfg, TacInstruction release, TacOperand.TacVar v) {
        List<Redefinition> out = new java.util.ArrayList<>();
        if (fn == null || release == null || v == null) return out;
        String name = v.name();
        List<TacBasicBlock> blocks = fn.blocks();
        int releaseBlock = -1;
        int releaseIndex = -1;
        for (int b = 0; b < blocks.size() && releaseBlock < 0; b++) {
            TacBasicBlock block = blocks.get(b);
            if (block == null) continue;
            List<TacInstruction> insns = block.instructions();
            for (int i = 0; i < insns.size(); i++) {
                if (insns.get(i) == release) {
                    releaseBlock = b;
                    releaseIndex = i;
                    break;
                }
            }
        }
        if (releaseBlock < 0) return out;
        String releaseLabel = cfg == null ? null : cfg.blockOf(release);
        for (int b = 0; b < blocks.size(); b++) {
            TacBasicBlock block = blocks.get(b);
            if (block == null) continue;
            boolean sameBlock = b == releaseBlock;
            if (!sameBlock) {
                // A redefinition in another block has to be able to
                // happen after the release.  The arms of a branch
                // cannot reach each other, and an allocation there does
                // not happen after a release in this one.
                if (b < releaseBlock) continue;
                if (cfg != null && releaseLabel != null) {
                    String label = block.label();
                    if (label != null && !cfg.canReach(releaseLabel, label)) {
                        continue;
                    }
                }
            }
            List<TacInstruction> insns = block.instructions();
            for (int i = 0; i < insns.size(); i++) {
                if (sameBlock && i <= releaseIndex) continue;
                TacInstruction ins = insns.get(i);
                TacOperand dst = targetOf(ins);
                if (!(dst instanceof TacOperand.TacVar tv)) continue;
                if (!tv.name().equals(name)) continue;
                out.add(new Redefinition(ins, sourceOf(ins)));
            }
        }
        return out;
    }
}
