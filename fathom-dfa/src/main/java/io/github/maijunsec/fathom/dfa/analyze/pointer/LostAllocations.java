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
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

import io.github.maijunsec.fathom.dfa.analyze.CfgLiveness;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R388: an allocation whose value is lost before it is released.
 *
 * <p>The leak checker reasons about NAMES: "the variable {@code data} is
 * freed" is one fact, and the Juliet corpus is built on it.  A name is
 * not a value, though.  The corpus' own
 * {@code CWE773_Missing_Reference_to_Active_File_Descriptor_or_Handle}
 * family is the shape that shows the difference:</p>
 *
 * <pre>
 *   data = fopen("BadSource_fopen.txt", "w+");   // the first handle
 *   if (globalReturnsTrue()) {
 *       data = fopen("BadSink_fopen.txt", "w+");  // the NAME is overwritten
 *       if (data != NULL) fclose(data);          // the SECOND handle is closed
 *   }
 * </pre>
 *
 * <p>The name {@code data} is freed - the checker sees that and stays
 * quiet - but the handle that was allocated first is gone: the
 * assignment threw it away.  The block that leaks is the FIRST one and
 * the release frees the SECOND one.</p>
 *
 * <p>This reader looks at the VALUES.  It follows an allocation into the
 * places that hold it and reports the allocation when</p>
 *
 * <ul>
 *   <li>no release of the value happens anywhere in the function,</li>
 *   <li>the value does not escape into a call, into memory or out of the
 *       function - a value that escapes may be released somewhere this
 *       function cannot see, and "cannot see" is not "not released",</li>
 *   <li>every place that holds the value is overwritten later on by a
 *       value that does not come from it: the overwrite is what loses
 *       it, and a value that is still held somewhere is not lost,</li>
 *   <li>and the overwrite can happen after the allocation - the two
 *       arms of a branch are exclusive, so an allocation in one arm is
 *       not lost by an assignment in the other one.</li>
 * </ul>
 *
 * <p>The reader does not decide whether the loss is a defect.  That is
 * the checker's job, because only the checker knows whether the NAME was
 * freed - and a name that was never freed is already a leak the checker
 * reports on its own.</p>
 *
 * <h3>A carrier is not a place</h3>
 *
 * <p>Two things look alike here and are not.  A <em>carrier</em> is any
 * variable that holds the value: the variable the user wrote, the
 * temporary a cast produced, the variable a copy went into.  A
 * <em>place</em> is a carrier the value is not copied out of again - the
 * end of the copy chain, the slot the user actually wrote into.</p>
 *
 * <p>Only a place can lose the value.  The value in a temporary is
 * copied on into the next carrier, so a temporary is not a place the
 * value can be lost from - and the TAC names every cast {@code cast} and
 * recycles the name, so a cast is never overwritten by a later cast and
 * never overwritten by anything else either.  Asking "is every carrier
 * overwritten?" therefore holds the answer at zero for every value that
 * travelled through a cast, and the rule stays silent on the whole
 * shape.  R391 asks about the places.</p>
 */
public final class LostAllocations {

    private LostAllocations() { }

    /**
     * One allocation that is lost.
     *
     * @param alloc     the instruction that allocated the block
     * @param value     the variable that holds the fresh block
     * @param overwrite the instruction that overwrote the name the value
     *                  lived in
     * @param name      the base name of the value that was lost
     */
    public record LostAllocation(TacInstruction alloc,
                                 TacOperand.TacVar value,
                                 TacInstruction overwrite,
                                 String name) { }

    /**
     * The variables that carry a value, and the places it can be lost
     * from.
     *
     * @param all    every variable that carries the value
     * @param places the carriers the value is NOT copied out of again -
     *               the ends of the copy chain
     */
    private record Carriers(List<TacOperand.TacVar> all,
                            List<TacOperand.TacVar> places) { }

    /**
     * The allocations of a function whose value is lost.
     *
     * @param fn        the function
     * @param isAlloc   tells whether a call allocates a block that has to
     *                  be released
     * @param isRelease tells whether a call releases a block
     * @return the lost allocations, in the order the allocations appear
     */
    public static List<LostAllocation> lostAllocations(
            TacFunction fn,
            Predicate<TacInstruction.Call> isAlloc,
            Predicate<TacInstruction.Call> isRelease) {
        List<LostAllocation> out = new ArrayList<>();
        if (fn == null) return out;

        // ── the index of the function ──────────────────────────────
        List<TacInstruction> all = new ArrayList<>();
        Map<String, TacInstruction> producer = new LinkedHashMap<>();
        Map<String, List<TacOperand.TacVar>> defsOfName = new LinkedHashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            if (block == null) continue;
            for (TacInstruction ins : block.instructions()) {
                all.add(ins);
                TacOperand target = MemoryOps.targetOf(ins);
                if (target instanceof TacOperand.TacVar v) {
                    producer.put(v.toString(), ins);
                    defsOfName.computeIfAbsent(v.name(), k -> new ArrayList<>())
                            .add(v);
                }
            }
        }

        // ── where the values go ────────────────────────────────────
        // copies: the variables that hold the same value as another one.
        Map<String, List<TacOperand.TacVar>> copies = new LinkedHashMap<>();
        // released: the variables a release frees.
        Set<String> released = new LinkedHashSet<>();
        // escaped: the variables that leave the function's own bookkeeping.
        Set<String> escaped = new LinkedHashSet<>();
        for (TacInstruction ins : all) {
            if (ins instanceof TacInstruction.Assign a) {
                copy(copies, a.source(), a.target());
            } else if (ins instanceof TacInstruction.Cast c) {
                copy(copies, c.source(), c.target());
            } else if (ins instanceof TacInstruction.Free f) {
                if (f.operand() instanceof TacOperand.TacVar v) {
                    released.add(v.toString());
                }
            } else if (isCall(ins)) {
                List<TacOperand> args = MemoryOps.argumentsOf(ins);
                boolean releases = ins instanceof TacInstruction.Call c
                        && isRelease != null && isRelease.test(c);
                if (releases && !args.isEmpty()
                        && args.get(0) instanceof TacOperand.TacVar v) {
                    released.add(v.toString());
                }
                for (TacOperand arg : args) {
                    if (arg instanceof TacOperand.TacVar v) {
                        escaped.add(v.toString());
                    }
                }
            } else if (ins instanceof TacInstruction.Return r) {
                if (r.value() instanceof TacOperand.TacVar v) {
                    escaped.add(v.toString());
                }
            } else if (ins instanceof TacInstruction.Store s) {
                if (s.value() instanceof TacOperand.TacVar v) {
                    escaped.add(v.toString());
                }
            } else if (ins instanceof TacInstruction.ArrayStore s) {
                if (s.value() instanceof TacOperand.TacVar v) {
                    escaped.add(v.toString());
                }
            } else if (ins instanceof TacInstruction.MemberStore s) {
                if (s.value() instanceof TacOperand.TacVar v) {
                    escaped.add(v.toString());
                }
            }
        }

        CfgLiveness cfg = CfgLiveness.of(fn);
        // R388: a load through a REFERENCE reads the cell of the object
        // the reference names, so the variable the load defines holds
        // the value of that object.  The cell model answers "whose
        // storage does this address name" - it is the reader of that
        // shape, and this reader uses it instead of reading addresses
        // on its own.
        Map<String, List<TacOperand.TacVar>> loadTargets =
                new LinkedHashMap<>();
        AddressCells cells = AddressCells.of(fn);
        for (TacInstruction ins : all) {
            if (!(ins instanceof TacInstruction.Load load)) continue;
            String object = cells.designatedObject(load.address());
            if (object == null) continue;
            if (load.target() instanceof TacOperand.TacVar tv) {
                loadTargets.computeIfAbsent(object, k -> new ArrayList<>())
                        .add(tv);
            }
        }

        // R388: the variables a DECLARATION introduces.  A declaration
        // that shadows an outer variable is a different variable that
        // carries the same name, and the name alone cannot tell the two
        // apart.
        Set<String> shadowing = new LinkedHashSet<>(fn.shadowings().keySet());

        // ── the allocations ────────────────────────────────────────
        for (TacInstruction ins : all) {
            TacOperand.TacVar value = allocatedVar(ins, isAlloc);
            if (value == null) continue;
            // The places that hold the value.  A merge is not one of
            // them: the merged variable holds the value on the edge
            // where the assignment did NOT happen, which is exactly the
            // edge on which the value is not lost.
            Carriers chain = carriersOf(value, copies, loadTargets);
            List<TacOperand.TacVar> carriers = chain.all();
            List<TacOperand.TacVar> places = chain.places();
            if (carriers.isEmpty()) continue;
            boolean releasedSomewhere = false;
            boolean escapedSomewhere = false;
            for (TacOperand.TacVar h : carriers) {
                if (released.contains(h.toString())) releasedSomewhere = true;
                if (escaped.contains(h.toString())) escapedSomewhere = true;
            }
            if (released.contains(value.toString())) releasedSomewhere = true;
            if (escaped.contains(value.toString())) escapedSomewhere = true;
            if (releasedSomewhere) continue;
            if (escapedSomewhere) continue;
            // The assignment that loses the value.  Only a PLACE can lose
            // it: the value in a temporary is copied on into the next
            // carrier, so the temporary is not a place the value can be
            // lost from (R391).
            TacInstruction overwrite = null;
            String lostName = null;
            for (TacOperand.TacVar place : places) {
                TacInstruction def = overwriteOf(place, defsOfName, producer,
                        carriers, cfg, ins, fn, shadowing);
                if (def == null) continue;
                overwrite = def;
                lostName = place.name();
                break;
            }
            if (overwrite == null) continue;
            // A value that is still held somewhere is not lost.
            boolean allOverwritten = true;
            for (TacOperand.TacVar place : places) {
                if (!isOverwritten(place, defsOfName, producer, carriers,
                        shadowing)) {
                    allOverwritten = false;
                    break;
                }
            }
            if (!allOverwritten) continue;
            out.add(new LostAllocation(ins, value, overwrite, lostName));
        }
        return out;
    }

    /**
     * Whether an instruction is a call.
     *
     * @param ins the instruction
     * @return whether it calls something
     */
    private static boolean isCall(TacInstruction ins) {
        return ins instanceof TacInstruction.Call
                || ins instanceof TacInstruction.Invoke
                || ins instanceof TacInstruction.VariadicCall;
    }

    /**
     * Records that a variable holds the same value as another one.
     *
     * @param copies the index of the copies
     * @param source the variable the value comes from
     * @param target the variable that holds the value
     */
    private static void copy(Map<String, List<TacOperand.TacVar>> copies,
                             TacOperand source, TacOperand target) {
        if (!(source instanceof TacOperand.TacVar sv)) return;
        if (!(target instanceof TacOperand.TacVar tv)) return;
        copies.computeIfAbsent(sv.toString(), k -> new ArrayList<>()).add(tv);
    }

    /**
     * The variable an allocation puts the fresh block into.
     *
     * @param ins     the instruction
     * @param isAlloc tells whether a call allocates
     * @return the variable, or null when the instruction does not allocate
     */
    private static TacOperand.TacVar allocatedVar(TacInstruction ins,
                                                   Predicate<TacInstruction.Call> isAlloc) {
        if (ins instanceof TacInstruction.Alloc a) {
            return a.target() instanceof TacOperand.TacVar tv ? tv : null;
        }
        if (ins instanceof TacInstruction.Call c && isAlloc != null
                && isAlloc.test(c) && c.target() instanceof TacOperand.TacVar tv) {
            return tv;
        }
        return null;
    }

    /**
     * The variables that carry a value, and the places it can be lost
     * from.
     *
     * <p>The value starts in the variable the allocation put it in and
     * spreads to every variable that is a copy of it.  The variable the
     * allocation put it in is not a carrier: the TAC names every call
     * result "call" and recycles the name, so the temporary is not a
     * place a value can be lost from - and the value that is copied out
     * of it is.</p>
     *
     * <p>The carriers come back with the place the value ends up in
     * FIRST: the place that is not copied any further is the place the
     * user wrote, and the place the value is lost from is the one the
     * report has to name.  The chain of a C declaration</p>
     *
     * <pre>
     *   call_0 = malloc(100);
     *   cast_0 = (char *)call_0;
     *   data_1 = cast_0;
     * </pre>
     *
     * <p>ends in {@code data_1}, and that is the name the report
     * carries.</p>
     *
     * <p>R391: the carriers are not all places.  A carrier the value is
     * copied OUT of again is a temporary on the way to the next carrier
     * - the cast in the chain above - and nothing can be lost from it,
     * because the value it holds is copied on.  The places are the
     * carriers that are copied no further.</p>
     *
     * @param value  the variable the value starts in
     * @param copies the index of the copies
     * @return the carriers of the value and the places it is lost from
     */
    private static Carriers carriersOf(
            TacOperand.TacVar value,
            Map<String, List<TacOperand.TacVar>> copies,
            Map<String, List<TacOperand.TacVar>> loadTargets) {
        Set<TacOperand.TacVar> out = new LinkedHashSet<>();
        List<TacOperand.TacVar> work = new ArrayList<>();
        work.add(value);
        while (!work.isEmpty()) {
            TacOperand.TacVar cur = work.remove(0);
            List<TacOperand.TacVar> next = copies.get(cur.toString());
            if (next == null) continue;
            for (TacOperand.TacVar v : next) {
                if (out.add(v)) work.add(v);
            }
        }
        // A load through a reference reads the cell of the object the
        // reference names, so the variable it defines holds that
        // object's value: it is a carrier too.
        for (TacOperand.TacVar carrier : new ArrayList<>(out)) {
            List<TacOperand.TacVar> read = loadTargets.get(carrier.name());
            if (read == null) continue;
            for (TacOperand.TacVar v : read) {
                if (out.add(v)) work.add(v);
            }
        }
        // The carriers that are copied no further are the ends of the
        // chain: they are the PLACES the value can be lost from.
        Set<String> copiedFrom = new LinkedHashSet<>();
        for (TacOperand.TacVar carrier : out) {
            List<TacOperand.TacVar> next = copies.get(carrier.toString());
            if (next == null) continue;
            for (TacOperand.TacVar v : next) {
                if (out.contains(v)) copiedFrom.add(carrier.toString());
            }
        }
        List<TacOperand.TacVar> places = new ArrayList<>();
        for (TacOperand.TacVar carrier : out) {
            if (!copiedFrom.contains(carrier.toString())) places.add(carrier);
        }
        List<TacOperand.TacVar> all = new ArrayList<>(out);
        if (places.isEmpty()) {
            // A copy chain that closes on itself cannot happen in an
            // SSA form, but the reader does not guess: when no end of
            // the chain can be found, every carrier is a place.
            places = all;
        }
        return new Carriers(all, places);
    }

    /**
     * The instruction that overwrites the name a value lived in.
     *
     * <p>A later definition of the same name overwrites it, unless the
     * definition is a merge - a merge keeps both values - or unless the
     * new value comes from the old one, which is the shape of a
     * {@code realloc}: the block survives inside the new value.</p>
     *
     * @param carrier   the variable that carries the value
     * @param defsOfName the definitions per base name
     * @param producer the instruction that defines a variable
     * @param carriers  the variables that carry the value
     * @param cfg       the CFG of the function
     * @param alloc     the allocation
     * @param fn        the function
     * @param shadowing the variables a declaration introduces
     * @return the overwriting instruction, or null when the value is not
     *         overwritten
     */
    private static TacInstruction overwriteOf(
            TacOperand.TacVar carrier,
            Map<String, List<TacOperand.TacVar>> defsOfName,
            Map<String, TacInstruction> producer,
            Collection<TacOperand.TacVar> carriers,
            CfgLiveness cfg,
            TacInstruction alloc,
            TacFunction fn,
            Set<String> shadowing) {
        List<TacOperand.TacVar> defs = defsOfName.get(carrier.name());
        if (defs == null) return null;
        for (TacOperand.TacVar later : defs) {
            if (later.version() <= carrier.version()) continue;
            TacInstruction def = producer.get(later.toString());
            if (def == null) continue;
            if (def instanceof TacInstruction.Phi) continue;
            if (shadowing.contains(later.toString())) continue;
            if (carriesValue(def, carriers, producer, 0)) continue;
            if (!happensAfter(cfg, fn, alloc, def)) continue;
            return def;
        }
        return null;
    }

    /**
     * Whether a name is overwritten by a value that does not come from
     * the value the carriers hold.
     *
     * @param carrier   the variable that carries the value
     * @param defsOfName the definitions per base name
     * @param producer the instruction that defines a variable
     * @param carriers  the variables that carry the value
     * @param shadowing the variables a declaration introduces
     * @return whether the name is overwritten
     */
    private static boolean isOverwritten(
            TacOperand.TacVar carrier,
            Map<String, List<TacOperand.TacVar>> defsOfName,
            Map<String, TacInstruction> producer,
            Collection<TacOperand.TacVar> carriers,
            Set<String> shadowing) {
        List<TacOperand.TacVar> defs = defsOfName.get(carrier.name());
        if (defs == null) return false;
        for (TacOperand.TacVar later : defs) {
            if (later.version() <= carrier.version()) continue;
            TacInstruction def = producer.get(later.toString());
            if (def == null) continue;
            if (def instanceof TacInstruction.Phi) continue;
            if (shadowing.contains(later.toString())) continue;
            if (carriesValue(def, carriers, producer, 0)) continue;
            return true;
        }
        return false;
    }

    /**
     * Whether an instruction produces a value that comes from the value
     * the carriers hold.
     *
     * <p>A copy carries the value, a {@code realloc} carries it as well
     * (the block survives inside the new pointer), and a merge carries
     * it on one of its edges.</p>
     *
     * @param def      the instruction
     * @param carriers the variables that carry the value
     * @param producer the instruction that defines a variable
     * @param depth    the current depth of the walk
     * @return whether the value comes from the carriers
     */
    private static boolean carriesValue(TacInstruction def,
                                        Collection<TacOperand.TacVar> carriers,
                                        Map<String, TacInstruction> producer,
                                        int depth) {
        if (depth > 8) return false;
        TacOperand source = MemoryOps.sourceOf(def);
        if (source != null && derivesFrom(source, carriers, producer, depth + 1)) {
            return true;
        }
        if (def instanceof TacInstruction.Phi p) {
            for (TacInstruction.Phi.Incoming inc : p.incoming()) {
                if (derivesFrom(inc.source(), carriers, producer, depth + 1)) {
                    return true;
                }
            }
            return false;
        }
        if (isCall(def)) {
            for (TacOperand arg : MemoryOps.argumentsOf(def)) {
                if (derivesFrom(arg, carriers, producer, depth + 1)) return true;
            }
        }
        return false;
    }

    /**
     * Whether a value comes from the value the carriers hold.
     *
     * @param op       the operand
     * @param carriers the variables that carry the value
     * @param producer the instruction that defines a variable
     * @param depth    the current depth of the walk
     * @return whether the operand carries the value
     */
    private static boolean derivesFrom(TacOperand op,
                                       Collection<TacOperand.TacVar> carriers,
                                       Map<String, TacInstruction> producer,
                                       int depth) {
        if (depth > 8) return false;
        if (!(op instanceof TacOperand.TacVar v)) return false;
        for (TacOperand.TacVar carrier : carriers) {
            if (carrier.toString().equals(v.toString())) return true;
        }
        TacInstruction def = producer.get(v.toString());
        if (def == null) return false;
        return carriesValue(def, carriers, producer, depth + 1);
    }

    /**
     * Whether an instruction can happen after another one.
     *
     * <p>The two arms of a branch are exclusive: an assignment in one
     * arm does not happen after an allocation in the other one.  The
     * CFG answers that; when the CFG does not say where some block
     * goes, the question is left unanswered and the overwrite does not
     * count - a defect is not reported on the strength of a CFG the
     * engine does not understand.</p>
     *
     * @param cfg   the CFG
     * @param fn    the function
     * @param first the earlier instruction
     * @param second the later instruction
     * @return whether the second can happen after the first
     */
    private static boolean happensAfter(CfgLiveness cfg, TacFunction fn,
                                        TacInstruction first,
                                        TacInstruction second) {
        if (cfg == null || fn == null || first == null || second == null) {
            return false;
        }
        String a = cfg.blockOf(first);
        String b = cfg.blockOf(second);
        if (a == null || b == null) return false;
        if (a.equals(b)) {
            return indexOf(fn, second) > indexOf(fn, first);
        }
        if (!cfg.cfgClosed()) return false;
        return cfg.canReach(a, b);
    }

    /**
     * The position of an instruction in the function's instruction
     * stream.
     *
     * @param fn  the function
     * @param ins the instruction
     * @return the position, or -1 when the instruction is not in the
     *         function
     */
    private static int indexOf(TacFunction fn, TacInstruction ins) {
        int index = 0;
        for (TacBasicBlock block : fn.blocks()) {
            if (block == null) continue;
            for (TacInstruction candidate : block.instructions()) {
                if (candidate == ins) return index;
                index++;
            }
        }
        return -1;
    }
}
