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
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.checkers.memory;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import io.github.maijunsec.fathom.dfa.analyze.pointer.GlobalVarScopes;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R431: how large is the buffer behind a file-scope pointer?
 *
 * <p>A capacity is a fact about a <em>buffer</em>, and a buffer that lives
 * behind a file-scope pointer was allocated in <em>another</em> function:</p>
 *
 * <pre>
 *   void fill(void)  { char *b = alloca(10); global = b; }  // the size is HERE
 *   void sink(void)  { char *d = global;                     // and read HERE
 *                       strcpy(d, source); }                 // 11 bytes into 10
 * </pre>
 *
 * <p>The reader of a capacity is {@link BufferSizeResolver}, and it reads the
 * body of <em>one</em> function - so the size did not travel, and the copy was
 * measured against nothing.  The whole family of the corpus that hands its
 * destination over through a file-scope variable was silent because of it.</p>
 *
 * <p>This class is the program-level table: for every file-scope variable of
 * the program it holds the capacity of the buffer that variable points at.
 * It is keyed by the <b>scope key</b> - the same key the taint side uses
 * ({@link GlobalVarScopes}) - so two analyses cannot name the same object
 * differently, and a variable with external linkage is one object for the
 * whole program while a {@code static} one is one object per translation
 * unit.</p>
 *
 * <h3>How the table is built</h3>
 *
 * <p>A <b>writer</b> of a file-scope variable is an assignment to it:
 * {@code global = value}.  The writer says how large the buffer it stores is,
 * because the resolver of the writer's own body knows the size of the value
 * it stores.  The table takes the <b>tightest</b> of the writers' answers.</p>
 *
 * <p>The tightest is the right rule, and the reason is that the capacity is
 * read as an UPPER bound on the size of a write: a smaller capacity only
 * makes the check louder, and a writer that says nothing is left out - a
 * content that could be LARGER must not be hidden by a writer that says
 * something.  The table therefore never invents an overflow, and it
 * under-reports instead, which is the safe direction.</p>
 *
 * <p>A writer whose value is itself a file-scope variable makes the table
 * depend on itself, so the table is built to a <b>fixed point</b>: the rounds
 * repeat until the answers stop changing, and a bounded number of rounds
 * keeps a cycle between two globals from spinning.</p>
 *
 * <h3>Why this class lives in the rules layer</h3>
 *
 * <p>The table is built with {@link BufferSizeResolver}, and that reader is
 * the ONE reader of a capacity - a second reader here would be a second
 * verdict about the same shape.  The analysis layer must not depend on the
 * rules layer, so the table cannot live above it; it lives beside the reader
 * it uses.  It is built once per run by the one checker that asks for it.</p>
 */
public final class GlobalBufferCapacities {

    /** How many rounds the fixed point runs at most. */
    private static final int MAX_ROUNDS = 4;

    /** The scope key -> the capacity of the buffer, in BYTES. */
    private final Map<String, Long> bytes = new LinkedHashMap<>();

    /** The scope table of the program's file-scope variables. */
    private final GlobalVarScopes scopes;

    private GlobalBufferCapacities(GlobalVarScopes scopes,
                                   Map<String, Long> bytes) {
        this.scopes = scopes;
        this.bytes.putAll(bytes);
    }

    /**
     * The capacities of the program's file-scope pointers.
     *
     * @param store  the program's TAC store
     * @param scopes the scope table of the program's file-scope variables
     * @return the table
     */
    public static GlobalBufferCapacities of(GlobalTACStore store,
                                             GlobalVarScopes scopes) {
        GlobalBufferCapacities current =
                new GlobalBufferCapacities(scopes, new LinkedHashMap<>());
        if (store == null || scopes == null) return current;
        for (int round = 0; round < MAX_ROUNDS; round++) {
            GlobalBufferCapacities next = build(store, scopes, current);
            if (next.sameAs(current)) return current;
            current = next;
        }
        return current;
    }

    /**
     * One round of the table: every writer of every file-scope variable,
     * measured by the resolver of its own function.
     *
     * @param store    the program's TAC store
     * @param scopes   the scope table
     * @param previous the table of the previous round - the resolvers of
     *                 this round consult it, so a writer whose value is
     *                 itself a file-scope variable can be measured
     * @return the new table
     */
    private static GlobalBufferCapacities build(GlobalTACStore store,
                                                 GlobalVarScopes scopes,
                                                 GlobalBufferCapacities previous) {
        Map<String, Long> out = new LinkedHashMap<>();
        for (GlobalFunctionId gid : store.allFunctionIds()) {
            TacFunction fn = store.function(gid).orElse(null);
            if (fn == null) continue;
            BufferSizeResolver resolver = BufferSizeResolver.forFunction(fn);
            // The writer's own resolver sees the PREVIOUS round, so a
            // chain of file-scope variables is measured one hop per round.
            resolver.setGlobalCapacities(previous);
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (!(ins instanceof TacInstruction.Assign asg)) continue;
                    if (!(asg.target() instanceof TacOperand.TacVar dst)) continue;
                    if (!(asg.source() instanceof TacOperand.TacVar src)) continue;
                    String gname = fn.globalRefOf(dst);
                    if (gname == null) continue;
                    String key = scopes.keyOfInFunction(fn.name(), gname);
                    if (key == null) continue;
                    Long capacity = capacityOf(resolver, src);
                    if (capacity == null || capacity <= 0) continue;
                    Long current = out.get(key);
                    // The tightest answer wins: a capacity is an upper bound
                    // on the size of a write, so the SMALLEST one is the
                    // one that never hides a defect.
                    if (current == null || capacity < current) {
                        out.put(key, capacity);
                    }
                }
            }
        }
        return new GlobalBufferCapacities(scopes, out);
    }

    /**
     * The capacity of the buffer a pointer names, in bytes.
     *
     * <p>The reader answers in ELEMENTS for a declared array and in BYTES for
     * an allocation, and the two have to meet: the byte count is what a
     * capacity IS, and the element size is what turns the element count into
     * it.  A pointer whose element size the program does not say has no byte
     * count - and then the answer is "unknown", never "zero".</p>
     *
     * @param resolver the resolver of the function that holds the pointer
     * @param source   the pointer the writer stores
     * @return the capacity in bytes, or null when the program does not say
     */
    private static Long capacityOf(BufferSizeResolver resolver,
                                   TacOperand.TacVar source) {
        BufferSizeResolver.SizeResult sr = resolver.sizeOfWithUnit(source);
        if (sr.size == BufferSizeResolver.UNKNOWN_BOUND || sr.size <= 0) {
            return null;
        }
        if (sr.unit == BufferSizeResolver.Unit.BYTES) return sr.size;
        if (sr.unit == BufferSizeResolver.Unit.ELEMENTS) {
            // R435: the count is a count of ELEMENTS, so it is turned into
            // bytes with the size of one element of the buffer.  For the
            // C++ `new T[N]` shape - a POINTER to the array - the element
            // is one T, not the whole array.
            int esz = BufferSizeResolver.elementSizeOfBuffer(source.type());
            if (esz <= 0) return null;
            return sr.size * esz;
        }
        return null;
    }

    /**
     * The capacity of the buffer behind a file-scope pointer, in bytes.
     *
     * @param functionName the function the USE is in
     * @param globalName   the file-scope variable
     * @return the capacity in bytes, or null when the program does not say
     */
    public Long bytesOf(String functionName, String globalName) {
        if (scopes == null || functionName == null || globalName == null) {
            return null;
        }
        String key = scopes.keyOfInFunction(functionName, globalName);
        if (key == null) return null;
        return bytes.get(key);
    }

    /** The capacities, keyed by scope key. */
    public Map<String, Long> capacities() {
        return Collections.unmodifiableMap(bytes);
    }

    /**
     * Whether two tables say the same thing.
     *
     * @param other the other table
     * @return true when the answers are the same
     */
    private boolean sameAs(GlobalBufferCapacities other) {
        return bytes.equals(other.bytes);
    }
}
