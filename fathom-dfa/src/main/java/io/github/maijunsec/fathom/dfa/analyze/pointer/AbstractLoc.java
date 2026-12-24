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

import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R6.M2: Abstract memory location used by {@link PointsToEngine}.
 *
 * <p>A Steinsgaard-style points-to analysis represents every memory location as
 * a node in a union-find structure. Locations are categorized by their origin:</p>
 *
 * <ul>
 *   <li>{@link Kind#ALLOC} — an abstract heap object created at some
 *       {@link TacInstruction} allocation site ({@code malloc} / {@code new}, etc.).
 *       The instruction reference is kept so that {@link Object#equals} /
 *       {@link Object#hashCode} remain stable across passes.</li>
 *   <li>{@link Kind#VAR} — the address of a named variable. Two shapes exist:
 *       {@link #var(TacOperand.TacVar)} keys the location by the variable's
 *       SSA identity, and {@link #storage(String, String)} keys it by the
 *       (function, name) pair — the shape the address-of reading produces,
 *       because a <em>storage</em> is the same object whatever value the
 *       variable holds, and two functions' locals that share a name are two
 *       different objects.</li>
 *   <li>{@link Kind#FIELD} — a field on top of some abstract location.</li>
 *   <li>{@link Kind#UNKNOWN} — fallback when no origin is available.</li>
 * </ul>
 *
 * <p>Two {@code AbstractLoc}s are equal if and only if their {@link #kind()} and
 * {@link #origin()} are equal. {@link PointsToEngine} may merge them through its
 * {@code UnionFind}, but identity is anchored to the origin, not the merge set.</p>
 */
public final class AbstractLoc {

    public enum Kind { ALLOC, VAR, FIELD, UNKNOWN }

    /**
     * The origin of a <em>named object's storage</em>: the function it
     * lives in and its name.
     *
     * <p>R271: the address-of reading needs a key for "the storage of
     * {@code x}". {@link #var(TacOperand.TacVar)} is the wrong key for
     * that, twice over: a storage is the same object whatever value the
     * variable holds, so the SSA version does not belong in the key; and
     * two functions' locals that happen to share a name are two
     * different objects, so the function does.</p>
     */
    public record Storage(String function, String name) { }

    /**
     * The origin of a <em>field</em>: the location it sits on top of
     * and the field's name.
     *
     * <p>R271: this was an {@code Object[]} before, which rendered as
     * an array identity and could not be taken apart again.</p>
     */
    public record FieldOrigin(AbstractLoc base, String name) { }

    /**
     * The origin of an abstract heap object: the scope that allocated
     * it and the index of the allocating instruction in that scope.
     *
     * <p>R303: the origin of an ALLOC used to be the allocating
     * instruction itself, and a TAC instruction is a record - so two
     * functions' identical {@code call_0 = malloc_0(10)} were the same
     * value and therefore the same object.  Two callers' allocations
     * have to be two objects, or a domain-sensitive verdict cannot
     * exist: the bad caller and the good caller would share one heap
     * block, and the good caller would be judged against the bad
     * one's block.</p>
     *
     * <p>The scope is the global function id, so two translation units
     * that define the same function name are two scopes.</p>
     */
    public record AllocOrigin(String scope, int index) { }

    private final Kind kind;
    private final Object origin;
    /**
     * R303: the instruction an ALLOC location names.  Display only -
     * two locations are equal by their <em>origin</em>, never by their
     * instruction, because the instruction is a value and two
     * allocation sites in different functions can be the same value.
     */
    private final TacInstruction site;

    private AbstractLoc(Kind kind, Object origin) {
        this(kind, origin, null);
    }

    private AbstractLoc(Kind kind, Object origin, TacInstruction site) {
        this.kind = kind;
        this.origin = origin;
        this.site = site;
    }

    public static AbstractLoc alloc(TacInstruction site) {
        return new AbstractLoc(Kind.ALLOC, site);
    }

    /**
     * R303: an abstract heap object allocated at a named site.
     *
     * <p>The identity of the object is the (scope, index) pair, not the
     * instruction - see {@link AllocOrigin}.  The instruction is kept
     * for the diagnostic rendering.</p>
     */
    public static AbstractLoc allocSite(String scope, int index, TacInstruction site) {
        if (scope == null) return alloc(site);
        return new AbstractLoc(Kind.ALLOC, new AllocOrigin(scope, index), site);
    }

    /** The instruction this location names, or null. */
    public TacInstruction site() {
        return site;
    }

    /** The origin of an abstract heap object, or null. */
    public AllocOrigin allocOrigin() {
        return (origin instanceof AllocOrigin a) ? a : null;
    }

    public static AbstractLoc var(TacOperand.TacVar v) {
        return new AbstractLoc(Kind.VAR, v);
    }

    /**
     * R271: the storage of a named object inside one function.
     *
     * <p>This is what the address-of reading produces: {@code p = &x}
     * makes {@code p} point at {@code x}'s storage. The key is the
     * (function, name) pair, so the location survives a redefinition of
     * the variable and does not collide with another function's local
     * of the same name.</p>
     */
    public static AbstractLoc storage(String function, String name) {
        if (function == null || name == null) return unknown();
        return new AbstractLoc(Kind.VAR, new Storage(function, name));
    }

    /**
     * The storage origin of this location, or {@code null} when the
     * location is not a named object's storage.
     */
    public Storage storageOrigin() {
        return (origin instanceof Storage s) ? s : null;
    }

    public static AbstractLoc field(AbstractLoc base, String fieldName) {
        return new AbstractLoc(Kind.FIELD,
                new FieldOrigin(base, fieldName));
    }

    /**
     * The location a field sits on top of, or {@code null} when this
     * location is not a field.
     */
    public AbstractLoc fieldBase() {
        return (origin instanceof FieldOrigin f) ? f.base() : null;
    }

    /**
     * The name of the field, or {@code null} when this location is not
     * a field.
     */
    public String fieldName() {
        return (origin instanceof FieldOrigin f) ? f.name() : null;
    }

    public static AbstractLoc unknown() {
        return new AbstractLoc(Kind.UNKNOWN, new Object());
    }

    public Kind kind() { return kind; }
    public Object origin() { return origin; }

    @Override
    public boolean equals(Object o) {
        if (!(o instanceof AbstractLoc other)) return false;
        if (this.kind != other.kind) return false;
        if (this.origin == null) return other.origin == null;
        if (this.origin instanceof Object[] a
                && other.origin instanceof Object[] b) {
            if (a.length != b.length) return false;
            for (int i = 0; i < a.length; i++) {
                if (a[i] == null ? b[i] != null : !a[i].equals(b[i]))
                    return false;
            }
            return true;
        }
        return this.origin.equals(other.origin);
    }

    @Override
    public int hashCode() {
        int h = kind.hashCode();
        if (origin instanceof Object[] a) {
            for (Object o : a) h = 31 * h + (o == null ? 0 : o.hashCode());
        } else if (origin != null) {
            h = 31 * h + origin.hashCode();
        }
        return h;
    }

    @Override
    public String toString() {
        switch (kind) {
            case ALLOC:
                return (origin instanceof AllocOrigin a)
                        ? "alloc(" + a.scope() + "#" + a.index() + ")"
                        : "alloc(" + origin + ")";
            case VAR:
                return (origin instanceof Storage s)
                        ? "storage(" + s.function() + "." + s.name() + ")"
                        : "var(" + origin + ")";
            case FIELD:
                return (origin instanceof FieldOrigin f)
                        ? "field(" + f.base() + "." + f.name() + ")"
                        : "field(" + origin + ")";
            default:    return "unknown";
        }
    }
}
