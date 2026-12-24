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
package io.github.maijunsec.fathom.tac.ir;

import java.util.HashMap;
import java.util.Map;

/**
 * R235: the position of a member inside the aggregate that owns it.
 *
 * <p>The TAC lowers a member access to an {@code ExtractValue} / {@code
 * InsertValue} addressed by the member's <em>ordinal</em> — its position
 * in the owner's member list.  When the owner's layout is known the
 * ordinal is exact.  When it is not — an anonymous struct or union
 * member, a C++ base-class member whose base layout was not harvested,
 * a record the sidecar never saw — the position cannot be resolved.</p>
 *
 * <p>Before R235 an unresolved position fell back to ordinal {@code 0},
 * which made <em>every</em> unresolved member of an aggregate alias
 * member 0: a write through one member looked like a write to all of
 * them, and a read of one member looked like a read of another.  The
 * fallback is now a synthetic ordinal, allocated per (owner, member)
 * pair, so two unresolved members of the same aggregate stay
 * distinct.</p>
 *
 * <p>The synthetic ordinals start at {@link #SYNTHETIC_BASE}, well above
 * any real ordinal, so they can never collide with one.  They are
 * allocated per translation unit, which is the scope the TAC lives
 * in.</p>
 */
public final class FieldOrdinals {

    /** The first ordinal handed out for a member whose position is unknown. */
    public static final int SYNTHETIC_BASE = 1_000_000;

    /** True when the ordinal is a synthetic one. */
    public static boolean isSynthetic(int ordinal) {
        return ordinal >= SYNTHETIC_BASE;
    }

    /** The synthetic ordinals allocated so far, keyed by owner and member. */
    private final Map<String, Integer> synthetic = new HashMap<>();

    /**
     * The exact ordinal of {@code field} inside {@code aggregate}, or
     * {@code -1} when the aggregate's layout does not place the member.
     *
     * <p>This is the pure lookup: it never invents a position.</p>
     *
     * <p>R284: the members of a union share one storage slot, so every
     * member of a union is at ordinal {@code 0}.  A write through one
     * member of a union is a write through all of them — that is what a
     * union is.  (R235 gave the members of a union ordinals of their
     * own, which is right for a struct and wrong for a union.)</p>
     */
    public static int lookup(TacType aggregate, String field) {
        if (aggregate == null || field == null) {
            return -1;
        }
        if (aggregate instanceof TacType.Struct s) {
            return s.fieldNames().indexOf(field);
        }
        if (aggregate instanceof TacType.Union u) {
            return u.memberNames().contains(field) ? 0 : -1;
        }
        return -1;
    }

    /**
     * The ordinal of {@code field} inside {@code aggregate}.
     *
     * <p>An exact position is returned when the layout knows it.  When it
     * does not, a synthetic ordinal is allocated for this (owner, member)
     * pair and returned, so that the member keeps its own identity
     * instead of aliasing member 0.</p>
     *
     * @return the ordinal, or {@code -1} when the member has no name at
     *         all (there is then nothing to tell it apart from).
     */
    public int resolve(TacType aggregate, String field) {
        int idx = lookup(aggregate, field);
        if (idx >= 0) {
            return idx;
        }
        if (field == null || field.isEmpty()) {
            return -1;
        }
        String key = ownerKey(aggregate) + '#' + field;
        return synthetic.computeIfAbsent(key, k -> SYNTHETIC_BASE + synthetic.size());
    }

    /** How many synthetic ordinals have been handed out. */
    public int syntheticCount() {
        return synthetic.size();
    }

    /** The identity of the owner, used to key the synthetic ordinals. */
    private static String ownerKey(TacType aggregate) {
        if (aggregate == null) {
            return "?";
        }
        if (aggregate instanceof TacType.Struct s) {
            return "struct " + s.name();
        }
        if (aggregate instanceof TacType.Union u) {
            return "union " + u.name();
        }
        return aggregate.tag();
    }
}
