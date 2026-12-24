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
package io.github.maijunsec.fathom.dfa.analyze;

import java.util.Objects;

import io.github.maijunsec.fathom.tac.ir.TacInstruction;

/**
 * A data-flow fact attached to a TAC instruction. Every fact is tagged
 * with a {@link FactKind}, optionally carries a 64-bit user-data payload,
 * and remembers which instruction it came from.
 *
 * <p>Two dataflow facts are equal if and only if they share the same
 * {@code kind} and the same {@code userData}. The origin instruction
 * participates in the hash so two facts of the same kind produced at
 * different sites stay distinct in per-state sets.</p>
 *
 * <p>This is the standard "dataflow fact" of a forward dataflow
 * analysis: a piece of information carried by an IR node that
 * participates in a lattice meet on every join point and is
 * transferred to successors according to the fact kind's
 * {@link FactKind.Trait traits}.</p>
 */
public record DataflowFact(
        FactKind kind,
        TacInstruction originInstruction,
        long userData) {

    public DataflowFact {
        Objects.requireNonNull(kind, "kind");
        // originInstruction may be null, meaning the fact is "synthetic"
        // (e.g. an untrusted parameter flag with no real source instruction).
    }

    /** A fact with the default {@code userData = 0}. */
    public static DataflowFact of(FactKind kind, TacInstruction origin) {
        return new DataflowFact(kind, origin, 0L);
    }

    /** A fact carrying a packed user-data payload. */
    public static DataflowFact of(FactKind kind, TacInstruction origin, long userData) {
        return new DataflowFact(kind, origin, userData);
    }

    @Override
    public String toString() {
        return "DataflowFact{" + kind.name()
                + (userData == 0 ? "" : " data=0x" + Long.toHexString(userData))
                + (originInstruction == null ? "" : " @" + originInstruction)
                + "}";
    }
}
