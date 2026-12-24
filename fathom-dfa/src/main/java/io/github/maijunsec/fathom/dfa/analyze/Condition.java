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

/**
 * A simple condition expression used to ask the solver in a {@link SuspiciousPath}
 * "is the sink-side argument equal to / less than / greater than / ... the source-side value?"
 */
public record Condition(Operation op, long rhs) {

    public enum Operation {
        /** Unconditional; i.e. "any source can reach the sink". */
        ANY,
        EQ,
        NEQ,
        LT,
        LE,
        GT,
        GE
    }

    /** Wildcard condition: any value can reach the sink. */
    public static final Condition ANY = new Condition(Operation.ANY, 0L);

    public Condition {
        Objects.requireNonNull(op, "op");
    }

    public static Condition eq(long rhs) { return new Condition(Operation.EQ, rhs); }
    public static Condition neq(long rhs) { return new Condition(Operation.NEQ, rhs); }
    public static Condition lt(long rhs)  { return new Condition(Operation.LT,  rhs); }
    public static Condition le(long rhs)  { return new Condition(Operation.LE,  rhs); }
    public static Condition gt(long rhs)  { return new Condition(Operation.GT,  rhs); }
    public static Condition ge(long rhs)  { return new Condition(Operation.GE,  rhs); }
}
