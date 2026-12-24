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
package io.github.maijunsec.fathom.agent.triage;

/**
 * Canonical verdict labels emitted by the agent's
 * {@code confirm_verdict} tool. String constants mirror the JSON
 * enum the tool expects and the values {@code fathom-reporter}
 * already uses for live findings ({@code "CONFIRMED"}, etc.).
 *
 * <p>Why a sealed type rather than an enum:</p>
 * <ul>
 *   <li>Callers can {@code switch} exhaustively.</li>
 *   <li>{@link #name()} maps directly to the wire string.</li>
 *   <li>Adding a new verdict is one record declaration.</li>
 * </ul>
 */
public sealed interface Verdict
        permits Verdict.Confirmed,
                Verdict.FalsePositive,
                Verdict.NeedsMoreInfo,
                Verdict.Unreachable {

    /** Wire string ("CONFIRMED" etc.). */
    String name();

    /** Confidence between 0.0 and 1.0. */
    double confidence();

    /** One-line summary written to the verdict.json file. */
    String reasoning();

    record Confirmed(double confidence, String reasoning) implements Verdict {
        @Override public String name() { return "CONFIRMED"; }
    }
    record FalsePositive(double confidence, String reasoning) implements Verdict {
        @Override public String name() { return "FALSE_POSITIVE"; }
    }
    record NeedsMoreInfo(double confidence, String reasoning) implements Verdict {
        @Override public String name() { return "NEEDS_MORE_INFO"; }
    }
    record Unreachable(double confidence, String reasoning) implements Verdict {
        @Override public String name() { return "UNREACHABLE"; }
    }

    /** Permissive factory — used by the CLI to wrap a JSON {"verdict":...}. */
    static Verdict fromWire(String wire, double conf, String reason) {
        return switch (wire) {
            case "CONFIRMED"       -> new Confirmed(conf, reason);
            case "FALSE_POSITIVE"  -> new FalsePositive(conf, reason);
            case "NEEDS_MORE_INFO" -> new NeedsMoreInfo(conf, reason);
            case "UNREACHABLE"     -> new Unreachable(conf, reason);
            default                -> new NeedsMoreInfo(conf,
                    "Unknown verdict '" + wire + "': defaulting to NEEDS_MORE_INFO");
        };
    }
}
