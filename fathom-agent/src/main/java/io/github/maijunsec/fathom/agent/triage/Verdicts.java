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
 * Factory helper for {@link Verdict} records. Kept short so the main
 * {@link Verdict} file stays minimal.
 */
public final class Verdicts {
    private Verdicts() {}

    public static Verdict confirmed(double confidence, String reasoning) {
        return new Verdict.Confirmed(confidence, reasoning);
    }

    public static Verdict falsePositive(double confidence, String reasoning) {
        return new Verdict.FalsePositive(confidence, reasoning);
    }

    public static Verdict needsMoreInfo(double confidence, String reasoning) {
        return new Verdict.NeedsMoreInfo(confidence, reasoning);
    }

    public static Verdict unreachable(double confidence, String reasoning) {
        return new Verdict.Unreachable(confidence, reasoning);
    }
}

/* Re-opens Verdict so the helper can attach convenience factory methods without
   cluttering the canonical sealed interface file. */
