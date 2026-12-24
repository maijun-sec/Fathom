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
package io.github.maijunsec.fathom.reporter;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * How much of what the scan was asked to do it actually did, and what
 * it left out.
 *
 * <h2>Why the report has to carry this</h2>
 *
 * <p>"No findings" and "the analysis was cut short" are different
 * statements, and only the first one is safe to act on. A report with
 * zero findings and nothing else says "this code is clean" — and if
 * the truth is that a file failed to parse, that a construct could not
 * be modelled, or that a stage ran out of budget, that conclusion is
 * wrong, and it is wrong <em>silently</em>.</p>
 *
 * <p>So the completeness travels with the report, in its own channel:
 * it is a claim about the analysis, not about the code. And the rule
 * about it is one-directional — a completeness note may only ever make
 * the report more cautious. It can never be used to claim that code is
 * safe.</p>
 *
 * <p>Not every note is a failure. A note can also say what the analysis
 * <em>did</em> model, so the reader can tell the difference between
 * "nothing was found" and "nothing was found because the shape was not
 * modelled".</p>
 */
public final class ScanCompleteness {

    /** A record for a scan that finished everything it was asked to do. */
    public static ScanCompleteness allComplete() {
        return new ScanCompleteness(new ArrayList<>());
    }

    private final List<String> notes;

    private ScanCompleteness(List<String> notes) {
        this.notes = notes;
    }

    /**
     * Record something the scan did not fully do.
     *
     * @param note what was left out, in the reader's terms
     */
    public synchronized void note(String note) {
        if (note == null || note.isBlank()) return;
        if (!notes.contains(note)) notes.add(note);
    }

    /**
     * Record something the scan did not fully do, counting how often.
     *
     * @param what what was left out
     * @param count how many times
     */
    public synchronized void note(String what, long count) {
        if (what == null || what.isBlank() || count <= 0) return;
        note(what + ": " + count);
    }

    /** Whether the scan completed everything it was asked to do. */
    public synchronized boolean complete() {
        return notes.isEmpty();
    }

    /** What was left out. Empty when the scan was complete. */
    public synchronized List<String> notes() {
        return Collections.unmodifiableList(new ArrayList<>(notes));
    }

    /** A one-line summary, for the log. */
    public String summary() {
        if (complete()) return "the scan completed every step it was asked to do";
        return "the scan did NOT complete: " + String.join("; ", notes());
    }
}
