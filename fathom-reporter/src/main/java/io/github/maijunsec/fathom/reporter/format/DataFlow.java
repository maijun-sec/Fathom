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
package io.github.maijunsec.fathom.reporter.format;

import java.util.List;

/**
 * An end-to-end data-flow path through the program. A single
 * {@link ReportIssue} may carry multiple {@code DataFlow}
 * entries (e.g. "freed via goodSink" + "freed directly"),
 * one for each path that triggers the rule.
 *
 * <p>Each entry is an <b>ordered</b> list of {@link Location}
 * (typically: <em>source</em> -> ... -> <em>sink</em>). The
 * JSON emitter wraps each list as a SARIF-style
 * {@code codeFlow} object, so SARIF consumers can read it
 * without translation.</p>
 */
public record DataFlow(List<Location> locations) {

    public DataFlow {
        if (locations == null || locations.isEmpty()) {
            throw new IllegalArgumentException(
                    "A DataFlow must contain at least one location");
        }
        // Defensive copy: the caller should not be able to
        // mutate the list after construction.
        locations = List.copyOf(locations);
    }

    /** Convenience factory. */
    public static DataFlow of(Location... locs) {
        return new DataFlow(List.of(locs));
    }

    /** Convenience factory. */
    public static DataFlow of(List<Location> locs) {
        return new DataFlow(locs);
    }
}
