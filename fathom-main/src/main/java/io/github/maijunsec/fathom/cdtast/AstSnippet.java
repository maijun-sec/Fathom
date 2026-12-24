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
package io.github.maijunsec.fathom.cdtast;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * (Family name, C++ source) pair for the AST node catalog demo.
 *
 * <p>Each snippet is intentionally small and focused on a single AST node
 * family. At runtime they are concatenated into one big source so the
 * parser walks the AST only once &mdash; but the catalog still tells you
 * which line each node family "owns".</p>
 */
public final class AstSnippet {

    private final String family;
    private final String label;
    private final String source;

    public AstSnippet(String family, String label, String source) {
        this.family = family;
        this.label = label;
        this.source = source;
    }

    public String family() {
        return family;
    }

    public String label() {
        return label;
    }

    public String source() {
        return source;
    }

    @Override
    public String toString() {
        return family + "/" + label;
    }

    /**
     * Concatenate snippets into a single source string and keep a parallel
     * line-index list, so the visitor can attribute each AST node back
     * to the snippet that produced it.
     */
    public static final class Indexed {
        public final String source;
        public final List<AstSnippet> lines;

        public Indexed(String source, List<AstSnippet> lines) {
            this.source = source;
            this.lines = Collections.unmodifiableList(new ArrayList<>(lines));
        }
    }
}
