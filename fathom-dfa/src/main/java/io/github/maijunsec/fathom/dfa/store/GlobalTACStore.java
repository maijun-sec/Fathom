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
package io.github.maijunsec.fathom.dfa.store;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.tac.ir.SourceMap;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * Cross-translation-unit TAC store.
 *
 * <p>Two implementations ship with the package:
 * <ul>
 *   <li>{@link InMemoryGlobalTACStore} &mdash; fast; all data lives in RAM.</li>
 *   <li>{@link DiskBackedGlobalTACStore} &mdash; each TU is serialized to a
 *       binary file; an in-memory index maps function ids to on-disk offsets.
 *       Lazy-loaded on first query.</li>
 * </ul>
 */
public interface GlobalTACStore extends AutoCloseable {

    /** Register an already-translated translation unit. */
    TUCatalogEntry register(TacProgram program, String sourceFile);

    /** Register directly from an already-parsed CDT translation unit. */
    TUCatalogEntry register(IASTTranslationUnit tu, String sourceFile);

    /** Look up a function by its global id. May trigger disk I/O. */
    Optional<TacFunction> function(GlobalFunctionId id);

    /**
     * R159: returns the {@link SourceMap} of the translation unit
     * that contains the given function. Used by reporters to
     * back-fill a {@link io.github.maijunsec.fathom.tac.ir.SourceLocation} on a
     * {@link io.github.maijunsec.fathom.reporter.Finding} when the checker emitted
     * one without an explicit source location (the common case
     * for DFA checkers that only carry a function + at-instruction
     * pair). Returns {@link Optional#empty()} when the function
     * is unknown or its TU's SourceMap is unavailable.
     */
    Optional<SourceMap> sourceMapOf(GlobalFunctionId id);

    /** All indexed function ids. */
    Set<GlobalFunctionId> allFunctionIds();

    /** All known translation units. */
    List<TUCatalogEntry> allTUs();

    /** Cross-TU call graph: caller &rarr; set of callee ids. */
    Map<GlobalFunctionId, Set<GlobalFunctionId>> callGraph();

    /** Build the catalog (call after every TU is registered). */
    TUCatalog catalog();

    /** Number of disk-storage bytes consumed (0 for in-memory stores). */
    long diskBytes();

    @Override void close();
}
