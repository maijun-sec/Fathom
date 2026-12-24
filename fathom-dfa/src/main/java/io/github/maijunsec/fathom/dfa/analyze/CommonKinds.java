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

import io.github.maijunsec.fathom.dfa.analyze.FactKind;

/**
 * Collection of {@link FactKind} singletons shared by
 * multiple checkers. Centralised here to avoid the
 * "duplicate fact kind name" error that would otherwise
 * fire when two checkers independently call
 * {@code builder("PointerUse")} with the same
 * {@code FactKind} name. Any kind whose name has a stable shared
 * meaning across multiple checkers should be defined exactly once
 * here.
 *
 * <h2>Convention</h2>
 *
 * <p>Names here use a small fixed vocabulary ({@code Deref},
 * {@code Freed}, {@code PointerUse}, {@code UntrustedSource}, ...).
 * Checker-private kinds (such as {@code MaybeNull}, {@code ArrayAccess})
 * stay in their owning checker; the kinds here are the ones multiple
 * checkers will read.
 */
public final class CommonKinds {

    private CommonKinds() {}

    /** Marker for a pointer use at a sink. Used by NPD, OOB, UAF. */
    public static final FactKind POINTER_USE =
            FactKind.builder("PointerUse")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build();

    /** Marker for a value that has been freed. Used by UAF / DoubleFree. */
    public static final FactKind FREED =
            FactKind.builder("Freed")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();

    /** Marker for the CWE-415 Double Free sink (the second free). */
    public static final FactKind FREE_SINK =
            FactKind.builder("FreeSink")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build();

    /** Marker for a memory allocation point (CWE-401, etc.). */
    public static final FactKind ALLOC =
            FactKind.builder("Alloc")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();

    /** Marker for a value that escapes via {@code return} and so
     *  does not constitute a leak. */
    public static final FactKind NO_FREE =
            FactKind.builder("NoFree")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build();
}
