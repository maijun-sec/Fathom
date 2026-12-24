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

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * R460 v3 (2026-08-11): test the Cooddy-aligned trait
 * expansion of {@link FactKind.Trait} and the new
 * {@link Fact} + {@link FunctionAnnotation} types.
 *
 * <p>Confirms:
 * <ul>
 *   <li>All Cooddy-style traits are present and have
 *       the expected behavior (predicate methods).</li>
 *   <li>{@link Fact} carries the Cooddy-style fields
 *       (kind, origin, memoryOffset, argInfo, userData).</li>
 *   <li>{@link FunctionAnnotation} has the Cooddy-style
 *       structure (per-param + return annotations).</li>
 * </ul>
 */
public class FactTraitTest {

    @Test
    void allCooddyTraitsPresent() {
        // Cooddy has 13 traits; Fathom has 14 (one
        // extra: TAINT_SOURCE_POINT). Verify all
        // Cooddy trait names exist.
        assertNotNull(FactKind.Trait.valueOf("PROPAGATED_BY_DECL"));
        assertNotNull(FactKind.Trait.valueOf("PROPAGATED_BY_POINTER"));
        assertNotNull(FactKind.Trait.valueOf("JOINED_BY_AND"));
        assertNotNull(FactKind.Trait.valueOf("NOT_PROPAGATED_THROUGH_LOOP"));
        assertNotNull(FactKind.Trait.valueOf("UNTRUSTED_SINK"));
        assertNotNull(FactKind.Trait.valueOf("PROPAGATED_BY_ALIAS"));
        assertNotNull(FactKind.Trait.valueOf("NOT_PROPAGATED_TO_SUB_SCOPES"));
        assertNotNull(FactKind.Trait.valueOf("PROPAGATED_TO_FIELDS"));
        assertNotNull(FactKind.Trait.valueOf("NOT_PROPAGATED_FROM_PARAMETER"));
        assertNotNull(FactKind.Trait.valueOf("ANNOTATE_CALL_INSTRUCTION"));
        assertNotNull(FactKind.Trait.valueOf("NOT_PROPAGATED_BY_STATIC_VAR"));
        assertNotNull(FactKind.Trait.valueOf("PROPAGATED_BY_RETVALUE"));
    }

    @Test
    void traitPredicatesAreInverse() {
        // Some traits have both "propagated" and
        // "not propagated" forms; the predicate
        // methods should be consistent.
        FactKind kind = FactKind.builder("Test")
                .with(FactKind.Trait.PROPAGATED_BY_DECL)
                .build();
        assertTrue(kind.propagatedByDecl());
        assertTrue(kind.propagatedByPointer());
        // PROPAGATED_BY_POINTER is satisfied when
        // PROPAGATED_BY_DECL is set (per Cooddy).
        kind = FactKind.builder("Test").build();
        assertFalse(kind.propagatedByDecl());
        assertTrue(kind.propagatedToSubScopes());
        // Default: propagate to sub-scopes.
        kind = FactKind.builder("Test")
                .with(FactKind.Trait.NOT_PROPAGATED_TO_SUB_SCOPES)
                .build();
        assertFalse(kind.propagatedToSubScopes());
        // Default: propagate from parameter.
        kind = FactKind.builder("Test")
                .with(FactKind.Trait.NOT_PROPAGATED_FROM_PARAMETER)
                .build();
        assertFalse(kind.propagatedFromParameter());
        // Default: propagate through static var.
        kind = FactKind.builder("Test")
                .with(FactKind.Trait.NOT_PROPAGATED_BY_STATIC_VAR)
                .build();
        assertFalse(kind.propagatedByStaticVar());
    }

    @Test
    void factCarriesCooddyFields() {
        FactKind kind = FactKind.builder("MyKind")
                .with(FactKind.Trait.UNTRUSTED_SOURCE)
                .build();
        Fact f = Fact.at(kind, null, 42L);
        assertEquals(kind, f.kind);
        assertEquals(42L, f.userData);
        assertEquals(0, f.memoryOffset);
        assertEquals(Fact.ArgInfo.NONE, f.argInfo);
    }

    @Test
    void factForArg() {
        FactKind kind = FactKind.builder("TaintedFromArg")
                .with(FactKind.Trait.UNTRUSTED_SOURCE)
                .build();
        Fact f = Fact.forArg(kind, 0, null);
        assertEquals(0, f.argInfo.argPos);
        assertTrue(f.argInfo.isSourceRange);
    }

    @Test
    void functionAnnotationHasReturnAndParams() {
        FactKind untrusted = FactKind.builder("UntrustedSource")
                .with(FactKind.Trait.UNTRUSTED_SOURCE).build();
        FunctionAnnotation ann = new FunctionAnnotation(null,
                java.util.List.of(
                        java.util.List.of(  // return value (index 0)
                                Fact.at(untrusted, null)),
                        java.util.List.of()  // param 0: no annotations
                ));
        assertEquals(1, ann.returnAnnotations().size());
        assertEquals(untrusted, ann.returnAnnotations().get(0).kind);
        assertEquals(0, ann.paramAnnotations(0).size());
    }
}
