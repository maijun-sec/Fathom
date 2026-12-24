package io.github.maijunsec.fathom.dfa.checkers;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R387: the stub header has to carry the corpus' constant helpers.
 *
 * <p>The stub header stands in for the corpus' support file
 * ({@code testcasesupport/io.c}).  That file defines two helpers whose
 * value the corpus states explicitly:</p>
 *
 * <pre>
 *   int globalReturnsTrue()  { return 1; }
 *   int globalReturnsFalse() { return 0; }
 *   int globalReturnsTrueOrFalse() { return (rand() % 2); }
 * </pre>
 *
 * <p>The stub header carried NEITHER the declarations nor the two
 * constant bodies, so a branch on one of them was a branch on an unknown
 * value.  The engine had to keep both arms live, and a release that the
 * corpus proves to run on every path looked like a release on one path
 * only.</p>
 *
 * <p>The third helper is deliberately left WITHOUT a body: it returns
 * {@code rand() % 2}, so it is not constant.  A body here would make the
 * Juliet CWE-401 flow 12 branch fold, and the leak on that flow - which
 * is real - would disappear with it.</p>
 *
 * <p>Two things about this test:</p>
 * <ul>
 *   <li>The header is read through {@link JulietSupport#headerFor(String)}
 *       and not through the field: {@code C_HEADER} is a compile-time
 *       constant, so a direct field access would be INLINED into this
 *       test class and the test would compare the header with itself -
 *       it would pass on every side, including the one without the
 *       helpers.</li>
 *   <li>The test lives in this package and not in
 *       {@code io.github.maijunsec.fathom.dfa.checkers.juliet}: the suite excludes that
 *       whole package, because it holds the corpus-scanning test
 *       classes, and a test there would never run.</li>
 * </ul>
 */
class JulietSupportConstantHelpersTest {

    @Test
    @DisplayName("the stub header carries the two constant helper bodies")
    void theStubHeaderCarriesTheConstantHelperBodies() {
        for (String name : new String[] {"test.c", "test.cpp"}) {
            String header = JulietSupport.headerFor(name);
            assertTrue(header.contains("int globalReturnsTrue() { return 1; }"),
                    "the stub header must define globalReturnsTrue() as 1");
            assertTrue(header.contains("int globalReturnsFalse() { return 0; }"),
                    "the stub header must define globalReturnsFalse() as 0");
        }
    }

    @Test
    @DisplayName("the third helper is declared but stays without a body")
    void theThirdHelperIsDeclaredButStaysWithoutABody() {
        for (String name : new String[] {"test.c", "test.cpp"}) {
            String header = JulietSupport.headerFor(name);
            assertTrue(header.contains("int globalReturnsTrueOrFalse();"),
                    "the stub header must declare globalReturnsTrueOrFalse()");
            assertFalse(header.contains("globalReturnsTrueOrFalse() {"),
                    "globalReturnsTrueOrFalse() returns rand() % 2 - a body "
                    + "would make it constant and the flow 12 leak with it");
        }
    }
}
