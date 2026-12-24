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
package io.github.maijunsec.fathom.dfa.checkers.juliet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import org.junit.jupiter.api.Test;

/**
 * R270: the CWE-674 corpus declares its FLAW / FIX bodies in helpers
 * named {@code helperBad} / {@code helperGood*}, so the runner has to
 * recognise those names or the engine's findings cannot be attributed
 * to a file.
 *
 * <p>The engine reports the recursion in {@code helperBad}, and the TAC
 * carries that raw local name. The base class's default short-name
 * regex only matches {@code bad\w*|good\w*}, so the finding fell
 * through to FN / TN and the family measured zero true positives
 * although the engine had been detecting it all along.</p>
 *
 * <p>Two capture groups: group(1) is the BAD-class name, group(2) the
 * GOOD-class name - the shape the base class reads.</p>
 */
class R270Cwe674RunnerAttributionTest {

    /**
     * The CWE-674 corpus body: the recursion lives in the helpers, and
     * the helpers call themselves.
     */
    private static final String CORPUS_BODY = """
            static void helperBad()
            {
                helperBad();
            }

            static void helperGood(unsigned level)
            {
                if (level == 0)
                {
                    return;
                }

                helperGood(level - 1);
            }
            """;

    /** A runner with the base class's default short-name pattern. */
    private static AbstractJulietTestRunner runnerWithBaseDefault() {
        return new AbstractJulietTestRunner() {
            @Override protected String cweSlug() { return "unused"; }
            @Override protected Pattern funcNameRegex() {
                return Pattern.compile("unused");
            }
            @Override protected CheckerRegistry registry() {
                return DefaultCheckerRegistry.all();
            }
        };
    }

    private static List<String> badClassNames(Pattern p, String src) {
        List<String> out = new ArrayList<>();
        Matcher m = p.matcher(src);
        while (m.find()) {
            String g = m.group(1);
            if (g != null) out.add(g);
        }
        return out;
    }

    private static List<String> goodClassNames(Pattern p, String src) {
        List<String> out = new ArrayList<>();
        Matcher m = p.matcher(src);
        while (m.find()) {
            if (m.groupCount() < 2) break;
            String g = m.group(2);
            if (g != null) out.add(g);
        }
        return out;
    }

    // ────────────── the override is load-bearing ──────────────

    @Test
    void theBaseClassDefaultMissesTheHelperDeclarations() {
        Pattern base = runnerWithBaseDefault().shortNamePattern();
        assertTrue(badClassNames(base, CORPUS_BODY).isEmpty(),
                "the base class's default pattern is expected to miss the "
                        + "helper declarations - that is why the CWE-674 "
                        + "runner overrides it");
    }

    // ────────────── the override's behaviour ──────────────

    @Test
    void theHelperBadDeclarationIsRecognisedAsTheBadClass() {
        Pattern p = new JulietTestRunnerCwe674().shortNamePattern();
        List<String> bad = badClassNames(p, CORPUS_BODY);
        assertTrue(bad.contains("helperBad"),
                "expected helperBad to be recognised, got: " + bad);
    }

    @Test
    void theHelperGoodDeclarationIsRecognisedAsTheGoodClass() {
        Pattern p = new JulietTestRunnerCwe674().shortNamePattern();
        List<String> good = goodClassNames(p, CORPUS_BODY);
        assertTrue(good.contains("helperGood"),
                "expected helperGood to be recognised, got: " + good);
    }

    /**
     * The pattern anchors on a declaration keyword, so a CALL of the
     * helper is not collected as a declaration. Otherwise every call
     * site would add a bogus name to the attribution set.
     */
    @Test
    void callSitesAreNotCollectedAsDeclarations() {
        Pattern p = new JulietTestRunnerCwe674().shortNamePattern();
        int matches = 0;
        Matcher m = p.matcher(CORPUS_BODY);
        while (m.find()) matches++;
        assertEquals(2, matches,
                "expected exactly the two helper declarations to match, got: "
                        + matches);
    }

    @Test
    void theOverrideDoesNotChangeTheUnrelatedFamilies() {
        // The bad / good entry points of a normal Juliet family still
        // have to be recognised, so the override cannot be narrowed to
        // the helper names alone.
        Pattern p = new JulietTestRunnerCwe674().shortNamePattern();
        String src = "void bad() {\n}\n\nvoid good() {\n}\n";
        List<String> bad = badClassNames(p, src);
        List<String> good = goodClassNames(p, src);
        assertTrue(bad.contains("bad"), "expected bad to be recognised: " + bad);
        assertTrue(good.contains("good"),
                "expected good to be recognised: " + good);
        assertFalse(bad.contains("good"),
                "the good class must not land in the bad class: " + bad);
    }
}
