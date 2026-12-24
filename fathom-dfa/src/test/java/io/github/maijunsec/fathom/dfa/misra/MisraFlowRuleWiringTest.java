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
package io.github.maijunsec.fathom.dfa.misra;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.lang.reflect.Constructor;
import java.lang.reflect.Modifier;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;

/**
 * R307: a rule that cannot be instantiated cannot be selected, and a
 * rule that cannot be selected cannot be measured.
 *
 * <p>The scan runner builds its rules from the rule registry, and the
 * registry names a class per rule; the runner instantiates that class
 * with its no-argument constructor. The MISRA C++:2023 data-flow
 * rules used to have no such constructor - they were built from the
 * configuration, with arguments - so no scan could reach them.</p>
 *
 * <p>This gate pins three things:</p>
 * <ol>
 *   <li>every flow rule can be instantiated the way the runner
 *       instantiates a rule;</li>
 *   <li>the rule the runner builds from the class and the rule the
 *       profile builds from the configuration are the <em>same</em>
 *       rule - same id, same text, same severity - because they are
 *       two doors into one room, and a rule that answers differently
 *       depending on the door is a rule nobody can measure;</li>
 *   <li>the profile is idempotent, so a base that already holds a
 *       MISRA rule does not end up holding it twice.</li>
 * </ol>
 *
 * <p>The gate uses only the rule set's own API, so it compiles
 * against the engine before this change - where it fails, because
 * those rules had no no-argument constructor.</p>
 */
class MisraFlowRuleWiringTest {

    private static final MisraCpp2023FlowRules RULES =
            new MisraCpp2023FlowRules();

    @Test
    void everyFlowRuleCanBeInstantiatedTheWayTheRunnerInstantiatesIt() {
        for (Checker c : RULES.checkers()) {
            Class<?> cls = c.getClass();
            Constructor<?> ctor;
            try {
                ctor = cls.getDeclaredConstructor();
            } catch (NoSuchMethodException e) {
                fail(cls.getName() + " has no no-argument constructor, so "
                        + "the scan runner cannot instantiate it and the "
                        + "rule " + c.id() + " cannot be selected");
                return;
            }
            assertTrue(Modifier.isPublic(ctor.getModifiers()),
                    cls.getName() + " has a no-argument constructor that is "
                            + "not public");
        }
    }

    @Test
    void theRuleTheRunnerBuildsIsTheRuleTheProfileBuilds() throws Exception {
        for (Checker profile : RULES.checkers()) {
            Checker runner = profile.getClass()
                    .getDeclaredConstructor().newInstance();
            assertEquals(profile.id(), runner.id(),
                    "the two doors into one rule disagree on the id");
            assertEquals(profile.description(), runner.description(),
                    "the two doors into one rule disagree on the text");
            assertEquals(profile.defaultSeverity(), runner.defaultSeverity(),
                    "the two doors into one rule disagree on the severity");
        }
    }

    @Test
    void theProfileHoldsOneCopyOfEachRule() {
        CheckerRegistry base = DefaultCheckerRegistry.all();
        CheckerRegistry once = RULES.profile(base);
        CheckerRegistry twice = RULES.profile(once);
        assertEquals(once.size(), twice.size(),
                "applying the profile twice changed the number of rules");
        for (Checker c : once.checkers()) {
            assertNotNull(twice.byId(c.id()),
                    "the rule " + c.id() + " is missing after the profile "
                            + "was applied twice");
        }
    }
}
