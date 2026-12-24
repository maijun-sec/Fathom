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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.checkers;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeChecker;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R317: a release of a value that sits <em>inside</em> an object.
 *
 * <p>The double-free checker knew two releases: the release of a
 * variable, and the release of what the variable points at.  A release
 * of a value that sits inside an object - {@code free(box->slot)},
 * {@code free(slots[0])} - was neither, and the engine saw none of
 * it: the release is named by a temporary the front end read the
 * member into, and the name of that temporary says nothing about the
 * place.</p>
 *
 * <p>R317 gives the release a place: the object and the path inside
 * it.  The callee says where inside its parameter it releases, and
 * the call site maps that onto the caller's own object - so the two
 * sides of the call name the same place, and two releases of one
 * place are two releases of one block.</p>
 *
 * <p>Every case below uses only APIs that exist at HEAD, so the old
 * engine can be asked the same question - and must answer it
 * differently.</p>
 */
class R317ReleaseInsideObjectTest {

    // ─── the shapes ──────────────────────────────────────────────────

    /**
     * The member, handed over by address: the callee releases the
     * member of the object it was given, and the caller releases the
     * same member itself.
     */
    private static final String MEMBER_BAD = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            struct r317_box { void *slot; void *other; };
            extern void r317_release_box(struct r317_box *box);
            void r317_df_member(void) {
                struct r317_box box;
                box.slot = malloc(64);
                r317_release_box(&box);
                free(box.slot);
            }
            """;

    /** The callee of the member shape. */
    private static final String MEMBER_CALLEE = """
            extern void free(void *pointer);
            struct r317_box { void *slot; void *other; };
            void r317_release_box(struct r317_box *box) {
                free(box->slot);
            }
            """;

    /**
     * The quiet half: the caller releases the <em>other</em> member,
     * so the two releases give back two different blocks.
     */
    private static final String MEMBER_OTHER = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            struct r317_box { void *slot; void *other; };
            extern void r317_release_box(struct r317_box *box);
            void r317_df_member_other(void) {
                struct r317_box box;
                box.slot = malloc(64);
                box.other = malloc(64);
                r317_release_box(&box);
                free(box.other);
            }
            """;

    /**
     * The member, handed over by value: the callee gets a copy of
     * the aggregate, and the member of the copy holds the same
     * pointer as the member of the caller's aggregate.
     */
    private static final String MEMBER_VALUE_BAD = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            struct r317_box { void *slot; void *other; };
            extern void r317_release_box(struct r317_box box);
            void r317_df_member_value(void) {
                struct r317_box box;
                box.slot = malloc(64);
                r317_release_box(box);
                free(box.slot);
            }
            """;

    /** The callee of the member-by-value shape. */
    private static final String MEMBER_VALUE_CALLEE = """
            extern void free(void *pointer);
            struct r317_box { void *slot; void *other; };
            void r317_release_box(struct r317_box box) {
                free(box.slot);
            }
            """;

    /**
     * The element: the callee releases the first element of the array
     * it was given, and the caller releases the same element itself.
     */
    private static final String ELEMENT_BAD = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            extern void r317_release_slots(void **slots);
            void r317_df_element(void) {
                void *slots[2];
                slots[0] = malloc(64);
                r317_release_slots(slots);
                free(slots[0]);
            }
            """;

    /** The callee of the element shape. */
    private static final String ELEMENT_CALLEE = """
            extern void free(void *pointer);
            void r317_release_slots(void **slots) {
                free(slots[0]);
            }
            """;

    /**
     * The quiet half: the caller releases the <em>second</em> element.
     */
    private static final String ELEMENT_OTHER = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            extern void r317_release_slots(void **slots);
            void r317_df_element_other(void) {
                void *slots[2];
                slots[0] = malloc(64);
                slots[1] = malloc(64);
                r317_release_slots(slots);
                free(slots[1]);
            }
            """;

    /**
     * The place was filled with another block between the two
     * releases: the callee gave back the first block and the caller
     * gives back the second one, and the two are not the same block.
     */
    private static final String MEMBER_REWRITTEN = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            struct r317_box { void *slot; void *other; };
            extern void r317_release_box(struct r317_box *box);
            void r317_df_member_rewritten(void) {
                struct r317_box box;
                box.slot = malloc(64);
                r317_release_box(&box);
                box.slot = malloc(64);
                free(box.slot);
            }
            """;

    // ─── the runner ──────────────────────────────────────────────────

    private static List<Finding> run(Class<? extends Checker> checker,
            String... sources) {
        GlobalTACStore store = new InMemoryGlobalTACStore();
        for (int i = 0; i < sources.length; i++) {
            store.register(new TacBuilder().build(TacDemo.parse(sources[i])),
                    "r317_" + i + ".c");
        }
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder().addClass(checker).build();
        new AnalysisEngine(store, reg, reporter).run();
        return reporter.findings();
    }

    // ─── the pins ────────────────────────────────────────────────────

    /**
     * The member: the same block is given back twice.
     *
     * <p>Old side: silent - the release of the member is named by a
     * temporary, and the temporary says nothing about the place.</p>
     */
    @Test
    void theMemberReleasedTwiceIsReported() {
        List<Finding> findings = run(DoubleFreeChecker.class,
                MEMBER_BAD, MEMBER_CALLEE);
        assertEquals(1, findings.size(),
                "the member is given back twice, got: " + messagesOf(findings));
        assertTrue(findings.stream().anyMatch(f -> f.function() != null
                        && "r317_df_member".equals(f.function().name())),
                "the finding must sit on the caller's release, got: "
                        + functionsOf(findings));
    }

    /**
     * The quiet half: the caller releases another member.
     */
    @Test
    void anotherMemberIsSilent() {
        List<Finding> findings = run(DoubleFreeChecker.class,
                MEMBER_OTHER, MEMBER_CALLEE);
        assertEquals(0, findings.size(),
                "two different members are two different blocks, got: "
                        + messagesOf(findings));
    }

    /**
     * The member, handed over by value: the callee's copy holds the
     * same pointer, so the block is given back twice.
     */
    @Test
    void theMemberOfACopyIsReported() {
        List<Finding> findings = run(DoubleFreeChecker.class,
                MEMBER_VALUE_BAD, MEMBER_VALUE_CALLEE);
        assertEquals(1, findings.size(),
                "the copy of the aggregate holds the same pointer, got: "
                        + messagesOf(findings));
    }

    /**
     * The element: the same block is given back twice.
     */
    @Test
    void theElementReleasedTwiceIsReported() {
        List<Finding> findings = run(DoubleFreeChecker.class,
                ELEMENT_BAD, ELEMENT_CALLEE);
        assertEquals(1, findings.size(),
                "the element is given back twice, got: " + messagesOf(findings));
    }

    /**
     * The quiet half: the caller releases another element.
     */
    @Test
    void anotherElementIsSilent() {
        List<Finding> findings = run(DoubleFreeChecker.class,
                ELEMENT_OTHER, ELEMENT_CALLEE);
        assertEquals(0, findings.size(),
                "two different elements are two different blocks, got: "
                        + messagesOf(findings));
    }

    /**
     * The place was filled with another block between the two
     * releases: the two releases give back two different blocks.
     */
    @Test
    void aRewrittenPlaceIsSilent() {
        List<Finding> findings = run(DoubleFreeChecker.class,
                MEMBER_REWRITTEN, MEMBER_CALLEE);
        assertEquals(0, findings.size(),
                "the member was filled with another block, got: "
                        + messagesOf(findings));
    }

    private static String messagesOf(List<Finding> findings) {
        return findings.stream()
                .map(f -> f.kind() + ":" + f.message())
                .reduce((a, b) -> a + ", " + b)
                .orElse("<none>");
    }

    private static String functionsOf(List<Finding> findings) {
        return findings.stream()
                .map(f -> f.function() == null ? "?" : f.function().name())
                .reduce((a, b) -> a + ", " + b)
                .orElse("<none>");
    }
}
