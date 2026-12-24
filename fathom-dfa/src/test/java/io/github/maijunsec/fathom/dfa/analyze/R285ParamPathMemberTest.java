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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R285: the member step of a parameter path.
 *
 * <p>The path says where inside a formal parameter the value that reaches
 * a sink sits.  R285 adds the member step - one member of an aggregate the
 * parameter holds - because a struct passed by value reaches the sink
 * through one of its members, and the caller and the callee have to name
 * the same member for the two sides to meet.</p>
 *
 * <p>The member is named by its ordinal rather than by its name: the
 * members of a union share one slot, so two names can be one location,
 * and the ordinal is the identity both sides of a call agree on.</p>
 *
 * <p>What is pinned here is the algebra of the step:</p>
 * <ul>
 *   <li>the same member reaches the same member;</li>
 *   <li>one member does not reach another member - they are two
 *       locations;</li>
 *   <li>the aggregate as a whole reaches every member, because the
 *       member lives inside the aggregate - the prefix rule Plumb keeps
 *       in {@code TacAccessPath.isPrefixOf};</li>
 *   <li>a member does not reach the aggregate as a whole, and a member
 *       is not an array element and not a dereference.</li>
 * </ul>
 */
class R285ParamPathMemberTest {

    @Test
    @DisplayName("a member step names the member by its ordinal")
    void memberStepNamesTheOrdinal() {
        assertEquals(List.of("m:0"), ParamPath.member(0).steps());
        assertEquals(List.of("m:7"), ParamPath.member(7).steps());
        assertEquals("m:3", ParamPath.memberStep(3));
        assertTrue(ParamPath.member(0).isMember());
        assertFalse(ParamPath.whole().isMember());
        assertFalse(ParamPath.deref().isMember());
        assertFalse(ParamPath.index("2").isMember());
        assertEquals(List.of("m:*"), ParamPath.anyMember().steps());
        assertTrue(ParamPath.anyMember().isAnyMember());
        assertFalse(ParamPath.member(0).isAnyMember());
    }

    @Test
    @DisplayName("the same member reaches the same member")
    void sameMemberReachesSameMember() {
        assertTrue(ParamPath.member(0).reaches(ParamPath.member(0)));
        assertTrue(ParamPath.member(1).reaches(ParamPath.member(1)));
    }

    @Test
    @DisplayName("one member does not reach another member")
    void oneMemberDoesNotReachAnother() {
        assertFalse(ParamPath.member(0).reaches(ParamPath.member(1)));
        assertFalse(ParamPath.member(1).reaches(ParamPath.member(0)));
    }

    @Test
    @DisplayName("the aggregate as a whole does not reach one member")
    void wholeDoesNotReachAMember() {
        assertFalse(ParamPath.whole().reaches(ParamPath.member(0)));
        assertFalse(ParamPath.whole().reaches(ParamPath.member(5)));
    }

    @Test
    @DisplayName("an aggregate whose members are not known apart reaches every member")
    void anyMemberReachesEveryMember() {
        assertTrue(ParamPath.anyMember().reaches(ParamPath.member(0)));
        assertTrue(ParamPath.anyMember().reaches(ParamPath.member(5)));
        assertTrue(ParamPath.anyMember().reaches(ParamPath.anyMember()));
        assertFalse(ParamPath.member(0).reaches(ParamPath.anyMember()));
    }

    @Test
    @DisplayName("a member does not reach the aggregate as a whole")
    void memberDoesNotReachWhole() {
        assertFalse(ParamPath.member(0).reaches(ParamPath.whole()));
    }

    @Test
    @DisplayName("a member is neither a dereference nor an element")
    void memberIsNeitherDerefNorElement() {
        assertFalse(ParamPath.member(0).reaches(ParamPath.deref()));
        assertFalse(ParamPath.member(0).reaches(ParamPath.index("0")));
        assertFalse(ParamPath.deref().reaches(ParamPath.member(0)));
        assertFalse(ParamPath.index("0").reaches(ParamPath.member(0)));
        assertFalse(ParamPath.member(0).reaches(ParamPath.index("?")));
    }

    @Test
    @DisplayName("the whole still reaches the value the parameter points at")
    void wholeStillReachesTheDeref() {
        assertTrue(ParamPath.whole().reaches(ParamPath.deref()));
        assertFalse(ParamPath.deref().reaches(ParamPath.whole()));
    }
}
