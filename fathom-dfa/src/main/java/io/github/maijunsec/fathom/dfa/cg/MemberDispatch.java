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
package io.github.maijunsec.fathom.dfa.cg;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

import io.github.maijunsec.fathom.dfa.analyze.MemberCalls;
import io.github.maijunsec.fathom.dfa.analyze.ParamReads;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R367: which definitions a member call can reach.
 *
 * <p>A call through a member names the METHOD, not the class: every
 * override of a method shares the name, so the name alone does not say
 * which definition runs. The program does say it - the receiver was
 * allocated as one class, and the definition that class owns is the one
 * the call reaches.</p>
 *
 * <p><b>Why the name is not enough.</b> A lookup by name is a lottery:
 * the first definition with that name in the program wins, so every
 * call site lands on it - the one that passes a dirty value and the
 * one that passes a constant. A cross-function analysis that reads the
 * callee's parameters then joins the values of all those callers onto
 * that one definition, and the defect of the dirty caller is reported
 * against the override the program never runs. The Juliet "flow 82"
 * families (the data is passed to a virtual method called through a
 * pointer) are exactly this shape: the bad and the good override have
 * byte-identical bodies, and only the caller decides the verdict.</p>
 *
 * <p>This reader resolves the call the other way round: it asks the
 * allocation for the receiver's class and looks the definition of that
 * class up by its qualified name ({@code Class::method}). A receiver
 * whose class is not known - it came in as a parameter, or the program
 * does not name it - selects nothing, and the caller keeps whatever
 * answer it had.</p>
 *
 * <p>The shape "a call through a member" is read by
 * {@link MemberCalls}, and the shape "which instruction produced this
 * variable" by {@link ParamReads#producerMap(TacFunction)}; this class
 * only adds the question "which definition does that call reach".</p>
 */
public final class MemberDispatch {

    private MemberDispatch() { }

    /**
     * The definitions of the program, by their class-qualified name.
     *
     * <p>The key of a member is {@code Class::method}; the key of a
     * namespace-scoped function is {@code namespace::function}.  Both are
     * indexed - the lookup below asks for {@code Class::method}, and the
     * namespace entries simply never match.</p>
     *
     * <p><b>R405: the key is the class-qualified name, not the qualified
     * name.</b>  A method defined inside its class body has a qualified
     * name of just the leaf name - the class is in
     * {@link TacFunction#enclosingClass()} - while a method defined out
     * of line carries the class in the qualified name itself.  Keyed by
     * the qualified name, the index held the leaf name for one shape and
     * {@code Class::method} for the other, so the lookup met the key of
     * one shape and missed the other: the class-qualified lookup found
     * nothing for every method defined inside its class body, and the
     * program knew no class at all when that was the only shape it
     * had.  {@link TacFunction#classQualifiedName()} is the one spelling
     * both shapes agree on.</p>
     *
     * @param functions the definitions of the program
     * @return the index, by class-qualified name; the first definition of
     *         a name wins
     */
    public static Map<String, TacFunction> indexByQualifiedName(
            Iterable<TacFunction> functions) {
        Map<String, TacFunction> out = new LinkedHashMap<>();
        if (functions == null) return out;
        for (TacFunction fn : functions) {
            if (fn == null) continue;
            String qn = fn.classQualifiedName();
            if (qn == null || qn.isEmpty()) continue;
            out.putIfAbsent(qn, fn);
        }
        return out;
    }

    /**
     * The owners of the definitions - the class each method belongs to.
     *
     * <p>A namespace-scoped function contributes its namespace, which
     * is not a class. The set is only used to tell a constructor call
     * from an ordinary one, and a name that is not a class never
     * selects a definition, so the extra entries are harmless.</p>
     *
     * <p><b>R405:</b> the set is read out of the index above, so it is
     * only as good as the index's keys.  Keyed by the qualified name,
     * a program whose methods are all defined inside their class body
     * had NO class names at all - and a class name is what tells a
     * constructor call from an ordinary one, so the whole
     * "the receiver is an object of that class" question was asked
     * about a program that had no classes.</p>
     *
     * @param byQualifiedName the index of the definitions
     * @return the owner names
     */
    public static Set<String> ownerNames(Map<String, TacFunction> byQualifiedName) {
        Set<String> out = new LinkedHashSet<>();
        if (byQualifiedName == null) return out;
        for (String qn : byQualifiedName.keySet()) {
            int colon = qn.lastIndexOf("::");
            if (colon <= 0) continue;
            out.add(qn.substring(0, colon));
        }
        return out;
    }

    /**
     * The definitions the member call can reach.
     *
     * @param caller           the function that makes the call
     * @param call             the call
     * @param byQualifiedName  the index of the definitions
     * @param isClassName      tells whether a name is a class of the
     *                         program
     * @return the definitions, in the order the receiver's classes were
     *         found; empty when the receiver's class is not known
     */
    public static List<TacFunction> definitionsOf(TacFunction caller,
                                                   TacInstruction.Call call,
                                                   Map<String, TacFunction> byQualifiedName,
                                                   Predicate<String> isClassName) {
        return definitionsOf(caller, call, byQualifiedName, isClassName, null);
    }

    /**
     * The definitions the member call can reach, with the class
     * hierarchy.
     *
     * @param caller           the function that makes the call
     * @param call             the call
     * @param byQualifiedName  the index of the definitions
     * @param isClassName      tells whether a name is a class of the
     *                         program
     * @param hierarchy        the class hierarchy, or null when the
     *                         caller has none
     * @return the definitions, in the order the receiver's classes were
     *         found; empty when the receiver's class is not known
     */
    public static List<TacFunction> definitionsOf(TacFunction caller,
                                                   TacInstruction.Call call,
                                                   Map<String, TacFunction> byQualifiedName,
                                                   Predicate<String> isClassName,
                                                   ClassHierarchyIndex hierarchy) {
        if (caller == null || call == null) return List.of();
        MemberCalls.MemberCall member =
                MemberCalls.of(call, ParamReads.producerMap(caller));
        if (member == null) return List.of();
        return definitionsOf(caller, member.aggregate(), member.memberName(),
                byQualifiedName, isClassName, hierarchy);
    }

    /**
     * The definitions of {@code memberName} the receiver's class selects.
     *
     * <p>The receiver may hold an object of several classes - it was
     * assigned in two branches - and the call then reaches the
     * definition each of those classes owns. A class that does not
     * define the method contributes nothing: it inherits it, and the
     * definition it inherits from is the one the owning class
     * contributes.</p>
     *
     * @param caller           the function that makes the call
     * @param receiver         the object the call is made on
     * @param memberName       the name of the member
     * @param byQualifiedName  the index of the definitions
     * @param isClassName      tells whether a name is a class of the
     *                         program
     * @return the definitions; empty when the receiver's class is not
     *         known
     */
    public static List<TacFunction> definitionsOf(TacFunction caller,
                                                   TacOperand receiver,
                                                   String memberName,
                                                   Map<String, TacFunction> byQualifiedName,
                                                   Predicate<String> isClassName) {
        return definitionsOf(caller, receiver, memberName, byQualifiedName,
                isClassName, null);
    }

    /**
     * The definitions of {@code memberName} the receiver's class
     * selects, with the class hierarchy.
     *
     * <p><b>R406: a class that INHERITS the method reaches the
     * definition it inherits.</b>  The lookup asks the receiver's own
     * class for {@code Class::method}; a class that does not define the
     * method has none, and the call fell back to the name-keyed
     * summary - which belongs to whichever definition of that name the
     * program registered last.  The definition the call really runs is
     * the one the receiver's class inherits, so the lookup walks up the
     * class hierarchy and stops at the first class that defines the
     * method: the most derived one, which is what virtual dispatch
     * runs.</p>
     *
     * @param caller           the function that makes the call
     * @param receiver         the object the call is made on
     * @param memberName       the name of the member
     * @param byQualifiedName  the index of the definitions
     * @param isClassName      tells whether a name is a class of the
     *                         program
     * @param hierarchy        the class hierarchy, or null when the
     *                         caller has none - then an inherited
     *                         method is not found, and the caller keeps
     *                         the answer it had
     * @return the definitions; empty when the receiver's class is not
     *         known
     */
    public static List<TacFunction> definitionsOf(TacFunction caller,
                                                   TacOperand receiver,
                                                   String memberName,
                                                   Map<String, TacFunction> byQualifiedName,
                                                   Predicate<String> isClassName,
                                                   ClassHierarchyIndex hierarchy) {
        List<TacFunction> out = new ArrayList<>();
        if (caller == null || memberName == null || byQualifiedName == null) {
            return out;
        }
        if (!(receiver instanceof TacOperand.TacVar)) return out;
        // The callee operand may carry a leading underscore (the
        // `#define _recv recv` convention); the definition's name does
        // not.
        String name = memberName.startsWith("_")
                ? memberName.substring(1) : memberName;
        for (String cls : ReceiverAllocation.allocatedClasses(
                caller, receiver, isClassName)) {
            TacFunction def = definitionOf(cls, name, byQualifiedName, hierarchy);
            if (def != null && !out.contains(def)) out.add(def);
        }
        return out;
    }

    /**
     * R406: the definition of {@code name} the class {@code cls}
     * reaches.
     *
     * <p>The class's own definition wins; if it has none, the class
     * INHERITS the method, and the definition it inherits is the one
     * the call reaches.  The walk stops at the first class that defines
     * the method - the most derived one, which is what virtual dispatch
     * runs - and gives up when the hierarchy runs out.</p>
     *
     * @param cls              the class of the receiver
     * @param name             the name of the member
     * @param byQualifiedName  the index of the definitions
     * @param hierarchy        the class hierarchy, or null
     * @return the definition, or null when nothing defines it
     */
    private static TacFunction definitionOf(String cls, String name,
                                            Map<String, TacFunction> byQualifiedName,
                                            ClassHierarchyIndex hierarchy) {
        TacFunction def = byQualifiedName.get(cls + "::" + name);
        if (def != null) return def;
        if (hierarchy == null) return null;
        String parent = hierarchy.parentOf(cls);
        int guard = 0;
        while (parent != null && !parent.isEmpty() && guard++ < 64) {
            def = byQualifiedName.get(parent + "::" + name);
            if (def != null) return def;
            parent = hierarchy.parentOf(parent);
        }
        return null;
    }
}
