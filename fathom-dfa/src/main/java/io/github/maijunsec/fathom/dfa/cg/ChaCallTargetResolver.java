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

import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * R261: class-hierarchy dispatch.
 *
 * <p>A call to a member function has one name and possibly several
 * definitions: the one in the static type of the receiver, and the
 * override in whatever the dynamic type turns out to be. The
 * class-hierarchy answer to "which definitions can run here" is: the
 * definition of the static type and the definitions of every class
 * that descends from it.</p>
 *
 * <p>Both halves of that answer exist in the program already. The
 * hierarchy is {@link ClassHierarchyIndex}; the definitions are the
 * functions the store knows, each carrying the class it is defined in
 * ({@link TacFunction#enclosingClass()}). What the resolver adds is
 * the join: the static type of the receiver at the call site, taken
 * from the call's own receiver operand.</p>
 *
 * <h2>When the resolver widens nothing</h2>
 *
 * <p>Without a static receiver type there is nothing to narrow the
 * candidates with, and widening to "every class in the program that
 * has a method with this name" would turn an ordinary call into a
 * multi-way dispatch on a name that may have nothing to do with
 * polymorphism. The resolver therefore widens only when it can read
 * the static type, and otherwise returns the single selected callee.
 * That is a deliberate loss of coverage in exchange for not inventing
 * call edges; the TAC side has to carry the receiver for the rest.</p>
 */
public final class ChaCallTargetResolver implements CallTargetResolver {

    /** One member function: the definition and the class it lives in. */
    public record MemberMethod(GlobalFunctionId id, String name, String enclosingClass) {
        public MemberMethod {
            java.util.Objects.requireNonNull(id, "id");
            java.util.Objects.requireNonNull(name, "name");
            java.util.Objects.requireNonNull(enclosingClass, "enclosingClass");
        }
    }

    private final ClassHierarchyIndex hierarchy;
    private final Map<String, List<MemberMethod>> membersByName;

    public ChaCallTargetResolver(ClassHierarchyIndex hierarchy,
                                 Map<String, List<MemberMethod>> membersByName) {
        this.hierarchy = java.util.Objects.requireNonNull(hierarchy, "hierarchy");
        this.membersByName = java.util.Objects.requireNonNull(membersByName, "membersByName");
    }

    /**
     * Index every member function in the store by its name.
     *
     * <p>Only functions that declare an enclosing class take part: a
     * free function of the same name is not a candidate for a member
     * call, and a virtual call never reaches one.</p>
     *
     * <p>Without a hierarchy, a function counts as a member only when
     * the translator recorded the class it lives in. With one, a
     * function whose class was not recorded is still a member when its
     * qualified name names a class the hierarchy knows: an
     * out-of-line definition such as {@code C::m} carries the class in
     * its qualified name even when the enclosing-class field was left
     * empty.</p>
     */
    public static Map<String, List<MemberMethod>> indexMembers(GlobalTACStore store) {
        return indexMembers(store, null);
    }

    /** Index the member functions, using the hierarchy to tell a class
     *  from a namespace when the enclosing class was not recorded. */
    public static Map<String, List<MemberMethod>> indexMembers(
            GlobalTACStore store, ClassHierarchyIndex hierarchy) {
        Map<String, List<MemberMethod>> out = new LinkedHashMap<>();
        if (store == null) return out;
        for (GlobalFunctionId fid : store.allFunctionIds()) {
            TacFunction fn = store.function(fid).orElse(null);
            if (fn == null) continue;
            String cls = fn.enclosingClass();
            if (cls == null || cls.isEmpty()) {
                cls = classOfQualifiedName(fn.qualifiedName(), hierarchy);
            }
            if (cls == null || cls.isEmpty()) continue;
            String name = fn.name();
            if (name == null || name.isEmpty()) continue;
            out.computeIfAbsent(name, k -> new ArrayList<>())
                    .add(new MemberMethod(fid, name, cls));
        }
        return out;
    }

    /**
     * The class a qualified name names, or null when it does not name
     * one.
     *
     * <p>A qualified name of a member function is {@code Class::m};
     * the prefix is the class. A qualified name of a free function in
     * a namespace is {@code ns::f}, and the prefix is the namespace.
     * The two are told apart by the hierarchy: only a class takes part
     * in it.</p>
     */
    public static String classOfQualifiedName(String qualifiedName,
                                              ClassHierarchyIndex hierarchy) {
        if (qualifiedName == null) return null;
        int lastColon = qualifiedName.lastIndexOf("::");
        if (lastColon <= 0 || lastColon + 2 >= qualifiedName.length()) return null;
        String prefix = qualifiedName.substring(0, lastColon);
        if (hierarchy == null) return null;
        return hierarchy.knowsClass(prefix) ? prefix : null;
    }

    /** The hierarchy this resolver dispatches on. */
    public ClassHierarchyIndex hierarchy() {
        return hierarchy;
    }

    @Override
    public Resolution resolve(Request request) {
        GlobalFunctionId selected = request.selectedCallee();
        List<MemberMethod> members = membersByName.get(request.calleeName());
        if (members == null || members.isEmpty()) {
            // Nothing in the program defines this name as a member.
            return Resolution.single(selected);
        }
        String staticType = staticReceiverClass(request.callInstruction());
        if (staticType == null) {
            // Without the static type there is nothing to narrow the
            // candidates with, and widening to "every class that has
            // a method with this name" would turn an ordinary call
            // into a multi-way dispatch on a name that may have
            // nothing to do with polymorphism.
            return Resolution.single(selected);
        }
        Set<String> allowed = hierarchy.descendantsOf(staticType);
        if (allowed.isEmpty()) {
            return Resolution.single(selected);
        }
        // The definition in the static type itself is the most
        // precise answer: it is what the call reaches when the
        // dynamic type is the static type.
        GlobalFunctionId staticDefinition = null;
        List<GlobalFunctionId> out = new ArrayList<>();
        Set<GlobalFunctionId> seen = new LinkedHashSet<>();
        for (MemberMethod m : members) {
            if (!allowed.contains(m.enclosingClass())) continue;
            if (m.enclosingClass().equals(staticType) && staticDefinition == null) {
                staticDefinition = m.id();
            }
            if (seen.add(m.id())) out.add(m.id());
        }
        if (out.isEmpty()) {
            return Resolution.single(selected);
        }
        // The selected callee comes first when it is one of the
        // candidates: a consumer that wants a single target must
        // keep getting the one the builder already picked.
        GlobalFunctionId chosen = seen.contains(selected)
                ? selected
                : (staticDefinition != null ? staticDefinition : selected);
        if (!seen.contains(chosen)) {
            // The builder's own name lookup could not see past the
            // leaf name, so the call pointed at a phantom and the
            // static type's own definition is not in the program
            // either. Keep the builder's answer in the set; it is
            // still what the edge points at.
            out.add(0, chosen);
            seen.add(chosen);
        } else {
            out.remove(chosen);
            out.add(0, chosen);
        }
        return new Resolution(chosen, out);
    }

    /**
     * The static type of the receiver of {@code ins}, or null when
     * the instruction does not carry one.
     *
     * <p>The receiver operand of a member call is the object the call
     * is made on; its type is the static type the source wrote, which
     * is exactly what a class-hierarchy dispatch needs.</p>
     */
    public static String staticReceiverClass(TacInstruction ins) {
        if (!(ins instanceof TacInstruction.Call call)) return null;
        TacOperand receiver = call.receiver();
        if (receiver == null) return null;
        return classNameOf(receiver.type());
    }

    /**
     * The name of the class a type refers to, or null when the type
     * does not name one.
     *
     * <p>Pointers and references are followed to what they point at;
     * qualifiers are dropped. A class reaches this method as a
     * record type carrying the class name.</p>
     */
    public static String classNameOf(TacType type) {
        TacType cur = type;
        while (cur != null) {
            if (cur instanceof TacType.Pointer p) { cur = p.pointee(); continue; }
            if (cur instanceof TacType.Reference r) { cur = r.referent(); continue; }
            if (cur instanceof TacType.Qualified q) { cur = q.inner(); continue; }
            break;
        }
        if (cur instanceof TacType.Struct s) return s.name();
        if (cur instanceof TacType.Union u) return u.name();
        return null;
    }
}
