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

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.TUCatalogEntry;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R261: the class hierarchy of the whole program, merged across every
 * translation unit in the store.
 *
 * <p>The TAC already records two halves of what a class-hierarchy
 * dispatch needs, but nothing read both:</p>
 * <ul>
 *   <li>{@link TacProgram#classToParent()} &mdash; the {@code child
 *       is-a parent} edge of one translation unit, and</li>
 *   <li>{@link io.github.maijunsec.fathom.tac.ir.TacFunction#enclosingClass()} &mdash;
 *       the class a function is defined in.</li>
 * </ul>
 *
 * <p>Both live per TU, so a program whose base class is declared in
 * one file and whose override is declared in another has no single
 * place that holds the chain. This index merges the per-TU maps into
 * one {@code child -> parent} map and answers the question a
 * class-hierarchy dispatch asks: <em>given a static type, which
 * classes can be the dynamic type?</em></p>
 *
 * <p>The merge is a union, not an overwrite: two TUs that declare the
 * same {@code child -> parent} edge agree, and two that declare
 * different parents for the same child (which C++ does not allow, but
 * a merged TU set can produce when the same header is parsed twice
 * under different names) keep the first one seen. The index is
 * immutable after construction and safe to share.</p>
 */
public final class ClassHierarchyIndex {

    /** child class name -> parent class name. */
    private final Map<String, String> parentOf;

    /** parent class name -> direct children. */
    private final Map<String, Set<String>> childrenOf;

    /** Memoised transitive-closure results. */
    private final Map<String, Set<String>> descendantsCache = new LinkedHashMap<>();

    private ClassHierarchyIndex(Map<String, String> parentOf) {
        this.parentOf = Collections.unmodifiableMap(parentOf);
        Map<String, Set<String>> children = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : parentOf.entrySet()) {
            children.computeIfAbsent(e.getValue(), k -> new LinkedHashSet<>())
                    .add(e.getKey());
        }
        for (Map.Entry<String, Set<String>> e : children.entrySet()) {
            e.setValue(Collections.unmodifiableSet(e.getValue()));
        }
        this.childrenOf = Collections.unmodifiableMap(children);
    }

    /**
     * Build the index from every TU registered in {@code store}.
     *
     * <p>A TU whose program is unavailable (a disk-backed store that
     * did not keep the parsed tree) contributes nothing; the index
     * then simply knows less, which makes a dispatch more conservative
     * rather than wrong.</p>
     */
    public static ClassHierarchyIndex of(GlobalTACStore store) {
        List<TacProgram> programs = new ArrayList<>();
        if (store != null) {
            for (TUCatalogEntry tu : store.allTUs()) {
                if (tu == null) continue;
                TacProgram program = tu.program();
                if (program != null) programs.add(program);
            }
        }
        return ofPrograms(programs);
    }

    /**
     * R406: build the index from a list of programs.
     *
     * <p>The same merge as {@link #of(GlobalTACStore)}, for the callers
     * that hold the PROGRAMS rather than the store - the cross-function
     * propagation reads a list of translation units, not a catalog.
     * One reader of {@link TacProgram#classToParent()}, so the two
     * callers cannot drift apart.</p>
     *
     * @param programs the programs of the program
     * @return the index
     */
    public static ClassHierarchyIndex ofPrograms(List<TacProgram> programs) {
        Map<String, String> parent = new LinkedHashMap<>();
        if (programs != null) {
            for (TacProgram program : programs) {
                if (program == null) continue;
                for (Map.Entry<String, String> e
                        : program.classToParent().entrySet()) {
                    parent.putIfAbsent(e.getKey(), e.getValue());
                }
            }
        }
        return new ClassHierarchyIndex(parent);
    }

    /** Build the index from an explicit edge map (child -> parent). */
    public static ClassHierarchyIndex ofEdges(Map<String, String> edges) {
        Map<String, String> parent = new LinkedHashMap<>();
        if (edges != null) {
            for (Map.Entry<String, String> e : edges.entrySet()) {
                if (e.getKey() == null || e.getKey().isEmpty()) continue;
                if (e.getValue() == null || e.getValue().isEmpty()) continue;
                parent.putIfAbsent(e.getKey(), e.getValue());
            }
        }
        return new ClassHierarchyIndex(parent);
    }

    /** The direct parent of {@code className}, or null. */
    public String parentOf(String className) {
        return className == null ? null : parentOf.get(className);
    }

    /** The direct children of {@code className}. */
    public Set<String> childrenOf(String className) {
        if (className == null) return Set.of();
        Set<String> c = childrenOf.get(className);
        return c == null ? Set.of() : c;
    }

    /**
     * Every class that can be the dynamic type of an object whose
     * static type is {@code className}: the class itself plus every
     * class that reaches it by one or more {@code is-a} edges.
     *
     * <p>The class itself is always in the result, even when the
     * hierarchy knows nothing about it: a dispatch on a class with no
     * subclasses can still reach the class's own definition, and
     * nothing else. A caller that wants to know whether the hierarchy
     * knows the class at all asks {@link #parentOf} instead.</p>
     */
    public Set<String> descendantsOf(String className) {
        if (className == null || className.isEmpty()) return Set.of();
        Set<String> cached = descendantsCache.get(className);
        if (cached != null) return cached;
        Set<String> out = new LinkedHashSet<>();
        Deque<String> frontier = new ArrayDeque<>();
        out.add(className);
        frontier.add(className);
        while (!frontier.isEmpty()) {
            String cur = frontier.poll();
            for (String child : childrenOf(cur)) {
                if (out.add(child)) frontier.add(child);
            }
        }
        Set<String> frozen = Collections.unmodifiableSet(out);
        descendantsCache.put(className, frozen);
        return frozen;
    }

    /**
     * Whether {@code child} is {@code ancestor} or descends from it.
     * A class is considered a subclass of itself, which is what a
     * dispatch needs: the static type's own definition is a candidate
     * too.
     */
    public boolean isSubclassOf(String child, String ancestor) {
        if (child == null || ancestor == null) return false;
        return descendantsOf(ancestor).contains(child);
    }

    /**
     * Whether the hierarchy knows this name as a class.
     *
     * <p>A class takes part in the hierarchy either as a child (it
     * derives from something) or as a parent (something derives from
     * it). A name that appears in neither is not a class here, which
     * is how a namespace-qualified free function is told apart from a
     * member function.</p>
     */
    public boolean knowsClass(String className) {
        if (className == null || className.isEmpty()) return false;
        return parentOf.containsKey(className) || childrenOf.containsKey(className);
    }

    /** How many classes the index knows about (children plus roots). */
    public int classCount() {
        Set<String> all = new LinkedHashSet<>(parentOf.keySet());
        all.addAll(parentOf.values());
        return all.size();
    }

    /** How many {@code is-a} edges the index holds. */
    public int edgeCount() {
        return parentOf.size();
    }

    @Override
    public String toString() {
        return "ClassHierarchyIndex{classes=" + classCount()
                + ", edges=" + edgeCount() + "}";
    }
}
