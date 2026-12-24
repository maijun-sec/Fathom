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
package io.github.maijunsec.fathom.tac.ir;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A function lowered to TAC. Holds the function's name, parameter list, and a
 * list of {@link TacBasicBlock}s that form its CFG.
 *
 * <h2>Function naming (R89)</h2>
 *
 * <p>Three names are tracked:</p>
 * <ul>
 *   <li><b>{@link #name()}</b> — the bare leaf name (e.g. {@code bad},
 *       {@code goodG2B}). This is what source-level identifiers print
 *       as, and is preserved for compatibility with R86 analysis
 *       code (e.g. {@code SuppressionRule} pattern matching, test
 *       runners that key off the leaf).</li>
 *   <li><b>{@link #qualifiedName()}</b> — the C++ namespace-qualified
 *       name (e.g. {@code CWE23_Relative_Path_Traversal__char_connect_socket_ifstream_01::bad}),
 *       computed at translation time by walking the namespace stack
 *       maintained in {@link TacBuilderContext}. Two functions with
 *       the same leaf name but different C++ namespaces (the
 *       Juliet {@code s01} bucket has
 *       {@code ..._fopen_01::bad} and
 *       {@code ..._ifstream_01::bad} side by side) get distinct
 *       {@code qualifiedName}s, so cross-TU call-graph resolution
 *       and {@link io.github.maijunsec.fathom.dfa.store.GlobalFunctionId} can
 *       disambiguate them without filename-path heuristics.</li>
 *   <li><b>{@link #mangledName()}</b> — R89-4: the C++ name-mangled
 *       identity that disambiguates overloaded functions. The
 *       format is {@code qualifiedName(type1,type2,...)}, e.g.
 *       {@code ns::foo(int*, char*)} vs {@code ns::foo(double, char*)}.
 *       Two functions with the same qualified name but different
 *       parameter type lists get distinct {@code mangledName}s.
 *       This is the canonical identity for cross-TU call
 *       resolution: a call site {@code foo(somePtr, c)} resolves
 *       to the {@code foo(int*, char*)} overload, not the
 *       {@code foo(double, char*)} overload, based on the
 *       argument types. The format follows C++ overloading
 *       semantics: only parameter types participate, not the
 *       return type (mirroring the C++ standard's overload
 *       resolution rule and the Itanium C++ ABI's
 *       {@code <bare-function-type>} mangling component).</li>
 * </ul>
 *
 * <p>The default value of {@code qualifiedName} equals
 * {@code name} for the C-only path (no namespace tracking).
 * Adding the field is a backward-compatible serialisation change
 * because {@link java.io.Serializable} lets us add non-required
 * fields with a {@code @SuppressWarnings("unchecked")} cast on
 * the {@code readObject} path.</p>
 *
 * <p>The serialVersionUID is pinned (see below) so that adding a
 * field stays backward compatible on disk too: without a pinned
 * value Java re-derives the UID from the class shape, so the first
 * field added to this class makes every cache artifact written by
 * an earlier build unreadable.</p>
 */
public final class TacFunction implements Serializable {

    /**
     * Pinned to the value Java derives for the current class shape,
     * so existing caches keep loading and later field additions do
     * not invalidate them.
     */
    private static final long serialVersionUID = 429750713101847816L;

    public static final String ENTRY_LABEL = "entry";
    public static final String EXIT_LABEL  = "exit";

    private final String name;
    /**
     * R89: C++ namespace-qualified leaf name, used as the canonical
     * identity for cross-TU call-graph resolution. Defaults to
     * {@code name} when the source has no C++ namespace context
     * (C, C-with-extern-C, or top-level C++).
     */
    private final String qualifiedName;
    /**
     * R89-4: C++-style mangled name including parameter types, used
     * for overloaded function disambiguation. The format is
     * {@code qualifiedName(type1,type2,...)}, omitting the
     * parameter list when the function has no parameters.
     * Computed once at construction time and cached.
     */
    private final String mangledName;
    private final TacType returnType;
    private final List<TacOperand.TacVar> parameters;
    /**
     * R237: the parameter that carries the receiver of a C++ member
     * function - the {@code this} of the object the method is called on.
     *
     * <p>It is deliberately <em>not</em> one of {@link #parameters()}: the
     * arguments are bound to the parameters by position, and the sink
     * families recognise their arguments by position, so the receiver
     * cannot take a slot of its own there.  It is a channel of its own,
     * and {@code null} for an ordinary function.</p>
     */
    private TacOperand.TacVar receiverParameter;
    private final Map<String, TacBasicBlock> blocks;
    /**
     * R134: per-TacVar enum-name tag for this function. Populated
     * by {@code DeclarationTranslator} (and {@code
     * ExpressionTranslator} for enum-constant references) and read
     * by the {@code MixedEnumsChecker} (R134) and
     * {@code BadEqChecker} (R135). Keyed by
     * {@link TacOperand.TacVar#toString()} (the
     * {@code name_version} form) rather than by record identity,
     * because the TAC builder creates multiple {@code TacVar}
     * record instances for the same SSA version (one per fresh
     * {@code currentVersion} call site) and structural record
     * equality gives us the right "same SSA name+version"
     * semantics without requiring identity preservation across
     * the builder's internal rewriting. Default empty; tagged
     * vars are inserted via
     * {@link #recordEnumTag(TacOperand.TacVar, String)}.
     */
    private final Map<String, String> enumTags = new java.util.HashMap<>();

    /**
     * R296: the variables of this function that denote a <b>file-scope</b>
     * object, and the file-scope variable each of them denotes.
     *
     * <p>Before R296 the IR said nothing about <em>where</em> a variable
     * lives.  A use of a file-scope variable and a local of the same name
     * were the same SSA name ({@code data_0}), and only the name told
     * them apart - and a name is not an object: two functions' locals
     * that share a name are two objects, and a local that shadows a
     * file-scope variable is a third.  An analysis that had to reason
     * about a variable that outlives its function therefore had nothing
     * to hold on to.</p>
     *
     * <p>The key is {@link TacOperand.TacVar#toString()} (the
     * {@code name_version} form), the same convention the R134 enum-tag
     * table uses: the TAC builder creates several {@code TacVar} record
     * instances for one SSA version, and structural equality is what
     * makes them look up the same entry.  The value is the source name
     * of the file-scope variable the variable denotes.</p>
     *
     * <p>A variable the function declares itself is never in this table:
     * a local shadows a file-scope variable of the same name, and the
     * two are different objects.</p>
     */
    private final Map<String, String> globalRefs = new LinkedHashMap<>();

    /**
     * R132: per-loop structural side-table keyed by the loop's
     * header label. Populated by
     * {@code StatementTranslator.translateFor} /
     * {@code translateWhile} / {@code translateDo} when the
     * loop is lowered. The value is a {@link LoopInfo} that
     * captures the four structural labels (header / body /
     * step / exit) and, for canonical {@code for (T i = init;
     * i OP bound; i += step)} shapes, the induction-variable
     * triple. Downstream consumers (loop-bound analysers,
     * TaintedScalarChecker refinements) consult this map when
     * they need to ask "what's the induction variable's range
     * at the top of this loop's body?" without re-walking the
     * CFG. The map is unmodifiable; use
     * {@link #recordLoop(LoopInfo)} to insert.
     */
    private final Map<String, LoopInfo> loopInfos = new java.util.LinkedHashMap<>();
    /**
     * R450 (2026-08-10): C++ class field key for this
     * function's first ctor Assign target. The value is the
     * unqualified leaf name of the ctor's first field-like
     * Assign target (e.g. {@code "data"} for
     * {@code data_0 = dataCopy_0}). {@code null} for non-ctor
     * functions, ctors whose first statement is not a
     * field-like Assign, or ctors where the source file does
     * not lower the constructor's {@code this->field = param}
     * line as a plain Assign. Set by
     * {@code DeclarationTranslator.translateFunction} right
     * after the ctor body is translated. Consumed by the
     * R450 destructor-arg rewrite (which needs to know what
     * name to use for the synthetic class-field TacVar) and
     * by the R450 cross-function taint pre-scan in
     * {@code TaintChecker}.
     */
    private String ctorFirstAssignField;
    /**
     * R450 (2026-08-10): per-var class-field key map. Keyed
     * by {@link TacOperand.TacVar#toString()} (the
     * {@code name_version} form, matching the R134 enumTags
     * convention) so two record instances of the same SSA
     * version look up the same entry. The value is the
     * canonical class-field key of the form
     * {@code "ClassName.fieldName"} (e.g.
     * {@code "CWE78_..._84_bad.data"} for a ctor's first
     * Assign target) or {@code null} when no key has been
     * recorded for that var. Populated for the ctor's first
     * Assign target (so the cross-function taint pre-scan
     * recognises it as the ctor's field) and for the
     * dtor's sink-arg rewrite target (so the dtor's sink is
     * recognised as reading the ctor's field). Two vars in
     * different functions that share the same class-field
     * key are the "same logical field" for taint purposes;
     * the R450 TaintChecker pre-scan propagates taint
     * across them.
     */
    private final Map<String, String> classFieldKeys = new java.util.HashMap<>();

    /**
     * R150: the C++ class that lexically encloses this
     * function definition, recorded by the
     * {@code DeclarationTranslator} when the function body
     * finishes lowering. The value is the short (unqualified)
     * class name (e.g. {@code "CWE78_..._w32_spawnlp_81_bad"})
     * or {@code null} for C functions, C++ free functions
     * (no enclosing class), or class-static member functions
     * whose class was not yet resolvable. Used by the
     * R150-increment implementor wire (R151+) to walk the
     * class hierarchy and resolve virtual-dispatch call
     * targets in cross-file C++ test cases like Juliet's
     * {@code ..._81a.cpp} / {@code ..._81_bad.cpp} split-flow
     * pattern. Side-table (R107/R132/R147) pattern: the
     * field lives on the function object directly because
     * the enclosing class is per-function and never changes
     * after translation finishes.
     */
    private String enclosingClass;

    public TacFunction(String name, TacType returnType, List<TacOperand.TacVar> parameters) {
        this(name, name, returnType, parameters);
    }

    public TacFunction(String name, String qualifiedName,
                        TacType returnType, List<TacOperand.TacVar> parameters) {
        this.name = name;
        String qn = qualifiedName == null || qualifiedName.isEmpty()
                ? name : qualifiedName;
        this.qualifiedName = qn;
        this.returnType = returnType;
        this.parameters = List.copyOf(parameters);
        this.blocks = new LinkedHashMap<>();
        // R89-4: compute the mangled name eagerly. The format
        // is "qualifiedName(type1,type2,...)" where each
        // type is the TacType.toString() form. C-style
        // functions (no parameter info beyond the leaf) get
        // "qualifiedName()" with empty parens. The return
        // type is intentionally excluded — C++ overloading
        // uses parameter types only, and the Itanium ABI
        // mangles the same way.
        this.mangledName = computeMangledName(qn, this.parameters);
    }

    /**
     * R89-4: compute the C++-style mangled name from a
     * qualified name and parameter list. Public so unit
     * tests in other packages can pin the format and
     * call-graph consumers can pre-compute the value
     * without constructing a {@link TacFunction}.
     */
    public static String computeMangledName(String qualifiedName,
                                            List<TacOperand.TacVar> parameters) {
        StringBuilder sb = new StringBuilder(qualifiedName);
        sb.append('(');
        for (int i = 0; i < parameters.size(); i++) {
            if (i > 0) sb.append(", ");
            TacOperand.TacVar p = parameters.get(i);
            TacType t = p.type();
            sb.append(t == null ? "void" : t.toString());
        }
        sb.append(')');
        return sb.toString();
    }

    /**
     * R89-5: compute the C++-style mangled name from a
     * bare function name and the list of argument types
     * at the call site. The TAC IR carries the callee
     * name as a bare string (e.g. {@code "foo"}); the
     * call instruction carries the argument operands,
     * each of which has a {@link TacType}. Combining
     * them gives the same canonical key
     * ({@code "foo(int, char*)"}) that the
     * {@link #mangledName()} accessor produces for a
     * matching definition, so a cross-TU call site can
     * look up the right overload by mangled name.
     *
     * <p>The bare name form is what call sites see — the
     * IR does not carry the qualified namespace at the
     * call site. The cross-TU call-graph builder builds
     * a secondary index keyed by this bare-name mangled
     * form, so the lookup matches even when the caller
     * and callee live in different TUs (and therefore
     * different C++ namespaces). The namespace is
     * disambiguated by the {@link io.github.maijunsec.fathom.dfa.store
     * .GlobalFunctionId}'s {@code file:sourceFile}
     * prefix, not by the mangled-name key.</p>
     *
     * <p>Arguments whose type is {@code null} (e.g. a
     * {@link TacOperand.TacConst} for a literal with no
     * declared type) are rendered as {@code "?"} to
     * signal "unknown type at this call site" — they
     * won't match a fully-typed definition but won't
     * crash the lookup either.</p>
     */
    public static String computeMangledNameForCall(String bareName,
                                                   List<TacType> argTypes) {
        StringBuilder sb = new StringBuilder(bareName);
        sb.append('(');
        for (int i = 0; i < argTypes.size(); i++) {
            if (i > 0) sb.append(", ");
            TacType t = argTypes.get(i);
            sb.append(t == null ? "?" : t.toString());
        }
        sb.append(')');
        return sb.toString();
    }

    public String name() { return name; }
    /**
     * R89: returns the C++ namespace-qualified function name, e.g.
     * {@code CWE23_..._ifstream_01::bad}. Two functions with the
     * same leaf name but different C++ namespaces get distinct
     * {@code qualifiedName}s.
     */
    public String qualifiedName() { return qualifiedName; }
    /**
     * R89-4: returns the C++-style mangled name including parameter
     * types, e.g. {@code ns::foo(int*, char*)}. Two functions with
     * the same qualified name but different parameter type lists
     * get distinct {@code mangledName}s. The canonical cross-TU
     * call-graph identity is the {@code mangledName}, not the
     * {@code qualifiedName}.
     */
    public String mangledName() { return mangledName; }
    public TacType returnType() { return returnType; }
    public List<TacOperand.TacVar> parameters() {
        return Collections.unmodifiableList(parameters);
    }

    /**
     * R237: the parameter that carries the receiver of a member function,
     * or {@code null} for an ordinary function.
     */
    public TacOperand.TacVar receiverParameter() {
        return receiverParameter;
    }

    /** R237: record the parameter that carries the receiver. */
    public void setReceiverParameter(TacOperand.TacVar v) {
        this.receiverParameter = v;
    }

    public void addBlock(TacBasicBlock block) { blocks.put(block.label(), block); }

    public TacBasicBlock block(String label) { return blocks.get(label); }
    public boolean hasBlock(String label) { return blocks.containsKey(label); }

    /**
     * R150: record the C++ class that lexically encloses
     * this function. Idempotent: a second call overwrites
     * the prior value (the second call wins), matching the
     * R132 {@link #recordLoop(LoopInfo)} contract. The
     * {@code name} is the short (unqualified) class name;
     * pass {@code null} to clear (e.g. for a C function
     * that the translator initially mis-classified as
     * nested in a class).
     */
    public void setEnclosingClass(String name) {
        this.enclosingClass = (name == null || name.isEmpty()) ? null : name;
    }

    /**
     * R150: read the C++ class that lexically encloses this
     * function. Returns {@code null} for C functions, for
     * C++ free functions (no enclosing class), and for
     * functions whose enclosing class was not recorded
     * (e.g. {@link #setEnclosingClass(String)} was never
     * called). The R150-increment implementor walk uses
     * this as the seed for the class-hierarchy BFS that
     * resolves virtual-dispatch call targets.
     */
    public String enclosingClass() {
        return enclosingClass;
    }

    /**
     * R405: the name that says WHICH CLASS a definition belongs to.
     *
     * <p>Two shapes of a C++ method reach the IR, and they carry the
     * class in two different places:</p>
     * <ul>
     *   <li>a method defined <em>inside</em> its class body - the
     *       qualified name is the LEAF name only, and the class is in
     *       {@link #enclosingClass()};</li>
     *   <li>a method defined <em>out of line</em>
     *       ({@code void Foo::bar() {...}}) - the class is in the
     *       qualified name, and {@link #enclosingClass()} is
     *       {@code null} for a regular member function.</li>
     * </ul>
     *
     * <p>A lookup for a class member asks for {@code Class::method},
     * so it has to use ONE spelling - or it meets the key of one shape
     * and misses the other, and the lookup silently finds nothing.
     * This is that spelling: the enclosing class when there is one,
     * the qualified name otherwise.  A definition that belongs to no
     * class keeps its qualified name, so a namespace-scoped function
     * stays {@code ns::function}.</p>
     *
     * @return the class-qualified name of this definition
     */
    public String classQualifiedName() {
        String cls = enclosingClass();
        if (cls != null && !cls.isEmpty()) {
            return cls + "::" + name();
        }
        String qn = qualifiedName();
        return (qn == null || qn.isEmpty()) ? name() : qn;
    }

    /**
     * R450 (2026-08-10): record the leaf name of the ctor's
     * first field-like Assign target. Idempotent — the second
     * call overwrites (matches the R132 recordLoop contract).
     * Pass {@code null} to clear (e.g. for a ctor whose first
     * statement is not a field-like Assign, where the
     * R450 detection predicate in
     * {@code DeclarationTranslator} did not match).
     */
    public void setCtorFirstAssignField(String fieldName) {
        this.ctorFirstAssignField =
                (fieldName == null || fieldName.isEmpty()) ? null : fieldName;
    }

    /**
     * R450 (2026-08-10): read the ctor's first field-like
     * Assign target leaf name. Returns {@code null} for
     * non-ctor functions or ctors whose first statement is
     * not a field-like Assign. The R450 destructor-arg
     * rewrite uses this to choose the leaf name for the
     * synthetic class-field TacVar that replaces the
     * {@code COMMAND_ARG3_0} (or similar) macro-constant
     * arg in the dtor's sink call.
     */
    public String ctorFirstAssignField() {
        return ctorFirstAssignField;
    }

    /**
     * R450 (2026-08-10): record the class-field key
     * ({@code "ClassName.fieldName"} form) for a TacVar
     * in this function. Idempotent — the second call with
     * the same var overwrites (matches the R134
     * recordEnumTag contract). Pass {@code null} to clear.
     * Called from {@code DeclarationTranslator} for two
     * purposes: (a) the ctor's first Assign target — so
     * the cross-function taint pre-scan recognises the
     * target as a class field, and (b) the dtor's
     * sink-arg rewrite target — so the dtor's sink arg
     * reads from the same class field as the ctor's
     * first Assign target. Two vars in different functions
     * that share the same class-field key are the "same
     * logical field" for taint purposes.
     */
    public void recordClassFieldKey(TacOperand.TacVar var, String classFieldKey) {
        if (var == null) return;
        if (classFieldKey == null || classFieldKey.isEmpty()) {
            classFieldKeys.remove(var.toString());
        } else {
            classFieldKeys.put(var.toString(), classFieldKey);
        }
    }

    /**
     * R450 (2026-08-10): read the class-field key for a
     * TacVar. Returns {@code null} when no key has been
     * recorded for that var, when the var is {@code null},
     * or when the function has no class-field tracking.
     * The R450 TaintChecker pre-scan consults this to map
     * a ctor's first Assign target (in ctor scope) to its
     * canonical class-field key, and the dtor's sink arg
     * (in dtor scope) to the same key, so taint flows
     * across the ctor/dtor pair.
     */
    public String classFieldKey(TacOperand.TacVar var) {
        if (var == null) return null;
        return classFieldKeys.get(var.toString());
    }

    /**
     * R450 (2026-08-10): read-only view of every TacVar
     * in this function that has been tagged with a
     * class-field key, keyed by {@link TacOperand.TacVar
     * #toString()}. Empty for non-class-member functions.
     * The R450 TaintChecker pre-scan iterates this map to
     * find every class-field read/write inside this
     * function without having to re-walk the CFG.
     */
    public Map<String, String> classFieldKeys() {
        return Collections.unmodifiableMap(classFieldKeys);
    }

    public void wire(String fromLabel, String toLabel) {
        TacBasicBlock from = blocks.get(fromLabel);
        if (from == null) throw new IllegalArgumentException("No block: " + fromLabel);
        TacBasicBlock to = blocks.get(toLabel);
        if (to == null) throw new IllegalArgumentException("No block: " + toLabel);
        from.addSuccessor(toLabel);
        to.addPredecessor(fromLabel);
    }

    public List<TacBasicBlock> blocks() {
        return Collections.unmodifiableList(new ArrayList<>(blocks.values()));
    }

    public int blockCount() { return blocks.size(); }

    /**
     * R134: record an enum-name tag for a {@link TacOperand.TacVar} in
     * this function. The first call with a given {@code enumName} is
     * a no-op (idempotent). Calls with a different {@code enumName}
     * record a deterministic {@code "MIXED:a+b"} sentinel so the
     * {@code MixedEnumsChecker} can identify the mixed case from
     * {@link #enumTags()} alone (read {@link #enumTagSet} for the
     * full deduplicated set). Keyed by
     * {@link TacOperand.TacVar#toString()} (the
     * {@code name_version} form) so two record instances for the
     * same SSA version do not collide.
     */
    public void recordEnumTag(TacOperand.TacVar var, String enumName) {
        if (var == null || enumName == null || enumName.isEmpty()) return;
        String key = var.toString();
        String existing = enumTags.get(key);
        if (existing == null) {
            enumTags.put(key, enumName);
        } else if (!existing.equals(enumName) && !existing.startsWith("MIXED:")) {
            if (existing.compareTo(enumName) <= 0) {
                enumTags.put(key, "MIXED:" + existing + "+" + enumName);
            } else {
                enumTags.put(key, "MIXED:" + enumName + "+" + existing);
            }
        } else if (existing.startsWith("MIXED:") && !existing.contains(enumName)) {
            String rest = existing.substring("MIXED:".length());
            java.util.Set<String> names = new java.util.LinkedHashSet<>(
                    java.util.Arrays.asList(rest.split("\\+")));
            names.add(enumName);
            StringBuilder sb = new StringBuilder("MIXED:");
            boolean first = true;
            for (String n : names) {
                if (!first) sb.append('+');
                sb.append(n);
                first = false;
            }
            enumTags.put(key, sb.toString());
        }
    }

    /**
     * R134: read-only view of every {@link TacOperand.TacVar} in
     * this function that has been tagged with an enum name. Each
     * value is either a plain enum name or a {@code "MIXED:a+b+..."}
     * sentinel when the var has been tagged with more than one
     * enum name (the MIXED_ENUMS condition). The
     * {@code MixedEnumsChecker} (R134) scans this map for the
     * sentinel. The key is the {@link TacOperand.TacVar#toString()}
     * form so callers can use {@code enumTags().get(var.toString())}
     * to look up a var by its current SSA name+version.
     */
    public Map<String, String> enumTags() {
        return Collections.unmodifiableMap(enumTags);
    }

    /**
     * R296: record that a variable of this function denotes the
     * file-scope variable named {@code globalName}.
     *
     * <p>Idempotent: a second call for the same variable overwrites the
     * prior entry (the same contract the R134 enum-tag table follows).
     * The key is the variable's {@code name_version} form, so the
     * builder's repeated record instances for one SSA version all land
     * on the same entry.</p>
     *
     * @param var        the variable that denotes the file-scope object
     * @param globalName the source name of the file-scope variable
     */
    public void recordGlobalRef(TacOperand.TacVar var, String globalName) {
        if (var == null || globalName == null || globalName.isEmpty()) return;
        globalRefs.put(var.toString(), globalName);
    }

    /**
     * R296: read-only view of the file-scope variables this function's
     * variables denote.  The key is the variable's {@code name_version}
     * form, the value the source name of the file-scope variable.
     */
    public Map<String, String> globalRefs() {
        return Collections.unmodifiableMap(globalRefs);
    }

    /**
     * R296: the file-scope variable a variable of this function denotes,
     * or {@code null} when it denotes a local.
     *
     * @param var the variable to look up
     * @return the file-scope variable's source name, or null
     */
    public String globalRefOf(TacOperand.TacVar var) {
        return var == null ? null : globalRefs.get(var.toString());
    }

    /**
     * R369: the block-scope VARIABLES this function declares, and the
     * storage duration each one has.
     *
     * <p>Every block-scope variable is an object with a storage
     * duration of its own - a pointer variable as much as a scalar
     * one, because the address of a pointer variable designates the
     * slot the pointer lives in.  The key is the source name (the BASE
     * name), the value the storage duration.</p>
     *
     * <p>Why the front end has to say this: the IR used to lower an
     * aggregate declaration to an {@code Alloca} and a scalar
     * declaration to nothing at all, so the storage duration of a
     * scalar local was simply not in the IR.  An analysis that asks
     * "where does {@code &x} point" then had no way to tell a stack
     * object from a heap one, and a release of it stayed silent.  The
     * property is a fact about the declaration, so the declaration is
     * where it is recorded - the same discipline the R296
     * {@code globalRefs()} table follows.</p>
     */
    private final Map<String, StorageDuration> localStorage =
            new java.util.LinkedHashMap<>();

    /**
     * R369: record a block-scope variable this function declares.
     *
     * <p>Idempotent: the FIRST declaration of a name wins, so a
     * shadowing declaration in a nested scope does not overwrite the
     * outer one.  Both are automatic in every program that does not
     * mix a {@code static} with a shadowing automatic of the same
     * name, and the name alone cannot tell the two apart.</p>
     *
     * @param name    the source name of the declared variable
     * @param storage the storage duration of the variable
     */
    public void recordLocalStorage(String name, StorageDuration storage) {
        if (name == null || name.isEmpty() || storage == null) return;
        localStorage.putIfAbsent(name, storage);
    }

    /**
     * R369: read-only view of the block-scope variables this function
     * declares.  The key is the source name, the value the storage
     * duration.  A name that is absent is a name this function does
     * not declare - which is different from a name whose storage
     * duration is unknown.
     */
    public Map<String, StorageDuration> localStorage() {
        return Collections.unmodifiableMap(localStorage);
    }

    /**
     * R369: the storage duration of a block-scope variable.
     *
     * <p>The two durations a block-scope variable can have: an
     * automatic one lives until its block ends, a static one lives for
     * the whole run of the program.  Neither of them is the heap, and
     * that is the fact an allocation-kind analysis needs.</p>
     */
    public enum StorageDuration {
        /** Automatic storage duration - the variable's block. */
        AUTOMATIC,
        /** Static storage duration - the whole run of the program. */
        STATIC
    }

    /**
     * R388: the variables a DECLARATION introduces, and the name they
     * shadow.
     *
     * <p>A declaration that shadows an outer variable introduces a
     * DIFFERENT variable that happens to carry the same source name:</p>
     *
     * <pre>{@code
     * int *data = malloc(100);   // data_2
     * {
     *     int *data = dataRef;   // data_3 - a NEW variable
     * }
     * }</pre>
     *
     * <p>The SSA name alone cannot tell the two apart: both are
     * "data", and the inner one is the later version.  A reader that
     * only knows the name therefore reads the inner declaration as an
     * assignment to the outer variable - and the outer variable's value
     * looks lost, while it is still there.</p>
     *
     * <p>The key is the variable's {@code name_version} form, the value
     * the source name it shadows.</p>
     */
    private final Map<String, String> shadowings = new LinkedHashMap<>();

    /**
     * R388: record that a declaration introduces a new variable that
     * shadows the visible variable of the same name.
     *
     * @param var   the variable the declaration introduces
     * @param name  the source name it shadows
     */
    public void recordShadowing(TacOperand.TacVar var, String name) {
        if (var == null || name == null || name.isEmpty()) return;
        shadowings.putIfAbsent(var.toString(), name);
    }

    /**
     * R388: whether a variable is a declaration that shadows an outer
     * variable of the same name.
     *
     * @param var the variable
     * @return whether the declaration introduces a new variable
     */
    public boolean isShadowing(TacOperand.TacVar var) {
        return var != null && shadowings.containsKey(var.toString());
    }

    /**
     * R388: read-only view of the shadowing declarations of this
     * function.  The key is the variable's {@code name_version} form,
     * the value the source name it shadows.
     */
    public Map<String, String> shadowings() {
        return Collections.unmodifiableMap(shadowings);
    }

    /**
     * R134: read the full set of enum names a var has been tagged
     * with in this function (deduplicated, no {@code MIXED:}
     * sentinel). Returns an empty set if the var has no enum
     * tag.
     */
    public java.util.Set<String> enumTagSet(TacOperand.TacVar var) {
        if (var == null) return Collections.emptySet();
        String tag = enumTags.get(var.toString());
        if (tag == null) return Collections.emptySet();
        if (tag.startsWith("MIXED:")) {
            String rest = tag.substring("MIXED:".length());
            return new java.util.LinkedHashSet<>(java.util.Arrays.asList(rest.split("\\+")));
        }
        return Collections.singleton(tag);
    }

    /**
     * R132: record a {@link LoopInfo} for the loop whose header
     * is {@code info.headerLabel()}. Idempotent: a second call
     * with the same header overwrites the prior entry (the
     * second call wins). Callers should record the LoopInfo
     * after {@code sealCurrentBlock(headerLabel)} so the entry
     * is associated with the right block.
     */
    public void recordLoop(LoopInfo info) {
        if (info == null) return;
        loopInfos.put(info.headerLabel(), info);
    }

    /**
     * R132: per-loop structural side-table, keyed by header
     * label. Returns an unmodifiable view. Empty when the
     * function has no loops (or when the TAC builder was run
     * with loop-phi instrumentation disabled — currently never,
     * but a future flag may opt out).
     */
    public Map<String, LoopInfo> loopInfos() {
        return Collections.unmodifiableMap(loopInfos);
    }

    @Override
    public String toString() {
        return "TacFunction(" + name + ", " + blocks.size() + " blocks)";
    }
}