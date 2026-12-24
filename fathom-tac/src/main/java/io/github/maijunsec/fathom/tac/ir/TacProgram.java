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
import java.util.Objects;

/**
 * Top-level TAC container: one per translation unit.
 */
public final class TacProgram implements Serializable {

    /**
     * Pinned on purpose.
     *
     * <p>Without an explicit value, Java derives the serialVersionUID
     * from the class's name, its fields and its method signatures.  Every
     * field added to this class therefore changes the UID and makes every
     * cache artifact written by an earlier build unreadable &mdash; the
     * whole on-disk TAC cache is lost the first time the IR grows a
     * field.  Pinning the UID keeps the stream format stable, so adding a
     * field is the backward-compatible change it is supposed to be: the
     * reader fills the new field with its default value.</p>
     *
     * <p>The value below is the UID this class had before the
     * {@code language} field was added, so caches written by earlier
     * builds still load.  A program deserialized from such a cache has a
     * {@code null} language, which {@link #language()} reports as
     * {@link SourceLanguage#C}.</p>
     */
    private static final long serialVersionUID = -6837811231130575197L;

    /**
     * The version of the IR the lowering produces.
     *
     * <p>R236: the TAC cache was keyed by the source text alone, so a
     * change to the lowering kept serving the IR of the previous version
     * &mdash; a scan after a lowering change analysed the old IR without
     * saying so.  The version is part of the cache key now: a lowering
     * change invalidates the cache instead of mixing two IR versions in
     * one scan.</p>
     *
     * <p>R238: a C++ object lives in memory.  Members are reached with
     * a GEP and read or written with a load or a store, a constructor
     * runs on the address of the object it constructs, and the address
     * of a local object is its own name.  The meaning of a member
     * access, of a call with a receiver, and of an allocation changed,
     * so the version follows.</p>
     *
     * <p>R251: a brace-init list that is not a field-wise aggregate
     * initialisation became an array of its elements, and a fold
     * expression became an opaque value instead of a sum.  Both change
     * what an instruction means, so the version follows.</p>
     *
     * <p>R269: three lowerings changed what an instruction means.
     * The merge block of a function now carries a Phi whose incoming
     * edges are that function's own (the block labels used to leak
     * from one function into the next, so a merge could be seeded
     * without one); a declaration whose integer type is spelled
     * without the {@code int} keyword carries its real width instead
     * of an unknown one; and the body of a do-while is reachable from
     * the entry block again (the lowering emitted no edge into it).
     * The global table also grew the constant initializer, the
     * linkage and the const qualification of a file-scope variable.
     * So the version follows.</p>
     *
     * <p>R281: a member read carries the member's name.  The read was
     * addressed by its ordinal alone, and the ordinal of a member whose
     * owner's layout is not known is a synthetic position that says
     * nothing about <em>which</em> member was read - so a C++ container's
     * {@code push_back} and {@code back} were the same instruction.  The
     * name is what tells them apart, so the shape of the instruction
     * changed and the version follows.</p>
     *
     * <p>R282: a C++ reference binding holds the ADDRESS of the object it
     * is bound to, and every read of the reference loads through that
     * address.  The binding used to hold the VALUE the object had at the
     * moment of the binding, which is the semantics of a copy and not of
     * a reference - so a value the object received afterwards was never
     * seen through the reference.  The lowering of a reference changed
     * and the version follows.</p>
     *
     * <p>Bump it whenever the lowering changes what an instruction
     * means.</p>
     *
     * <p>R284: a union is now lowered as a union rather than as a struct,
     * and all of its members share one storage slot, so the index of an
     * {@code InsertValue} / {@code ExtractValue} on a union member changed
     * meaning.  The version follows.</p>
     *
     * <p>R288: the class-field key of a C++ member function is now stamped
     * on the variables that read the field through EVERY operand-carrying
     * instruction kind, not only through an assignment or a call argument.
     * The Juliet class flow variants read the field inside a cast, so the
     * destructor carried no key at all before - and the lowered IR for the
     * same source is different now.  The version follows.</p>
     *
     * <p>R291: a deallocation carries the {@code delete} / {@code delete[]}
     * form, and an array allocation whose bound is not a constant keeps the
     * bracket in its type name.  The form decides which allocation the
     * pointer may be released with, so the shape of the instruction
     * changed and the version follows.</p>
     *
     * <p>R296: a function now records which of its variables denote a
     * <em>file-scope</em> object ({@link TacFunction#globalRefs()}).
     * Before R296 a use of a file-scope variable and a local of the same
     * name were the same SSA name, so nothing in the IR said that a
     * variable outlives its function - an analysis could not reason
     * about a value one function writes and another one reads.  The
     * side table is new information, so the version follows.</p>
     *
     * <p>R320: the initializer of a file-scope variable may now be a
     * <em>static address</em> ({@code char *g = &storage;}) and not
     * only a literal.  The address designates the same object for the
     * whole run of the program, so it is a constant value - and it is
     * the only thing that tells an analysis that such a pointer is not
     * null.  The initializer's payload domain widened, so the version
     * follows.</p>
     *
     * <p>R321: the payload domain widened again - the initializer may
     * also be the <em>decay of an array</em> ({@code char *g = arr;})
     * and a <em>string literal</em> ({@code char *g = "abc";}).  Both
     * are constant values that are not null, and both were dropped
     * before, so a pointer that could not be null was reported as one
     * that might be.  The version follows.</p>
     *
     * <p>R361: the class-field key of a C++ member function is now
     * stamped on the pointer a <em>deallocation</em> releases.  A
     * destructor that releases the member ({@code delete[] data}) held
     * the field and did not know it, so the allocation kind of the
     * field could not reach the release.  The side table gained an
     * entry for the same source, so the version follows.</p>
     *
     * <p>R362: a constructor that writes the field in the EXPLICIT
     * form ({@code this->data = value}, which lowers to an
     * insertvalue) now has a class-field key as well.  The field's
     * name is in no variable name in that form - it is the name the
     * aggregate's type gives for the index - so the key had to be
     * recovered from the type.  The side table gained entries for the
     * same source, so the version follows.</p>
     *
     * <p>R370: an allocation may now name the BUFFER it is built in
     * ({@code new (buf) T}).  The placement argument used to be
     * dropped, so a placement allocation looked exactly like a plain
     * {@code new T} - and an analysis could not tell "the object is on
     * the heap" from "the object sits in a stack buffer", so the
     * release of the latter stayed silent.  The instruction gained a
     * component, so the version follows.</p>
     *
     * <p>R412: a file-scope POINTER-to-function declaration is no longer
     * dropped.  The declarator of {@code int *(*fp)(void)} carries its
     * name on a nested declarator, so the outer-name reader could not see
     * it and the declaration was lost - and with it the fact that the
     * object is a file-scope one at all.  The global table gained an
     * entry for that shape, so the version follows.</p>
     *
     * <p>R413: a unit now says which functions it DECLARES.  A
     * declaration of a function was recorded in the global table like a
     * declaration of a variable, so the name did not say what it was -
     * and a reader that had to tell "this name is a function" from "this
     * name is a variable" had no way to.  The side table gained an entry
     * for the same source, so the version follows.</p>
     *
     * <p>R415: a pointer-to-function declaration initialised with the
     * ADDRESS of a function is no longer dropped.  The recovery of that
     * declaration accepted a plain identifier only, so
     * {@code int (*fp)(const char *) = &amp;system;} did not match and the
     * whole declaration was lost - with it the binding the pointer holds.
     * The program gained a binding for that shape, so the version
     * follows.</p>
     *
     * <p>R417: a file-scope pointer-to-function declaration keeps its
     * initializer.  The recovery of that declaration registers the
     * variable as a global, but the file-scope branch emitted no value
     * for it - the initializer of a file-scope object has no instruction
     * to live in - so the binding the pointer holds was not in the
     * program.  The global's record now carries it, as the address of
     * the function it holds, which is the shape the typedef form of the
     * same declaration already used.  The program gained a binding for
     * that shape, so the version follows.</p>
     *
     * <p>R419: the recovery of a pointer-to-function declaration resolves
     * a FILE-SCOPE VARIABLE.  The initializer of a local copy of such a
     * pointer was written down as the NAME of the source - a string
     * constant - because the front end could not see the variable as a
     * visible definition; a reader of a binding value cannot tell that
     * name from the name of a function.  The copy is a variable
     * reference now, the shape the typedef form of the same declaration
     * already used.  The program gained that shape, so the version
     * follows.</p>
     *
     * <p>R420: the initializer of a file-scope COPY of a function pointer
     * is no longer dropped.  The initializer of a file-scope object has no
     * instruction to live in, so the global's own record carries it - and
     * a copy was carried as nothing, so the fact that the copy holds the
     * value of another file-scope pointer was not in the program at all.
     * The record now carries the VARIABLE the copy takes its value from,
     * which is the shape a local copy has.  The program gained that shape,
     * so the version follows.</p>
     *
     * <p>R429: a WIDE CHARACTER literal survives the textual macro
     * expander.  The expander tokenized {@code L'x'} as the identifier
     * {@code L} and the character literal {@code 'x'}, and the reconstruct
     * step put a space between them - a syntactic split that made CDT
     * drop the enclosing statement from the IR.  A file that defines a
     * macro therefore lost every statement that carried a wide character
     * literal - including the fill that establishes the length of a wide
     * string.  The program for such a source now carries instructions
     * that it did not carry before, so the version follows.</p>
     */
    public static final String IR_VERSION = "r429";

    public enum Linkage { EXTERNAL, INTERNAL, WEAK, LINKONCE_ODR, COMMON, THREAD_LOCAL }

    /**
     * R320: the initializer may carry a <em>static address</em> and not
     * only a literal.
     *
     * <p>A file-scope pointer may be initialised with the address of an
     * object: {@code char *g = &storage;}.  The address designates the
     * same object for the whole run of the program, so it is a constant
     * value, and it is the only thing that tells an analysis that such
     * a pointer is not null.</p>
     *
     * <p>Every reader of the initializer has to know that.  A reader
     * that folds a branch on the value must skip an address - it is not
     * a literal, and substituting it would prune a reachable arm - and a
     * reader that wants to know "is this pointer null?" has to look
     * here.</p>
     */
    public record GlobalVariable(
            String name,
            TacType type,
            TacOperand initializer,
            Linkage linkage,
            boolean isConst,
            boolean isVolatile) implements Serializable {
        public GlobalVariable {
            Objects.requireNonNull(name, "GlobalVariable.name");
            Objects.requireNonNull(type, "GlobalVariable.type");
            Objects.requireNonNull(linkage, "GlobalVariable.linkage");
        }
        @Override public String toString() {
            StringBuilder sb = new StringBuilder("@").append(name).append(" = ");
            sb.append(linkage.toString().toLowerCase()).append(" global ");
            if (isConst) sb.append("const ");
            if (isVolatile) sb.append("volatile ");
            sb.append(type);
            if (initializer != null) sb.append(" ").append(initializer);
            return sb.toString();
        }
    }

    /**
     * Per-function problem collected during translation. The
     * {@code kind} is one of:
     * <ul>
     *   <li>{@code "PARSE_PROBLEM"} — {@code IASTProblem} node
     *       embedded in the AST by CDT (e.g. missing
     *       declaration, syntax error).</li>
     *   <li>{@code "TRANSLATION_ERROR"} — a translator threw
     *       while lowering a function body. Other functions in
     *       the same TU are unaffected.</li>
     *   <li>{@code "UNHANDLED_NODE"} — translator hit an AST
     *       node shape it does not know how to lower; a stub
     *       {@code Comment} is emitted instead.</li>
     * </ul>
     * The v3 R3 design intentionally collects rather than
     * raises so the per-file parse-and-analyse pipeline keeps
     * running on every function in the TU.
     */
    public record FunctionProblem(
            String functionName,
            String kind,
            String message,
            String nodeClass,
            int line,
            int column) implements Serializable {
        public FunctionProblem {
            Objects.requireNonNull(kind, "FunctionProblem.kind");
        }
        @Override public String toString() {
            String loc = line > 0 ? " (" + line + ":" + column + ")" : "";
            String fn = (functionName == null || functionName.isEmpty())
                    ? "<global>" : functionName;
            return "[" + kind + "] " + fn + loc + " : " + message
                    + (nodeClass == null ? "" : " <" + nodeClass + ">");
        }
    }

    private final List<GlobalVariable> globals;
    private final Map<String, TacFunction> functions;
    private final List<String> preprocessorNotes;
    private final Map<String, List<FunctionProblem>> functionProblems =
            new LinkedHashMap<>();
    private final List<FunctionProblem> programProblems = new ArrayList<>();
    private final SourceMap sourceMap = new SourceMap();
    /**
     * R134: program-level enum tag side table. Holds tags
     * for {@link TacOperand.TacVar}s that were created at
     * file scope (e.g. the placeholder TacVars emitted for
     * each enumerator in a top-level {@code enum Foo {...}}
     * declaration). These never make it into a function
     * block — {@code TacBuilderContext.emit} is a no-op
     * when there is no current block — so the per-function
     * side table cannot see them; the program-level table
     * preserves the tags past the build so the
     * {@code MixedEnumsChecker} (R134) can reason about
     * file-scope enum-to-enum type relationships in a
     * follow-up round (R134+). Keyed by
     * {@link TacOperand.TacVar#toString()} (the
     * {@code name_version} form) for the same reason as
     * {@link TacFunction#enumTags()}: structural record
     * equality is the right "same SSA name+version"
     * semantics.
     */
    private final Map<String, String> enumTags =
            new java.util.HashMap<>();

    /**
     * R150: per-program C++ class-hierarchy map. Each entry
     * records a single {@code : Base} inheritance edge from
     * the child class to its direct parent class (both
     * stored as the short / unqualified class name; the
     * enclosing namespace is irrelevant for the lookup
     * because the
     * {@link io.github.maijunsec.fathom.tac.ir.TacFunction#enclosingClass()}
     * is namespace-free). Keyed by child, value is parent.
     * Populated by
     * {@link
     * io.github.maijunsec.fathom.tac.translate.DeclarationTranslator#translateClassSpecifier}
     * when it walks an {@code ICPPASTClassSpecifier}
     * with a base clause. Side-table (R107/R132/R147)
     * pattern: stored on the program object directly
     * because the class hierarchy is per-TU and never
     * changes after translation finishes. Future R-round
     * implementor walks (R150-increment) BFS up this map
     * to resolve virtual-dispatch call targets in
     * cross-file C++ test cases like Juliet's
     * {@code ..._81a.cpp} / {@code ..._81_bad.cpp}
     * split-flow pattern.
     */
    private final Map<String, String> classToParent =
            new java.util.HashMap<>();

    /**
     * The source language this program was built from.
     *
     * <p>C and C++ are two languages, not one language with a flag
     * (see {@link SourceLanguage} for why the difference matters).  The
     * frontend records the answer here, so that every consumer of the
     * IR &mdash; the checkers, the call graph, the type mapper &mdash;
     * can ask it instead of guessing from the file name or from the
     * presence of a construct.</p>
     *
     * <p>The default is {@link SourceLanguage#C}: a program that never
     * had its language set is treated as C, which is the conservative
     * choice for the checkers that exist today (they were written
     * against C sources).</p>
     */
    private SourceLanguage language = SourceLanguage.C;

    /** The source language of this program. */
    public SourceLanguage language() {
        // A program deserialized from a cache written before the
        // language field existed has a null there: Java does not run
        // field initializers on the deserialization path.  C is the
        // conservative answer for such a legacy artifact.
        return language == null ? SourceLanguage.C : language;
    }

    /** Record the source language of this program. */
    public void setLanguage(SourceLanguage language) {
        if (language != null) {
            this.language = language;
        }
    }

    public TacProgram() {
        this.globals = new ArrayList<>();
        this.functions = new LinkedHashMap<>();
        this.preprocessorNotes = new ArrayList<>();
    }

    public void addGlobal(GlobalVariable global) { globals.add(global); }

    public void addGlobal(TacOperand.TacVar global) {
        TacType t = global.type() == null ? TacType.UNKNOWN : global.type();
        globals.add(new GlobalVariable(
                global.name(), t, null,
                Linkage.EXTERNAL, false, false));
    }

    public List<GlobalVariable> globals() {
        return Collections.unmodifiableList(globals);
    }

    /**
     * R413: the names of the functions this translation unit DECLARES.
     *
     * <p><b>Why the program needs to say this.</b>  A function
     * declaration - {@code extern int system(const char *cmd);} - is
     * recorded in the global table like a variable declaration, because
     * that is where the front end puts every file-scope declaration.  The
     * table therefore says "there is a file-scope object named
     * {@code system}" and nothing more: the name does not say whether the
     * object is a function or a variable.</p>
     *
     * <p>An analysis that has to tell the two apart cannot rebuild the
     * fact from the IR.  A declaration of a function is not an object at
     * all - it has no storage - so the global table is the wrong place
     * for it, and the "is this name a function?" question has no answer
     * until the program says so.</p>
     *
     * <p><b>What it is used for.</b>  The C front end lowers a reference
     * to a function to a plain variable: {@code cmd_fn fn = system;}
     * becomes {@code fn_0 = system_0}.  A reader that asks "which
     * function does this pointer hold?" reads the name {@code system}
     * off that variable - but only if it knows that {@code system} names
     * a function and not an integer.  This list is that fact.</p>
     *
     * <p>A function the unit DEFINES is not in this list: the store's
     * function table already carries it.</p>
     */
    private final List<String> declaredFunctions = new ArrayList<>();

    /** R413: record a function this unit declares. */
    public void addDeclaredFunction(String name) {
        if (name == null || name.isEmpty() || name.equals("?")) return;
        if (declaredFunctions.contains(name)) return;
        declaredFunctions.add(name);
    }

    /**
     * R413: the names of the functions this unit declares.
     *
     * @return the names, in declaration order; empty when the unit
     *         declares none
     */
    public List<String> declaredFunctions() {
        return Collections.unmodifiableList(declaredFunctions);
    }

    /**
     * R269: the file-scope variable with this name, or {@code null}.
     *
     * <p>The lookup is by source name, which is how a read of the
     * variable appears in the IR.</p>
     */
    public GlobalVariable globalByName(String name) {
        if (name == null) return null;
        for (GlobalVariable g : globals) {
            if (g != null && name.equals(g.name())) return g;
        }
        return null;
    }

    /**
     * R609: add a function to the program.
     *
     * <p>The map used to be keyed by the bare function name alone, so two
     * functions that share a leaf name — a C++ method of two different
     * classes, or two overloads of the same function — made the second
     * one <em>overwrite</em> the first.  The method was then missing from
     * the program altogether, so it was never analysed.</p>
     *
     * <p>The key is now the enclosing class and the leaf name
     * ({@code Class::method}) when the function has one, and the leaf name
     * otherwise — the same shape for a C function as before.  A collision
     * on that key (two overloads in one class) gets a numeric suffix, so
     * no function is ever lost.</p>
     *
     * <p>R405: the class-qualified spelling comes from
     * {@link TacFunction#classQualifiedName()}, so the program and the
     * dispatch index name a member the same way.</p>
     */
    public void addFunction(TacFunction fn) {
        if (fn == null) {
            return;
        }
        String key = fn.name();
        String cls = fn.enclosingClass();
        if (cls != null && !cls.isEmpty()) {
            key = fn.classQualifiedName();
        }
        if (functions.containsKey(key)) {
            String base = key;
            int n = 1;
            while (functions.containsKey(key)) {
                key = base + "#" + n++;
            }
        }
        functions.put(key, fn);
    }

    /**
     * R609: look a function up by name.
     *
     * <p>An exact key hit wins.  Otherwise the leaf name is matched, so
     * {@code function("value")} still finds a method called {@code value}
     * even though the map is keyed by {@code Class::value}.</p>
     */
    public TacFunction function(String name) {
        TacFunction fn = functions.get(name);
        if (fn != null) {
            return fn;
        }
        for (TacFunction candidate : functions.values()) {
            if (candidate.name().equals(name)) {
                return candidate;
            }
        }
        return null;
    }
    public List<TacFunction> functions() {
        return Collections.unmodifiableList(new ArrayList<>(functions.values()));
    }

    public void addPreprocessorNote(String note) { preprocessorNotes.add(note); }
    public List<String> preprocessorNotes() {
        return Collections.unmodifiableList(preprocessorNotes);
    }

    /**
     * R134: record an enum-name tag for a {@link TacOperand.TacVar}
     * at program scope. Mirrors {@link TacFunction#recordEnumTag}
     * for vars that exist outside any function (file-scope enum
     * placeholders are the canonical case). Keyed by
     * {@link TacOperand.TacVar#toString()}; multiple tags with
     * different names are merged into a {@code "MIXED:a+b+..."}
     * sentinel, identical to the per-function side table's
     * contract.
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
     * R134: read-only view of the program-level enum tag
     * side table. Used by the {@code MixedEnumsChecker}
     * (R134) to consult file-scope tags that aren't visible
     * from any function's tag map. The key is
     * {@link TacOperand.TacVar#toString()}.
     */
    public Map<String, String> enumTags() {
        return Collections.unmodifiableMap(enumTags);
    }

    /**
     * R150: record a C++ class-hierarchy edge
     * {@code child} → {@code parent} (a single inheritance
     * base). Idempotent: a second call for the same
     * {@code child} overwrites the prior entry (the second
     * call wins). Both names are stored as the short /
     * unqualified class name; the {@link
     * io.github.maijunsec.fathom.tac.translate.DeclarationTranslator}
     * strips the enclosing namespace from the AST
     * qualifier before calling this. The first call should
     * be the translator's "walking an
     * {@code ICPPASTClassSpecifier} with a base clause"
     * handler; the implementor walk's BFS reads
     * {@link #classToParent()} to walk up the chain.
     */
    public void registerClassParent(String child, String parent) {
        if (child == null || child.isEmpty()) return;
        if (parent == null || parent.isEmpty()) return;
        classToParent.put(child, parent);
    }

    /**
     * R150: read-only view of the per-program C++
     * class-hierarchy map. Empty when the source has no
     * {@code : Base} inheritance (C sources, or C++ with
     * only concrete classes). The R150-increment
     * implementor walk uses this as the BFS frontier for
     * resolving virtual-dispatch call targets.
     */
    public Map<String, String> classToParent() {
        return Collections.unmodifiableMap(classToParent);
    }

    public SourceMap sourceMap() { return sourceMap; }

    /**
     * Record a per-function problem.  The {@code functionName}
     * is the entry point the problem was attributed to; pass
     * {@code null} or the empty string for problems that
     * cannot be associated with a particular function (e.g.
     * a top-level IASTProblem before the first function
     * declaration is processed).
     */
    public void addFunctionProblem(FunctionProblem p) {
        Objects.requireNonNull(p, "FunctionProblem");
        String key = (p.functionName() == null || p.functionName().isEmpty())
                ? "<global>" : p.functionName();
        functionProblems.computeIfAbsent(key, k -> new ArrayList<>()).add(p);
    }

    public void addProgramProblem(FunctionProblem p) {
        Objects.requireNonNull(p, "FunctionProblem");
        programProblems.add(p);
    }

    public List<FunctionProblem> functionProblems(String functionName) {
        String key = (functionName == null || functionName.isEmpty())
                ? "<global>" : functionName;
        return Collections.unmodifiableList(
                functionProblems.getOrDefault(key, Collections.emptyList()));
    }

    public Map<String, List<FunctionProblem>> allFunctionProblems() {
        return Collections.unmodifiableMap(functionProblems);
    }

    public List<FunctionProblem> programProblems() {
        return Collections.unmodifiableList(programProblems);
    }

    public boolean hasProblems() {
        return !functionProblems.isEmpty() || !programProblems.isEmpty();
    }

    @Override
    public String toString() {
        return "TacProgram(" + functions.size() + " fns, "
                + globals.size() + " globals, "
                + functionProblems.size() + " fn with problems)";
    }
}