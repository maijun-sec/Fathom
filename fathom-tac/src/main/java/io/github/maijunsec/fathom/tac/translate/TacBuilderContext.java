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
package io.github.maijunsec.fathom.tac.translate;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTNode;
import io.github.maijunsec.fathom.tac.ir.SourceLocation;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.tac.ir.TypeMapper;

/**
 * Mutable shared state that every translator reads/writes while walking the
 * AST.
 *
 * <p>Each translator class accepts a {@code TacBuilderContext} in its
 * constructor; the context gives them access to the IR they are building
 * and the bookkeeping (SSA versions, label generator, control-flow stacks)
 * they need to emit instructions correctly.</p>
 *
 * <h2>Invariants</h2>
 * <ul>
 *   <li>While inside a function, {@link #currentBlock()} is non-null and
 *       points at the block the translator should append to. Methods that
 *       terminate a block (return, goto) update {@code currentBlock} to
 *       {@code null} and let the caller decide what to do next.</li>
 *   <li>{@link #emit(TacInstruction)} on a {@code null} current block is a
 *       bug — translators must check {@link #hasCurrentBlock()} first when
 *       a statement might have already terminated the block.</li>
 *   <li>{@link #exitFunction()} validates that the break/continue stacks are
 *       balanced.</li>
 *   <li>SSA versions monotonically increase per source name within a
 *       function; {@link TacFunction#parameters()} start at version 0.</li>
 * </ul>
 */
public final class TacBuilderContext {

    // ---------------------------------------------------------------------
    //  IR being built
    // ---------------------------------------------------------------------

    private final io.github.maijunsec.fathom.tac.ir.TypeMapper typeMapper;
    private final TacProgram program = new TacProgram();
    private TacFunction currentFunction;
    private TacBasicBlock currentBlock;
    private int labelCounter;

    /** Map: source-level name -> current SSA version (>= 0). */
    private final Map<String, Integer> versions = new HashMap<>();

    /**
     * R178 — Stack of AST nodes the translator is currently inside.
     * Push when entering a statement / expression; pop on exit. The
     * {@link #emit(TacInstruction)} no-arg overload auto-records the
     * source location of {@link #currentAstNode()} for every emitted
     * instruction, so synthesized instructions inside control-flow
     * translations (e.g. the {@link TacInstruction.Branch} emitted by
     * {@code translateIf} before the {@code sealCurrentBlock} call) get
     * the enclosing statement's source location without each emit
     * site having to thread an AST node through. The pre-R178
     * {@code stamp(stmt)} mechanism was broken for control-flow
     * statements because by the time the dispatch called {@code stamp}
     * the block had already been sealed and {@code hasCurrentBlock()}
     * returned false; the new auto-record inside {@code emit} runs
     * while the block is still open.
     *
     * <p>Cleared on {@link #enterFunction} so a stale AST from a
     * previous function never leaks into the next one.</p>
     */
    private final Deque<IASTNode> astStack = new ArrayDeque<>();

    /**
     * R609: backend-neutral source-location stack.
     *
     * <p>The {@link #astStack} above only works for a backend that has a
     * CDT AST at hand.  A backend that lowers from its own IR (the Clang
     * sidecar) has no {@code IASTNode} to push, so every instruction
     * emitted through the shared helpers — {@link #gep}, {@link #load},
     * {@link #store}, {@link #alloca} — came out without a location.
     * The findings that anchor on those instructions (the out-of-bounds
     * family, the loop-bound rule) then had nothing to point at and were
     * either dropped or reported without a file and a line.</p>
     *
     * <p>This stack is the backend-neutral equivalent: a backend pushes
     * the location of the construct it is lowering, and {@link #emit}
     * records it for every instruction emitted in that scope.  The CDT
     * path keeps using the AST stack, so its behaviour is unchanged;
     * this stack is only consulted when no AST node is in scope.</p>
     *
     * <p>The elements are {@link Optional} so that a location-less
     * construct can be pushed (keeping push and pop balanced) while
     * still inheriting the enclosing location.</p>
     */
    private final Deque<Optional<SourceLocation>> locationStack = new ArrayDeque<>();

    /** Map: source-level name -> declared type. Populated by the
     *  DeclarationTranslator so {@code translateId} can recover
     *  array bounds when the ID appears in an array-subscript
     *  expression (where the type mapper loses the array length). */
    private final Map<String, io.github.maijunsec.fathom.tac.ir.TacType> declaredTypes = new HashMap<>();

    /** R269: declared types of C++ DATA MEMBERS, keyed by
     *  (class name, field name).
     *
     *  <p>A data member declaration lives inside the class body, and
     *  {@code DeclarationTranslator.translateClass} deliberately skips
     *  it (translating it would turn the field into a file-scope
     *  global). The consequence was that a reference to the field
     *  inside a member function had no declared type to resolve to,
     *  so {@code ExpressionTranslator.translateId} fell back to CDT's
     *  expression-type inference, which reports the C++ default
     *  {@code int} for a field it cannot resolve through the implicit
     *  {@code this}. A {@code char} member therefore reached the IR as
     *  an {@code int}, and every downstream range analysis used the
     *  wrong bounds.</p>
     *
     *  <p>This side table keeps the member's real type without
     *  turning the field into a variable.</p> */
    private final Map<String, Map<String, io.github.maijunsec.fathom.tac.ir.TacType>> memberTypes =
            new HashMap<>();

    /** R269: the names the current function declares itself. */
    private final java.util.Set<String> localNames = new java.util.HashSet<>();

    /**
     * R369: the block-scope VARIABLES the current function declares, by
     * their source name, with the storage duration each one has.
     *
     * <p>Every block-scope variable is one: a pointer variable has its
     * own slot just as a scalar has, and the address of a pointer
     * variable designates that slot.</p>
     */
    private final java.util.Map<String, TacFunction.StorageDuration> localStorage =
            new java.util.LinkedHashMap<>();

    /**
     * R296: the file-scope variables of this translation unit, by their
     * source name, with the linkage each one has.
     *
     * <p>A file-scope variable is one object that outlives every
     * function: a write in one function and a read in another are two
     * ends of the same object.  The IR had no way to say so - a use of
     * a file-scope variable and a local of the same name were the same
     * SSA name - so an analysis could not tell "the caller handed this
     * pointer over" from "the callee happens to use the same
     * name".</p>
     *
     * <p>The table is keyed by the <em>source</em> name, not by the
     * qualified name: the declaration of a C++ namespace-scope variable
     * is recorded under its leaf name, and a use inside or outside the
     * namespace is spelled with the namespace prefix.  A lookup
     * therefore compares leaves (see {@link #leafOf}).</p>
     *
     * <p>The table belongs to the translation unit, not to a function:
     * a file-scope variable is declared once and used by every function
     * of the unit.</p>
     */
    private final Map<String, io.github.maijunsec.fathom.tac.ir.TacProgram.Linkage> fileScopeVars =
            new LinkedHashMap<>();

    /**
     * R296: the variables of the current function that <em>may</em>
     * denote a file-scope object, by their {@code name_version} form.
     *
     * <p>The value is the leaf name of the file-scope variable.  A
     * candidate becomes a real file-scope reference when the function
     * turns out not to declare that name itself - the decision is made
     * in {@link #exitFunction()}, because a function's own
     * declarations are only complete when its body has been
     * lowered.</p>
     */
    private final Map<String, TacOperand.TacVar> globalCandidates =
            new LinkedHashMap<>();

    /** R134: enum declarations encountered by {@link DeclarationTranslator}
     *  (key: enum name; value: the structured {@link io.github.maijunsec.fathom.tac.ir.EnumDeclInfo}
     *  record carrying enumerator names + constant values + C++
     *  scoped-class flag). Pre-R134, enum declarations were
     *  silently demoted to {@code TacType.UNKNOWN} by
     *  {@code DeclSpecTranslator.translate}'s
     *  {@code IASTEnumerationSpecifier} arm; R134 records the
     *  structured info so {@code MixedEnumsChecker} (R134) can
     *  detect a {@code TacVar} that is treated as two different
     *  enum types in the same function. Side-table pattern
     *  mirrors {@link #declaredTypes} (R107) — no IR change. */
    private final Map<String, io.github.maijunsec.fathom.tac.ir.EnumDeclInfo> enumDecls = new LinkedHashMap<>();

    /** R134: per-TacVar enum-name tag. Maps the
     *  {@link TacOperand.TacVar#toString()} form
     *  ({@code name_version}) to the name of the enum
     *  it has been tagged with, populated by:
     *
     *  <ul>
     *  <li>{@link DeclarationTranslator#translateEnum} — every
     *      enumerator placeholder {@code TacVar} is tagged with
     *      its enum's name (e.g. {@code RED_0 → "Color"}).</li>
     *  <li>{@link DeclarationTranslator#translateSimpleDecl} —
     *      when the variable's declaration specifier is an
     *      {@code IASTEnumerationSpecifier} or
     *      {@code IASTElaboratedTypeSpecifier} (k_enum), the
     *      new var is tagged with the enum name (e.g.
     *      {@code enum Color c;} → {@code c_0 → "Color"}).</li>
     *  </ul>
     *
     *  <p>The map is read by {@code MixedEnumsChecker}
     *  (R134) and {@code BadEqChecker} (R135) to find a
     *  {@code TacVar} whose tag set spans more than one
     *  enum name. Use a {@link HashMap} keyed by
     *  {@code toString()} (rather than an
     *  {@link IdentityHashMap} keyed by the record
     *  reference) because the TAC builder creates
     *  multiple {@code TacVar} record instances for the
     *  same SSA version (one per fresh {@code currentVersion}
     *  call site), and the structural record equality
     *  on the toString key gives us the right "same
     *  SSA name+version" semantics without requiring
     *  identity preservation across the builder's
     *  internal rewriting.</p>
     */
    private final Map<String, String> enumVarTags = new HashMap<>();

    /** Lexical scopes — push/pop as we enter/leave compound statements. */
    private final Deque<Scope> scopes = new ArrayDeque<>();

    /** Active loop stacks. */
    private final Deque<String> breakLabels = new ArrayDeque<>();
    private final Deque<String> continueLabels = new ArrayDeque<>();

    /**
     * R150: C++ class stack. Every {@code ICPPASTClassSpecifier}
     * that {@link DeclarationTranslator} walks pushes its short
     * (unqualified) name here; the corresponding closing brace
     * pops it. The {@link #currentEnclosingClass()} accessor
     * returns the innermost class name (or {@code null} for C
     * sources / top-level C++ outside any class). The
     * {@link io.github.maijunsec.fathom.tac.ir.TacFunction#enclosingClass()} side
     * table is populated from this stack at the moment the
     * translator finishes a function body, and the
     * {@link io.github.maijunsec.fathom.tac.ir.TacProgram#classToParent()} map
     * records the {@code : Base} inheritance edge of every
     * class specifier so future R-round
     * cross-class implementor walks (R150 implementor wire)
     * can BFS up the parent chain.
     *
     * <p>For C sources (no C++ class blocks) the stack stays
     * empty and {@code currentEnclosingClass()} returns
     * {@code null}. The stack is reset at the start of every
     * {@code build(tu)} call. Mirrors the R89
     * {@link #namespaceStack} pattern exactly; the two stacks
     * are independent (a C++ class can be nested inside a C++
     * namespace and a C++ namespace can be nested inside a C++
     * class).</p>
     */
    private final Deque<String> classStack = new ArrayDeque<>();

    /**
     * R89: C++ namespace stack. Every {@code ICPPASTNamespaceDefinition}
     * that {@link DeclarationTranslator} walks pushes its name
     * here; the corresponding closing brace pops it. The
     * {@link #currentNamespace()} accessor joins the stack with
     * {@code "::"} to produce a fully-qualified C++ namespace
     * prefix (e.g. {@code CWE23_..._ifstream_01::}) that the
     * translator applies to the function's
     * {@link io.github.maijunsec.fathom.tac.ir.TacFunction#qualifiedName() qualifiedName}
     * and to the implicit namespace of any unqualified callee name
     * in the function body.
     *
     * <p>For C sources (no C++ namespace blocks) the stack stays
     * empty and the join returns {@code ""}, so the qualified
     * name is just the bare leaf name. The stack is reset at the
     * start of every {@code build(tu)} call so re-entering the
     * same {@link TacBuilder} from multiple threads is safe in
     * the sense that each thread sees its own stack; the
     * builder itself is not thread-safe across concurrent builds
     * for other reasons (the IR being built is shared state).</p>
     */
    private final Deque<String> namespaceStack = new ArrayDeque<>();
    /**
     * R450 (2026-08-10): per-build map from C++ class name
     * to the leaf name of the ctor's first field-like
     * Assign target. Populated by
     * {@code DeclarationTranslator.translateFunction} when
     * a ctor's first Assign {@code X = ctor_param} is
     * detected (this is the {@code this->field = param}
     * pattern that the ctor body lowers to a plain Assign
     * because the parser does not see the field
     * declaration — the .h file is not loaded). Consulted
     * by the R450 destructor-arg rewrite in the same TU
     * to map a {@code COMMAND_ARG3_0} (or similar
     * macro-named) TacConst in the dtor's sink call to
     * the same {@code fieldName} as the ctor's first
     * Assign target — the two are then recognised as the
     * "same logical class field" for taint purposes.
     * Class names are the {@link
     * io.github.maijunsec.fathom.tac.ir.TacFunction#enclosingClass()} short
     * form (e.g. {@code "CWE78_..._84_bad"}); field names
     * are the leaf of the ctor's first Assign target
     * (e.g. {@code "data"}). Cleared at the start of every
     * {@code build(tu)} call via
     * {@link #resetClassFieldAssignments()}, mirroring
     * the R89 {@link #namespaceStack} reset.
     */
    private final Map<String, String> ctorFirstAssignFieldByClass = new HashMap<>();
    /**
     * R282: the names that are C++ reference BINDINGS of this function.
     *
     * <p>A local reference ({@code char * &r = data;}) binds to an
     * OBJECT, so the binding holds that object's address and every read
     * of the name has to load through it.  A reference PARAMETER is a
     * different shape: the parameter already holds the caller's value,
     * so reading it is the parameter's own value and no load belongs
     * there.  The two are told apart by this set, which is cleared at
     * every function entry - a name that is a reference binding in one
     * function says nothing about the next one.</p>
     */
    private final Set<String> referenceBindings = new LinkedHashSet<>();

    /**
     * R450 (2026-08-10): JVM-wide cache of
     * className → ctor-first-assign-fieldName.
     * The ctor and the matching dtor are typically
     * defined in different translation units
     * (Juliet CWE-78 _84: 84a.cpp calls
     * {@code new ClassName(data)}; 84_bad.cpp
     * defines the ctor and dtor). The
     * per-build {@link #ctorFirstAssignFieldByClass}
     * map is reset at the start of every
     * {@link TacBuilder#build}, so a ctor in TU A
     * and a dtor in TU B would lose the cross-TU
     * link when the dtor's build resets the
     * per-build state. The static cache
     * {@link #ctorFieldAssignmentsStatic} persists
     * the ctor's first Assign field name across
     * builds, so the dtor's build (in a different
     * TU) can find it via
     * {@link #getCtorFirstAssignFieldStatic(String)}.
     * Cleared via
     * {@link #resetCtorFieldAssignmentsStatic()} for
     * unit tests; in production, the cache lives
     * for the JVM lifetime, which is correct
     * because the className → fieldName mapping
     * is a class-level constant that doesn't change
     * at runtime.
     */
    private static final Map<String, String>
            ctorFieldAssignmentsStatic = new HashMap<>();

    /** Phi sites queued for the next merge block. */
    private final Map<String, List<PhiEntry>> pendingPhis = new LinkedHashMap<>();

    /** R37: per-block snapshot of every var's last def
     *  TacVar at the moment the block is sealed (i.e. its
     *  exit defs). Keyed by the block's label. The map is
     *  used by {@link #insertPhiNodes} to build Phi
     *  instructions at merge blocks: a var that's defined on
     *  multiple incoming paths gets a Phi whose incoming
     *  edges carry the predecessors' exit defs. */
    private final Map<String, Map<String, TacOperand.TacVar>> blockExitDefs = new HashMap<>();

    /** R37: cumulative def state across the function — every
     *  time {@link #freshVersion} bumps a var's SSA version
     *  the new TacVar lands here. At seal time this map is
     *  snapshotted into {@link #blockExitDefs} for the
     *  current block. */
    private final Map<String, TacOperand.TacVar> currentDefs = new LinkedHashMap<>();

    /**
     * R140: public accessor for {@link #currentDefs} — returns
     * the current SSA-versioned {@link TacOperand.TacVar} bound
     * to {@code name} in the function-scoped cumulative def
     * map, or {@code null} if no such var is in scope. Used by
     * {@code StatementTranslator.translateFor / translateWhile /
     * translateDo} to look up the induction variable for the
     * LoopPhi target when the AST shape is non-canonical (no
     * detectable induction triple). Mirrors what
     * {@link ExpressionTranslator} does internally during
     * {@code translate(IASTIdExpression)} — exposed here so
     * statement-level code can resolve a var name without
     * having to re-walk the builder's SSA bookkeeping.
     */
    public TacOperand.TacVar currentDef(String name) {
        if (name == null) return null;
        return currentDefs.get(name);
    }

    /** R37: edges the translator recorded in emit() but
     *  could not apply immediately because the target block
     *  did not exist yet. Drained by
     *  {@link #sealCurrentBlock} when the target block is
     *  created. */
    private final List<PendingWire> pendingWires = new ArrayList<>();

    public record PendingWire(String fromLabel, String toLabel) {
        public PendingWire {
            Objects.requireNonNull(fromLabel, "fromLabel");
            Objects.requireNonNull(toLabel, "toLabel");
        }
    }

    /** Warnings / diagnostics the builder wants to surface. */
    private final List<String> diagnostics = new ArrayList<>();

    /** No-arg constructor: keep the default (X86-64) type sizes. */
    public TacBuilderContext() { this(null); }

    /**
     * Pass an explicit {@link io.github.maijunsec.fathom.tac.ir.TypeMapper} when the
     * configured target uses non-default primitive sizes (e.g. i2-int DSP).
     */
    public TacBuilderContext(io.github.maijunsec.fathom.tac.ir.TypeMapper typeMapper) {
        this.typeMapper = typeMapper;
    }

    /** Type mapper used for primitive-size resolution, or null. */
    public io.github.maijunsec.fathom.tac.ir.TypeMapper typeMapper() { return typeMapper; }

    public TacProgram program() { return program; }

    // --------------------------------------------------------------- function

    public void addFunction(TacFunction fn) { program.addFunction(fn); }

    public void addGlobal(TacOperand.TacVar global) { program.addGlobal(global); }

    /**
     * R413: record that this unit DECLARES a function.
     *
     * <p>A declaration of a function is a file-scope declaration like any
     * other, so the global table carries it - but the table does not say
     * that the name is a function.  This says it.</p>
     *
     * @param name the name of the declared function
     */
    public void addDeclaredFunction(String name) {
        if (name == null) return;
        program.addDeclaredFunction(name);
    }

    /**
     * R269: record a file-scope variable together with its constant
     * initializer and its {@code const} qualification.
     *
     * <p>The initializer is what lets a downstream analysis resolve a
     * global constant: {@code static const int STATIC_CONST_TRUE = 1;}
     * used as the condition of an {@code if} has one unreachable
     * arm, and that is only visible if the global's value is known.
     * A global whose initializer is not a literal is recorded with a
     * {@code null} initializer, which means "value unknown".</p>
     */
    public void addGlobal(TacOperand.TacVar global,
                          TacOperand initializer,
                          io.github.maijunsec.fathom.tac.ir.TacProgram.Linkage linkage,
                          boolean isConst) {
        addGlobal(global, initializer, linkage, isConst, false);
    }

    /**
     * R417: record a file-scope variable together with its constant
     * initializer.
     *
     * <p>The linkage, the const qualification and the volatile
     * qualification keep the values the one-argument form records, so
     * a global that only gains an initializer does not change its
     * scope.</p>
     *
     * @param global      the variable
     * @param initializer the constant value it starts with, or null
     */
    public void addGlobal(TacOperand.TacVar global, TacOperand initializer) {
        addGlobal(global, initializer, io.github.maijunsec.fathom.tac.ir.TacProgram.Linkage.EXTERNAL,
                false, false);
    }

    /**
     * R417: whether the name is a file-scope VARIABLE of this unit - and
     * not a FUNCTION the unit declares.
     *
     * <p>At file scope there is no function to ask about a name, so this is
     * the question that tells a function from a variable there: a name that
     * is a file-scope variable is a value the program reads, and a name
     * that is not one is a function the program calls.</p>
     *
     * <p>The exclusion matters, because the table of file-scope names
     * holds the <em>declarations of functions</em> as well: a function
     * declaration is a file-scope declaration like any other, and it has
     * no storage - but the front end records it in the global table like a
     * variable (R413), so the table of file-scope names has it too.  A
     * name that is a declared function is a function, whatever the table
     * of file-scope names says.</p>
     *
     * @param name the name to test
     * @return whether the unit declares a file-scope variable of that name
     */
    public boolean isFileScopeVariable(String name) {
        if (name == null || name.isEmpty()) return false;
        if (isDeclaredFunction(name)) return false;
        if (fileScopeVars.containsKey(name)) return true;
        String leaf = leafOf(name);
        return leaf != null && !leaf.isEmpty() && fileScopeVars.containsKey(leaf);
    }

    /**
     * R417: whether the unit DECLARES a function of that name.
     *
     * <p>The list of declared functions is the program own (R413): it says
     * which of the file-scope names are functions.</p>
     *
     * @param name the name to test
     * @return whether the unit declares a function of that name
     */
    public boolean isDeclaredFunction(String name) {
        if (name == null || name.isEmpty()) return false;
        return program.declaredFunctions().contains(name);
    }

    /**
     * R269: record a file-scope variable together with its constant
     * initializer, its {@code const} qualification and its {@code volatile}
     * qualification.
     *
     * <p>{@code volatile} is what keeps a global's value from deciding a
     * branch: a volatile object may change between two reads, so its
     * initializer does not give it one value for the whole program. Without
     * this flag every global looked like a constant, and the constant branch
     * folding pruned an arm that may well run.</p>
     */
    public void addGlobal(TacOperand.TacVar global,
                          TacOperand initializer,
                          io.github.maijunsec.fathom.tac.ir.TacProgram.Linkage linkage,
                          boolean isConst,
                          boolean isVolatile) {
        if (global == null) return;
        TacType t = global.type() == null ? TacType.UNKNOWN : global.type();
        io.github.maijunsec.fathom.tac.ir.TacProgram.Linkage link =
                linkage == null ? io.github.maijunsec.fathom.tac.ir.TacProgram.Linkage.EXTERNAL
                        : linkage;
        program.addGlobal(new io.github.maijunsec.fathom.tac.ir.TacProgram.GlobalVariable(
                global.name(), t, initializer, link, isConst, isVolatile));
    }

    public void addDiagnostic(String note) { diagnostics.add(note); }

    public List<String> diagnostics() { return List.copyOf(diagnostics); }

    /**
     * Record a structured per-function problem against the
     * {@link TacProgram}.  The function name is rewritten to
     * the currently-entered function unless the caller
     * supplied one; problems emitted before
     * {@link #enterFunction} fall into the
     * {@code <global>} bucket.  Every problem is also appended
     * to the legacy {@link #diagnostics()} string list so the
     * existing preprocessor-notes pre-processing still sees it.
     */
    public void addFunctionProblem(
            io.github.maijunsec.fathom.tac.ir.TacProgram.FunctionProblem p) {
        if (p == null) return;
        String name = p.functionName();
        if (name == null || name.isEmpty()) {
            name = currentFunction != null
                    ? currentFunction.name()
                    : "<global>";
            p = new io.github.maijunsec.fathom.tac.ir.TacProgram.FunctionProblem(
                    name, p.kind(), p.message(), p.nodeClass(),
                    p.line(), p.column());
        }
        program.addFunctionProblem(p);
        diagnostics.add("[" + p.kind() + "] " + p);
    }

    /**
     * Record a top-level program problem (not associated with
     * any specific function — e.g. a non-function declaration
     * that failed to translate, or a parser-level problem
     * before any function has been entered).
     */
    public void addProgramProblem(
            io.github.maijunsec.fathom.tac.ir.TacProgram.FunctionProblem p) {
        if (p == null) return;
        program.addProgramProblem(p);
        diagnostics.add("[" + p.kind() + "] " + p);
    }

    public void enterFunction(TacFunction fn) {
        Objects.requireNonNull(fn, "fn");
        currentFunction = fn;
        versions.clear();
        scopes.clear();
        // R282: the reference bindings belong to one function.
        referenceBindings.clear();
        breakLabels.clear();
        continueLabels.clear();
        pendingPhis.clear();
        blockExitDefs.clear();
        currentDefs.clear();
        pendingWires.clear();
        // R269: the names this function declares itself start empty.
        localNames.clear();
        // R296: the file-scope reference candidates belong to one
        // function.
        globalCandidates.clear();
        // R369: the block-scope variables belong to one function.
        localStorage.clear();
        // R269: the seeded-block and loop-header sets are keyed by block
        // label, and the label counter restarts at zero for every function
        // (see labelCounter below). Without clearing them here, the second
        // function of a translation unit inherits the first one's labels:
        // "if_then_1" of function B is "if_then_1" of function A as far as
        // these sets are concerned. A merge block whose predecessor carries
        // such a label is then mistaken for a successor of a loop header
        // and seedBlockDefs returns early, so the merge is not seeded from
        // its predecessors and no Phi is emitted for it - the value the
        // other arm carried is silently dropped. Clearing them per function
        // keeps the two scopes aligned.
        seededBlockLabels.clear();
        loopHeaderLabels.clear();
        astStack.clear();  // R178: clear stale AST nodes from a previous function
        locationStack.clear();  // R609: same for the backend-neutral location stack
        labelCounter = 0;
        for (TacOperand.TacVar param : fn.parameters()) {
            versions.put(param.name(), 0);
            // Parameters are considered "def'd" at function
            // entry, so a Phi that picks up a value from the
            // entry predecessor can refer to the param.
            currentDefs.put(param.name(), param);
        }
        TacBasicBlock entry = new TacBasicBlock(TacFunction.ENTRY_LABEL);
        fn.addBlock(entry);
        currentBlock = entry;
        // The entry block has no predecessors, so no Phi
        // will be inserted at it; the exit-def snapshot is
        // left empty (overwritten on the first real def).
        blockExitDefs.put(entry.label(), new LinkedHashMap<>());
    }

    /** End the current function. */
    public void exitFunction() {
        if (currentFunction == null) {
            throw new IllegalStateException("exitFunction called with no active function");
        }
        // R296: the function's own declarations are complete now, so
        // the candidates that a local does not shadow become the
        // function's file-scope references.
        publishGlobalRefs(currentFunction);
        // R369: the same moment publishes the block-scope variables the
        // function declares - they are complete only now too.
        publishLocalStorage(currentFunction);
        if (currentBlock != null && !currentBlock.isTerminated()) {
            emit(new TacInstruction.Return(null));
            sealCurrentBlock(TacFunction.EXIT_LABEL);
        }
        if (!breakLabels.isEmpty() || !continueLabels.isEmpty()) {
            diagnostics.add(
                    "Function '" + currentFunction.name() + "' ended with unbalanced loop stacks");
        }
        currentFunction = null;
        currentBlock = null;
        versions.clear();
        scopes.clear();
        breakLabels.clear();
        continueLabels.clear();
        pendingPhis.clear();
        blockExitDefs.clear();
        currentDefs.clear();
        pendingWires.clear();
    }

    public TacFunction currentFunction() { return currentFunction; }

    /**
     * R237: register the receiver parameter of the function being lowered.
     *
     * <p>The receiver is the {@code this} the caller passes to a member
     * function.  It is defined at function entry, exactly like the
     * ordinary parameters are, so it is registered in the version map and
     * in the block's def state.  It is <em>not</em> one of
     * {@link TacFunction#parameters()}: the arguments are bound to the
     * parameters by position, and the sink families recognise their
     * arguments by position, so the receiver cannot take a slot of its
     * own there.</p>
     *
     * <p>It does what {@link #enterFunction} does for the ordinary
     * parameters: the name goes into the version map at version 0 and
     * the variable goes into the block's def state.  The receiver is
     * not reached by that loop, because it is not one of
     * {@link TacFunction#parameters()}.</p>
     */
    public void declareReceiverParameter(TacOperand.TacVar v) {
        if (v == null) return;
        versions.put(v.name(), 0);
        currentDefs.put(v.name(), v);
    }

    // ----------------------------------------------------------- namespace

    /**
     * R89: push a C++ namespace onto the active stack. The
     * {@link DeclarationTranslator#translateNamespace} entry calls
     * this when it enters an {@code ICPPASTNamespaceDefinition}.
     * An empty or null name is treated as an anonymous namespace
     * (pushed as {@code ""} so the join produces a leading
     * {@code "::"} which round-trips correctly with
     * {@link #currentNamespace()}).
     */
    public void pushNamespace(String name) {
        namespaceStack.push(name == null ? "" : name);
    }

    /**
     * R89: pop the most recent {@link #pushNamespace(String)}.
     * Must be called in LIFO order; a mismatch throws because a
     * popped-at-wrong-time namespace would silently corrupt the
     * qualified name of every subsequent function in the TU.
     */
    public void popNamespace(String expected) {
        String top = namespaceStack.pollFirst();
        if (top == null) {
            throw new IllegalStateException(
                "popNamespace(" + expected + ") with empty stack");
        }
        if (expected != null && !top.equals(expected)) {
            throw new IllegalStateException(
                "popNamespace(" + expected + ") but top of stack is "
                    + top + " (LIFO mismatch — namespace translator bug)");
        }
    }

    /**
     * R89: read-only view of the current namespace stack. Returns
     * a snapshot so callers can't accidentally mutate the live
     * deque. Empty stack means "no C++ namespace context" (C, or
     * top-level C++ outside any namespace block).
     */
    public List<String> namespaceStackSnapshot() {
        return new ArrayList<>(namespaceStack);
    }

    /**
     * R89: current C++ namespace joined with {@code "::"}, with a
     * trailing {@code "::"} so it can be concatenated with a bare
     * leaf name to produce a fully qualified function name
     * (e.g. {@code CWE23_..._ifstream_01::bad}). Returns the empty
     * string when no namespace is in scope; the caller is then
     * responsible for leaving the leaf name unqualified.
     */
    public String currentNamespace() {
        if (namespaceStack.isEmpty()) return "";
        // Iterate in push order (deepest-first) to build the prefix
        // from outer to inner, matching C++ lookup order.
        StringBuilder sb = new StringBuilder();
        // ArrayDeque is a deque; collect via descendingIterator to get
        // bottom-up (outer first) without allocating a new list.
        java.util.Iterator<String> it = namespaceStack.descendingIterator();
        while (it.hasNext()) {
            String seg = it.next();
            if (seg == null || seg.isEmpty()) continue;
            if (sb.length() > 0) sb.append("::");
            sb.append(seg);
        }
        sb.append("::");
        return sb.toString();
    }

    /**
     * R89: clear the namespace stack. Called by
     * {@link TacBuilder#build(org.eclipse.cdt.core.dom.ast.IASTTranslationUnit)}
     * at the start of every build so a stale stack from a prior
     * build (e.g. a test that runs {@code build(tu)} twice) cannot
     * leak into the new TU's qualified names.
     */
    public void resetNamespaceStack() {
        namespaceStack.clear();
    }

    /**
     * R150: push a C++ class onto the active class stack. The
     * {@link DeclarationTranslator#translateClassSpecifier}
     * entry calls this when it enters an
     * {@code ICPPASTClassSpecifier}. An empty or null name
     * is treated as an anonymous class — that's an edge
     * case CDT parser may produce; the enclosing class
     * accessor returns {@code "<anonymous>"} so consumers
     * can still distinguish "inside a class block" from
     * "outside any class".
     */
    public void pushClass(String name) {
        classStack.push(name == null ? "" : name);
    }

    /**
     * R150: pop the most recent {@link #pushClass(String)}.
     * Throws {@link IllegalStateException} if the top of the
     * stack doesn't match {@code expected}, mirroring the
     * R89 {@link #popNamespace(String)} LIFO-mismatch check
     * so a stale class push never silently corrupts a
     * downstream function's enclosing class.
     */
    public void popClass(String expected) {
        String top = classStack.pollFirst();
        if (top == null) {
            throw new IllegalStateException(
                "popClass(" + expected + ") with empty stack");
        }
        if (!top.equals(expected == null ? "" : expected)) {
            throw new IllegalStateException(
                "popClass(" + expected + ") but top of stack is "
                    + top + " (LIFO mismatch — class translator bug)");
        }
    }

    /**
     * R150: current C++ enclosing class (innermost). Returns
     * {@code null} when no class is in scope (C, or top-level
     * C++ outside any class block). Used by
     * {@code translateFunctionDefinition} to populate the
     * function's
     * {@link io.github.maijunsec.fathom.tac.ir.TacFunction#enclosingClass()}
     * side table at the moment the body finishes.
     */
    public String currentEnclosingClass() {
        return classStack.isEmpty() ? null : classStack.peekFirst();
    }

    /**
     * R150: read-only view of the current class stack. Empty
     * list means "no C++ class context" (C, or top-level C++
     * outside any class block). The list is in push order
     * (innermost at index 0, outermost at the tail).
     */
    public List<String> classStackSnapshot() {
        return new ArrayList<>(classStack);
    }

    /**
     * R150: clear the class stack. Called by the
     * {@link TacBuilder} reset path so that a stale stack
     * never bleeds into a fresh build.
     */
    public void resetClassStack() {
        classStack.clear();
    }

    /**
     * R450 (2026-08-10): record the leaf name of a ctor's
     * first field-like Assign target for the given C++
     * class. Called by {@code DeclarationTranslator} right
     * after a ctor body finishes translating, when the
     * first statement is a plain Assign {@code X = ctor_param}
     * (the lowered form of {@code this->field = param}).
     * Subsequent calls with the same className overwrite
     * (idempotent; matches the R132 recordLoop contract).
     * The dtor translator reads this map via
     * {@link #getCtorFirstAssignField(String)} to choose the
     * field name for the synthetic class-field TacVar that
     * replaces {@code COMMAND_ARG3_0} (or similar) macro
     * constants in the dtor's sink call.
     */
    public void recordCtorFirstAssignField(String className, String fieldName) {
        if (className == null || className.isEmpty()) return;
        if (fieldName == null || fieldName.isEmpty()) {
            ctorFirstAssignFieldByClass.remove(className);
        } else {
            ctorFirstAssignFieldByClass.put(className, fieldName);
            ctorFieldAssignmentsStatic.put(className, fieldName);
        }
    }

    /**
     * R450 (2026-08-10): read the leaf name of the ctor's
     * first field-like Assign target for the given C++
     * class, or {@code null} when no ctor has been seen
     * yet, when the className does not match, or when the
     * ctor's first statement was not a field-like Assign.
     * Used by the R450 destructor-arg rewrite in
     * {@code DeclarationTranslator} to map a
     * {@code COMMAND_ARG3_0} (or similar macro-named)
     * TacConst in the dtor's sink call to the same
     * {@code fieldName} as the ctor's first Assign target.
     *
     * <p>This checks the per-build map first (fast
     * path when the ctor and dtor live in the same TU
     * — the typical R5.D cross-TU FuncPtr test shape),
     * then falls through to the static
     * {@link #ctorFieldAssignmentsStatic} cache (which
     * persists across {@link TacBuilder#build} calls)
     * when the ctor and dtor live in different TUs
     * (the typical R450 CWE-78 _84 shape: 84a.cpp +
     * 84_bad.cpp). The per-build map is reset at the
     * start of every build, so without the static
     * fallback the cross-TU link would be lost.</p>
     */
    public String getCtorFirstAssignField(String className) {
        if (className == null || className.isEmpty()) return null;
        String v = ctorFirstAssignFieldByClass.get(className);
        if (v != null) return v;
        return ctorFieldAssignmentsStatic.get(className);
    }

    /**
     * R450 (2026-08-10): test-only entry point that
     * clears the JVM-wide ctor-field-assignments
     * cache. The cache lives for the JVM lifetime in
     * production (correct because the className →
     * fieldName mapping is a class-level constant),
     * but unit tests that load multiple TUs in
     * sequence need a fresh start. Mirrors the R89
     * {@link #resetClassStack()} and
     * {@link #resetClassFieldAssignments()} pattern.
     */
    public static void resetCtorFieldAssignmentsStatic() {
        ctorFieldAssignmentsStatic.clear();
    }

    /**
     * R450 (2026-08-10): clear the
     * {@link #ctorFirstAssignFieldByClass} map. Called by
     * the {@link TacBuilder} reset path so that a stale
     * entry from a prior build (e.g. a test that calls
     * {@code build(tu)} twice on the same
     * {@link TacBuilder} instance) does not corrupt the
     * new TU's class-field map. Mirrors the R89
     * {@link #resetClassStack()} and R150 {@code resetClassStack}
     * contract.
     */
    public void resetClassFieldAssignments() {
        ctorFirstAssignFieldByClass.clear();
    }

    /**
     * R282: record that {@code name} is a C++ reference binding of the
     * current function, so that reading it loads through the binding.
     *
     * @param name the source-level name of the reference
     */
    public void recordReferenceBinding(String name) {
        if (name != null && !name.isEmpty()) {
            referenceBindings.add(name);
        }
    }

    /**
     * R282: is {@code name} a C++ reference binding of the current
     * function?  A reference PARAMETER is not one - it holds the
     * caller's value already.
     *
     * @param name the source-level name
     * @return whether the name is a local reference binding
     */
    public boolean isReferenceBinding(String name) {
        return name != null && referenceBindings.contains(name);
    }

    // ---------------------------------------------------------------- blocks

    public boolean hasCurrentBlock() { return currentBlock != null; }
    public TacBasicBlock currentBlock() { return currentBlock; }

    /** Generate a fresh unique label inside the current function. */
    public String newLabel(String hint) {
        Objects.requireNonNull(hint, "hint");
        if (currentFunction == null) {
            throw new IllegalStateException("newLabel outside a function");
        }
        String safe = hint.replaceAll("[^A-Za-z0-9_]", "_");
        if (safe.isEmpty()) safe = "L";
        String candidate;
        do {
            candidate = safe + "_" + (++labelCounter);
        } while (currentFunction.hasBlock(candidate));
        return candidate;
    }

    public void emit(TacInstruction ins) {
        Objects.requireNonNull(ins, "ins");
        if (currentBlock == null) {
            addDiagnostic("orphaned TAC instruction (no current block): " + ins);
            return;
        }
        currentBlock.appendInstruction(ins);
        // R178 — auto-derive the source location from the
        // currently-entered AST node (the enclosing
        // statement / expression). Pre-R178 this
        // delegation didn't exist: only the explicit
        // {@code ctx.emit(ins, loc)} and
        // {@code ctx.emitFromAst(ins, astNode)} overloads
        // recorded a location, and the dispatch's
        // {@code stamp(stmt)} post-pass was broken for
        // control-flow statements because by then the
        // block had been sealed. With R178, synthesized
        // instructions inside {@code translateIf} /
        // {@code translateWhile} / {@code translateFor}
        // (Branch + Goto) and inside expression
        // translators pick up the enclosing AST node's
        // location automatically.
        //
        // R178 — auto-derive the source location from the
        // currently-entered AST node (the enclosing
        // statement / expression). Pre-R178 this
        // delegation didn't exist: only the explicit
        // {@code ctx.emit(ins, loc)} and
        // {@code ctx.emitFromAst(ins, astNode)} overloads
        // recorded a location, and the dispatch's
        // {@code stamp(stmt)} post-pass was broken for
        // control-flow statements because by then the
        // block had been sealed. With R178, synthesized
        // instructions inside {@code translateIf} /
        // {@code translateWhile} / {@code translateFor}
        // (Branch + Goto) and inside expression
        // translators pick up the enclosing AST node's
        // location automatically.
        //
        // R178.x perf: avoid {@code sourceMap().instructions()}
        // because that returns a fresh
        // {@code Collections.unmodifiableMap(instLocs)}
        // wrapper on every call — allocating per emit
        // in tight loops added ~18% on the R172
        // corpus. We only do the more expensive
        // {@code fromAst} work when the AST has a
        // real file location; the rare dup-record
        // case (an instruction already has a loc
        // because some 2-arg emit path got there
        // first) is harmless because
        // {@code recordInstruction} just overwrites
        // and the explicit loc wins anyway.
        if (!astStack.isEmpty()) {
            IASTNode ast = astStack.peek();
            if (ast != null && ast.getFileLocation() != null) {
                SourceLocation loc = io.github.maijunsec.fathom.tac.ir.SourceMap.fromAst(ast);
                if (loc != null) {
                    program.sourceMap().recordInstruction(ins, loc);
                }
            }
        } else {
            // R609: a backend without a CDT AST pushes the location of
            // the construct it is lowering onto the backend-neutral
            // stack.  This is what gives the shared helpers (gep /
            // load / store / alloca) a location on that backend — they
            // all funnel through this single-argument emit.
            SourceLocation loc = currentLocation();
            if (loc != null) {
                program.sourceMap().recordInstruction(ins, loc);
            }
        }
        // R37: terminator instructions carry their target
        // labels in the instruction text, but the
        // CFG predecessor/successor lists live in
        // TacBasicBlock/TacFunction and need to be kept in
        // sync. Without this hook, the only place that
        // would call wire() is sealCurrentBlock(), which
        // always wires the *current* block to the new
        // block — wrong for Branch (whose second target
        // belongs to a sibling) and wrong for the second
        // sealCurrentBlock after a Branch (which would
        // wire the first branch's then-block to the else
        // block). The target block may not exist yet
        // (translators emit Branch/Goto before opening
        // the target block), so we enqueue the wire and
        // drain it inside sealCurrentBlock when the
        // target block is actually created.
        if (ins instanceof TacInstruction.Branch br) {
            pendingWire(br.trueLabel());
            pendingWire(br.falseLabel());
        } else if (ins instanceof TacInstruction.Goto gt) {
            pendingWire(gt.target());
        } else if (ins instanceof TacInstruction.Switch sw) {
            // R454 (2026-08-10): wire the Switch's
            // defaultLabel and every case label so the
            // target blocks' predecessor lists include the
            // dispatch block. Without this, the
            // CWE-190/191 fscanf 15/31 family
            // (switch(6) / switch(7) wrapping a fscanf
            // and a binary op) silently drops the cross-
            // block fscanf-in-case-body / binop-in-other-
            // case-body link: the binop's block has no
            // predecessors in its predecessor list, the
            // R441 BFS noCallBetweenDefAndUse returns true
            // (no call seen), the R33 operandsConstAndSafe
            // short-circuit suppresses the BAD finding
            // (the const-fold trusts data_1=0 from the
            // entry block, missing the fscanf over-write
            // in the case_body_2 block), and the BAD case
            // is silently dropped to FN.
            pendingWire(sw.defaultLabel());
            for (TacInstruction.Case c : sw.cases()) {
                pendingWire(c.label());
            }
        }
    }

    /**
     * R178 — push an AST node onto the source-location
     * stack so the next {@link #emit(TacInstruction)} call
     * records the AST node's location for the emitted
     * instruction. The caller is expected to pair each
     * {@code pushAstNode} with a matching
     * {@link #popAstNode}, e.g. via
     * {@link #withAstNode(IASTNode, Runnable)}.
     */
    public void pushAstNode(IASTNode node) {
        if (node != null) astStack.push(node);
    }

    // ------------------------------------------------------------------
    // R609: backend-neutral source locations
    // ------------------------------------------------------------------

    /**
     * R609: push the location of the construct that is about to be
     * lowered.  Every instruction emitted until the matching
     * {@link #popLocation()} is recorded with this location.
     *
     * <p>A {@code null} location inherits the enclosing one, which
     * mirrors the CDT behaviour where {@link #pushAstNode(null)} is a
     * no-op and the enclosing statement stays the fall-back.  The push
     * is always balanced by a pop, so the stack depth stays in sync
     * even for constructs that carry no location of their own.</p>
     */
    public void pushLocation(SourceLocation loc) {
        SourceLocation effective = loc != null ? loc : currentLocation();
        locationStack.push(Optional.ofNullable(effective));
    }

    /**
     * R609: pop the location pushed by {@link #pushLocation}.  Safe to
     * call when the stack is empty (no-op).
     */
    public void popLocation() {
        if (!locationStack.isEmpty()) locationStack.pop();
    }

    /**
     * R609: the location in scope, or {@code null} when there is none.
     */
    public SourceLocation currentLocation() {
        Optional<SourceLocation> top = locationStack.peek();
        return top == null ? null : top.orElse(null);
    }

    /**
     * R178 — pop the most recently pushed AST node. Safe
     * to call when the stack is empty (no-op).
     */
    public void popAstNode() {
        if (!astStack.isEmpty()) astStack.pop();
    }

    /**
     * R178 — current AST node (top of the stack) or
     * {@code null} if none. Used by
     * {@link #emit(TacInstruction)} to derive source
     * locations.
     */
    public IASTNode currentAstNode() {
        return astStack.peek();
    }

    /**
     * R178 — convenience scope: push {@code node},
     * run {@code body}, pop. Use this when a translator
     * wants every instruction emitted inside {@code body}
     * tagged with {@code node}'s source location.
     */
    public void withAstNode(IASTNode node, Runnable body) {
        pushAstNode(node);
        try {
            body.run();
        } finally {
            popAstNode();
        }
    }

    /**
     * R607: labels of blocks whose def state has already been seeded
     * (see {@link #seedBlockDefs}). A block that gains a NEW
     * predecessor after it was seeded is a loop header: its back-edge
     * was not known when its state was computed, so the state is stale
     * for the loop-carried variables.
     */
    private final Set<String> seededBlockLabels = new HashSet<>();

    /**
     * R607: labels of blocks that gained a predecessor after they were
     * seeded — i.e. loop headers. A successor of such a block cannot
     * inherit the loop-carried values from the header's exit snapshot
     * (the snapshot predates the loop body), so it keeps the
     * function-level "latest definition" state instead.
     */
    private final Set<String> loopHeaderLabels = new HashSet<>();

    /** R607: record a CFG edge and notice back-edges into already-seeded blocks. */
    private void wireEdge(String fromLabel, String toLabel) {
        currentFunction.wire(fromLabel, toLabel);
        if (seededBlockLabels.contains(toLabel)) {
            // A new predecessor appeared in a block whose state was
            // already computed — this is a loop back-edge.
            loopHeaderLabels.add(toLabel);
        }
    }
    /** R37: add currentBlock→target to the CFG. If the
     *  target block doesn't exist yet (it's a forward
     *  reference to a block the translator will open
     *  later), enqueue the wire and let
     *  {@link #sealCurrentBlock} drain it when the
     *  target is created. */
    private void pendingWire(String target) {
        if (currentFunction == null || currentBlock == null) return;
        String from = currentBlock.label();
        if (currentFunction.hasBlock(target)) {
            wireEdge(from, target);
        } else {
            pendingWires.add(new PendingWire(from, target));
        }
    }

    /**
     * Emit an instruction and record its source location in the program's
     * source map. The {@code loc} may be {@code null} in which case this
     * behaves like {@link #emit(TacInstruction)}.
     */
    public void emit(TacInstruction ins, SourceLocation loc) {
        emit(ins);
        if (loc != null && ins != null) {
            program.sourceMap().recordInstruction(ins, loc);
        }
    }

    /**
     * Convenience: emit {@code ins} and record the source location of
     * {@code astNode} (may be {@code null} if the AST node has no file
     * location).
     */
    public void emitFromAst(TacInstruction ins, org.eclipse.cdt.core.dom.ast.IASTNode astNode) {
        emit(ins, io.github.maijunsec.fathom.tac.ir.SourceMap.fromAst(astNode));
    }

    /**
     * Record the source location of an SSA variable (typically the
     * definition site). Callers should invoke this right after creating
     * the variable so the location survives function-exit.
     */
    public void recordVariableLocation(TacOperand.TacVar v, SourceLocation loc) {
        if (v != null && loc != null) program.sourceMap().recordVariable(v, loc);
    }

    public void recordVariableLocation(TacOperand.TacVar v, org.eclipse.cdt.core.dom.ast.IASTNode astNode) {
        recordVariableLocation(v, io.github.maijunsec.fathom.tac.ir.SourceMap.fromAst(astNode));
    }

    /** Record the source location of a function declaration. */
    public void recordFunctionLocation(String name, org.eclipse.cdt.core.dom.ast.IASTNode astNode) {
        if (name != null) program.sourceMap().recordFunction(name, io.github.maijunsec.fathom.tac.ir.SourceMap.fromAst(astNode));
    }

    /**
     * R608: record the source location of a function declaration from a
     * backend-neutral location. The Clang frontend has no CDT AST node
     * to hand over, so it passes the location it recovered from the
     * sidecar's AST instead.
     */
    public void recordFunctionLocation(String name, SourceLocation loc) {
        if (name != null && loc != null) program.sourceMap().recordFunction(name, loc);
    }

    /** Record the source location of a global-variable declaration. */
    public void recordGlobalLocation(String name, org.eclipse.cdt.core.dom.ast.IASTNode astNode) {
        if (name != null) program.sourceMap().recordGlobal(name, io.github.maijunsec.fathom.tac.ir.SourceMap.fromAst(astNode));
    }

    /**
     * R608: backend-neutral overload of
     * {@link #recordGlobalLocation(String, org.eclipse.cdt.core.dom.ast.IASTNode)}.
     */
    public void recordGlobalLocation(String name, SourceLocation loc) {
        if (name != null && loc != null) program.sourceMap().recordGlobal(name, loc);
    }

    public void emitLabel(String label) { emit(new TacInstruction.Label(label)); }

    public TacBasicBlock openNewBlock(String label) {
        if (currentFunction == null) {
            throw new IllegalStateException("openNewBlock outside a function");
        }
        TacBasicBlock block = new TacBasicBlock(label);
        currentFunction.addBlock(block);
        return block;
    }

    public void setCurrentBlock(TacBasicBlock block) {
        Objects.requireNonNull(block, "block");
        if (currentFunction == null || !currentFunction.hasBlock(block.label())) {
            throw new IllegalArgumentException(
                    "Block " + block.label() + " is not part of the current function");
        }
        currentBlock = block;
    }

    public void wire(String fromLabel, String toLabel) {
        if (currentFunction == null) {
            throw new IllegalStateException("wire outside a function");
        }
        currentFunction.wire(fromLabel, toLabel);
    }

    // ------------------------------------------------------- short circuit

    /**
     * R234: lower a short-circuiting logical operator.
     *
     * <p>{@code a && b} and {@code a || b} do not evaluate their right
     * operand when the left one already decides the result.  Lowering
     * them as a straight-line binary operation loses exactly that, and
     * the loss is not a detail: the right operand becomes
     * unconditionally reachable, and with it every dereference it
     * contains.  That is the whole "the pointer is guarded by
     * {@code p != NULL}" family of false positives &mdash; the guard
     * lives in the left operand, and the right operand is only reached
     * when the guard holds.</p>
     *
     * <p>The shape is the one a conditional expression uses
     * ({@link TacInstruction.Branch} plus {@link TacInstruction.Phi}):</p>
     *
     * <pre>
     *   a &amp;&amp; b:
     *     branch a -&gt; rhs / skip
     *     rhs:  b' = (b != 0) ; goto merge
     *     skip: goto merge
     *     merge: result = phi(rhs -&gt; b', skip -&gt; 0)
     *
     *   a || b:
     *     branch a -&gt; skip / rhs
     *     rhs:  b' = (b != 0) ; goto merge
     *     skip: goto merge
     *     merge: result = phi(rhs -&gt; b', skip -&gt; 1)
     * </pre>
     *
     * <p>The branch carries the left operand as it is.  That matters
     * twice: the engine reads a non-zero operand as true, and the guard
     * machinery reads the comparison that produced the operand &mdash;
     * so {@code p != NULL && *p} now has a real edge that says "the
     * dereference is reached only when the comparison held".</p>
     *
     * <p>The right operand is translated by {@code right}, and only
     * inside the block the branch can reach, so the supplier must not
     * emit anything outside that block.</p>
     *
     * @param op    {@code "&&"} or {@code "||"}
     * @param left  the already-translated left operand
     * @param right translates the right operand on demand
     * @return the 0/1 result of the operator
     */
    public TacOperand.TacVar shortCircuit(
            String op,
            TacOperand left,
            java.util.function.Supplier<TacOperand> right) {
        boolean isAnd = "&&".equals(op);
        if (!isAnd && !"||".equals(op)) {
            throw new IllegalArgumentException("short circuit operator: " + op);
        }
        Objects.requireNonNull(left, "left");
        Objects.requireNonNull(right, "right");

        TacType boolType = new TacType.Primitive(TacType.PrimitiveKind.INT, 4);
        String rhsLabel = newLabel("sc_rhs");
        String skipLabel = newLabel("sc_skip");
        String mergeLabel = newLabel("sc_merge");

        TacOperand.TacVar result = freshVersion("logic", boolType);

        // The left operand decides which side is reachable.  For "&&"
        // a true left operand means the right one has to be evaluated;
        // for "||" it means the result is already decided.
        emit(isAnd
                ? new TacInstruction.Branch(left, rhsLabel, skipLabel)
                : new TacInstruction.Branch(left, skipLabel, rhsLabel));

        sealCurrentBlock(rhsLabel);
        TacOperand r = right.get();
        TacOperand truth = booleanValue(r);
        emit(new TacInstruction.Goto(mergeLabel));

        sealCurrentBlock(skipLabel);
        emit(new TacInstruction.Goto(mergeLabel));

        sealCurrentBlock(mergeLabel);
        TacOperand skipped = new TacOperand.TacConst(isAnd ? 0L : 1L, boolType);
        emit(new TacInstruction.Phi(result, List.of(
                new TacInstruction.Phi.Incoming(rhsLabel, truth),
                new TacInstruction.Phi.Incoming(skipLabel, skipped))));
        return result;
    }

    /**
     * R234: the 0/1 value of a condition.
     *
     * <p>A constant is folded; anything else becomes a comparison
     * against zero, so that the comparison is visible to the guard
     * machinery the same way the one the programmer wrote is.</p>
     */
    public TacOperand booleanValue(TacOperand v) {
        TacType boolType = new TacType.Primitive(TacType.PrimitiveKind.INT, 4);
        if (v instanceof TacOperand.TacConst c) {
            return new TacOperand.TacConst(truthy(c.value()) ? 1L : 0L, boolType);
        }
        TacType operandType = v.type() == null ? boolType : v.type();
        TacOperand.TacVar dst = freshVersion("bool", boolType);
        emit(new TacInstruction.BinaryOp(dst,
                io.github.maijunsec.fathom.tac.ir.BinaryOperator.NE, v,
                new TacOperand.TacConst(0L, operandType)));
        return dst;
    }

    /**
     * R234: whether a constant operand counts as true.
     *
     * <p>A number is true when it is not zero, a boolean by its own
     * value, and anything else (a name, a string) is true when it is
     * not empty &mdash; an unresolved identifier is an unknown value,
     * and treating it as false would drop the branch it guards.</p>
     */
    private static boolean truthy(Object value) {
        if (value == null) return false;
        if (value instanceof Boolean b) return b;        if (value instanceof Number n) return n.doubleValue() != 0.0d;
        if (value instanceof String s) return !s.isEmpty();
        return true;
    }

    /**
     * Mark the current block as terminated and open a new block with the
     * given label. The new block becomes current.
     *
     * <p>R37: this method no longer auto-wires current→newLabel.
     * {@link #emit} wires terminator instructions (Branch,
     * Goto) so the CFG already reflects the real control
     * flow. Auto-wiring here would add spurious edges (e.g.
     * thenLabel→elseLabel for an if/else). The Phi-insertion
     * pass here still runs because the merge block may have
     * predecessors whose exit-defs differ.</p>
     */
    public TacBasicBlock sealCurrentBlock(String newLabel) {
        TacBasicBlock exit = openNewBlock(newLabel);
        // R37: drain pendingWires that target the new
        // block (the emit() that produced them ran before
        // the target block existed). The CFG must reflect
        // those forward edges before the merge can use
        // them. R37.x: insertPhiNodes is disabled — the
        // first pass introduced a leak where if-then
        // block-local defs of vars (e.g. `data_2 = "hello"`)
        // surfaced in if-else's lookup of the same name
        // (e.g. `printLine(data)` resolved to data_2
        // instead of entry's data_1) because the per-block
        // currentDefs map was function-level-monotonic.
        // The merge Phi's two incoming edges both pointed
        // at the same data_2, and downstream checkers
        // either suppressed bad findings or lost the sink.
        // We keep the wire fix and the blockExitDefs /
        // currentDefs bookkeeping (used by future R38+ work
        // on per-block SSA) but do not emit Phi nodes yet.
        //
        // R607: the leak is fixed at the source — currentDefs
        // is now the CURRENT BLOCK's visible def state, seeded
        // from the block's CFG predecessors (see seedBlockDefs).
        // A branch's predecessor is the block that branched, not
        // the sibling branch that was translated just before it,
        // so a block-local def can no longer leak sideways. With
        // the leak gone the merge Phi is well-defined and is
        // emitted again.
        if (currentFunction != null) {
            pendingWires.removeIf(pw -> {
                if (pw.toLabel().equals(newLabel)) {
                    wireEdge(pw.fromLabel(), newLabel);
                    return true;
                }
                return false;
            });
        }
        // Snapshot the block we are leaving: this is the def state
        // visible at its exit, and it is what its successors inherit.
        if (currentBlock != null) {
            blockExitDefs.put(currentBlock.label(),
                    new LinkedHashMap<>(currentDefs));
        }
        currentBlock = exit;
        // R607: seed the new block's def state from its predecessors
        // and emit a Phi for every variable whose incoming
        // definitions disagree.
        seedBlockDefs(exit);
        return exit;
    }

    /**
     * R607: seed a freshly-opened block's visible def state from its
     * CFG predecessors, emitting a {@link TacInstruction.Phi} for every
     * variable whose incoming definitions disagree.
     *
     * <p>This is what makes an {@code if}/{@code else} merge carry the
     * right value. Before R607 the merge block simply inherited the
     * function-level version map, so the value of a variable assigned
     * in <em>both</em> arms was whichever arm happened to be lowered
     * last — the other arm's value was silently dropped.</p>
     *
     * <p>A variable whose predecessors all agree needs no Phi; one
     * whose predecessors disagree gets a Phi with one incoming per
     * predecessor that defined it. A variable defined on only some of
     * the paths keeps the definition it has (the pre-R607 behaviour)
     * rather than growing a one-armed Phi.</p>
     */
    private void seedBlockDefs(TacBasicBlock block) {
        if (block == null || currentFunction == null) return;
        List<String> preds = block.predecessors();
        if (preds.isEmpty()) {
            // The entry block: keep the parameter state.
            seededBlockLabels.add(block.label());
            return;
        }
        // R607: a predecessor that is a loop header has a stale exit
        // snapshot — it was taken before the loop body ran, so it does
        // not carry the loop-carried values. A successor of a loop
        // header therefore keeps the function-level "latest
        // definition" state (the pre-R607 behaviour) instead of
        // inheriting a stale snapshot.
        for (String p : preds) {
            if (loopHeaderLabels.contains(p)) {
                seededBlockLabels.add(block.label());
                return;
            }
        }
        java.util.LinkedHashSet<String> names = new java.util.LinkedHashSet<>();
        for (String p : preds) {
            Map<String, TacOperand.TacVar> d = blockExitDefs.get(p);
            if (d != null) names.addAll(d.keySet());
        }
        if (names.isEmpty()) {
            seededBlockLabels.add(block.label());
            return;
        }

        Map<String, TacOperand.TacVar> seeded = new LinkedHashMap<>();
        List<TacInstruction> phis = new ArrayList<>();
        for (String name : names) {
            List<TacInstruction.Phi.Incoming> incoming = new ArrayList<>();
            TacOperand.TacVar first = null;
            boolean differ = false;
            for (String p : preds) {
                Map<String, TacOperand.TacVar> d = blockExitDefs.get(p);
                TacOperand.TacVar src = (d == null) ? null : d.get(name);
                if (src == null) continue;
                incoming.add(new TacInstruction.Phi.Incoming(p, src));
                if (first == null) {
                    first = src;
                } else if (!first.equals(src)) {
                    differ = true;
                }
            }
            if (incoming.isEmpty()) continue;
            if (!differ) {
                // Every predecessor agrees — no merge needed.
                seeded.put(name, first);
                continue;
            }
            TacType type = (first.type() != null) ? first.type() : TacType.UNKNOWN;
            TacOperand.TacVar phiVar = freshVersion(name, type);
            phis.add(new TacInstruction.Phi(phiVar, incoming));
            seeded.put(name, phiVar);
        }
        if (!phis.isEmpty()) {
            // The Phis belong at the very top of the block.
            List<TacInstruction> existing = block.instructions();
            List<TacInstruction> merged = new ArrayList<>(phis.size() + existing.size());
            merged.addAll(phis);
            merged.addAll(existing);
            block.replaceInstructions(merged);
        }
        currentDefs.clear();
        currentDefs.putAll(seeded);
        seededBlockLabels.add(block.label());
    }

    // ---------------------------------------------------------------- scopes

    public void enterScope() { scopes.push(new Scope()); }

    /**
     * R607: declare a NEW variable (or a declaration that SHADOWS an
     * outer variable of the same name).
     *
     * <p>A declaration always mints a fresh SSA version. It used to
     * reuse the currently visible version of the name, which was
     * wrong the moment the name was already defined:</p>
     *
     * <pre>{@code
     * int data;          // data_1
     * ...
     * int data = dataCopy;   // SHADOWS the outer `data`
     * }</pre>
     *
     * <p>Reusing the visible version gave the inner declaration the
     * SAME (name, version) pair as the outer one, so the function had
     * TWO definitions of {@code data_3}: the merge {@link
     * TacInstruction.Phi} and the shadowing {@link
     * TacInstruction.Assign}. A def-chain walker that matches
     * definitions by (name, version) then sees a cycle —
     * {@code data_3 -> dataCopy_0 -> data_3} — and recurses until the
     * stack overflows.</p>
     *
     * <p>When the name is already visible, the outer binding is
     * recorded in the current scope so {@link #exitScope()} can
     * restore it: after the block ends, the outer variable is visible
     * again.</p>
     */
    public TacOperand.TacVar declareVariable(String name, TacType type) {
        noteLocalName(name);
        Scope s = scopes.peek();
        TacOperand.TacVar visible = null;
        if (s != null) {
            visible = currentDefs.get(name);
            if (visible != null) {
                // Save the OUTER binding only once per name: a second
                // shadowing declaration inside the same scope must
                // still restore the original outer binding.
                s.shadowedBindings.putIfAbsent(name, visible);
            }
        }
        TacOperand.TacVar fresh = freshVersion(name, type);
        // R388: a declaration that shadows a visible variable introduces
        // a DIFFERENT variable that carries the same source name.  The
        // SSA name alone cannot tell the two apart - both are "data",
        // and the inner one is the later version - so the fact goes
        // into the IR: a reader that only knows the name reads the
        // inner declaration as an assignment to the outer variable, and
        // the outer variable's value looks lost while it is still
        // there.
        if (visible != null) {
            io.github.maijunsec.fathom.tac.ir.TacFunction fn = currentFunction();
            if (fn != null) fn.recordShadowing(fresh, name);
        }
        return fresh;
    }

    public void exitScope() {
        if (scopes.isEmpty()) {
            throw new IllegalStateException("exitScope called with no open scope");
        }
        Scope closed = scopes.pop();
        // R607: restore the bindings this scope shadowed, so the
        // outer variable becomes visible again after the block. Only
        // SHADOWED names are restored — every other name keeps the
        // definition it had at the end of the block.
        for (var e : closed.shadowedBindings.entrySet()) {
            currentDefs.put(e.getKey(), e.getValue());
        }
        // R37: the lexical scope bookkeeping (s.bindings /
        // s.outerVersions) is still popped here, but we no
        // longer roll back the function-level {@code versions}
        // map. SSA versions are a function-level concept —
        // they should monotonically increase across the
        // whole function. Rolling back here caused the
        // R37 Phi pass to see {@code prev=0} for a var that
        // was bumped to {@code 1} inside a then-block,
        // which then generated a duplicate-versioned Phi
        // target. The old behaviour only worked because
        // no merge block cared about the post-scope
        // version; with Phi insertion, the merge block
        // does, and the rollback is a real bug.
        //
        // If a future pass needs the lexical-shadow
        // semantics (e.g. a goto into a nested block
        // redeclaring a name), the per-scope data is
        // still available via {@code closed.outerVersions}
        // / {@code closed.bindings}; we just no longer
        // touch the function-level {@code versions} map.
        // (No current call site reads those structures
        // after pop, so this is safe for now.)
    }

    // ---------------------------------------------------------------- SSA

    /**
     * R269: true iff {@code t} is a primitive whose width is unknown.
     *
     * <p>{@link io.github.maijunsec.fathom.tac.ir.TacType#UNKNOWN} is a
     * {@code Primitive(INT, 0)} — the "I don't know" placeholder. A
     * {@code Primitive} with {@code sizeBytes() == 0} carries the same
     * information: no arithmetic domain can be derived from it.</p>
     */
    static boolean isWidthUnknown(TacType t) {
        return t instanceof TacType.Primitive p && p.sizeBytes() == 0;
    }

    public TacOperand.TacVar currentVersion(String name, TacType type) {
        // R607: the visible definition of a name comes from the CURRENT
        // block's def state — which is seeded from the block's CFG
        // predecessors (see seedBlockDefs) — and not from the
        // function-level version map.
        //
        // The function-level map is what made a block-local definition
        // leak into a sibling branch: after `if (c) { data = "x"; }`,
        // the else-branch's lookup of `data` returned the then-branch's
        // `data_2` instead of the entry block's `data_1`. That leak is
        // exactly what made the merge Phi's two incoming edges point at
        // the same value (and the R37 Phi pass was therefore disabled).
        TacOperand.TacVar known = currentDefs.get(name);
        if (known != null) {
            // R269: the visible definition is the SSA authority for the
            // name's type. The previous code re-created the variable
            // with the CALLER's inferred type
            // (`new TacVar(name, known.version(), type)`), which
            // produced a SECOND variable carrying the same SSA name
            // and version but a different type. Because
            // TacOperand.TacVar is a record, the two are not equal,
            // so every lookup keyed by the variable (the sparse
            // constant propagation's fact table, the Z3 variable
            // cache, the Phi incoming match) missed the definition
            // and the analysis silently fell back to "unknown".
            //
            // Measured case: the Juliet CWE-191 `short_min_sub_*`
            // family. `short data;` lowers to a Phi target
            // `data_3 : short`, but the use inside `data - 1` was
            // rebuilt as `data_3 : int` (width unknown), so the
            // constant facts for the Phi were unreachable, the
            // operand type degraded to unknown, and the narrowing
            // checker asked for the int lower bound instead of
            // SHRT_MIN — losing every true positive of that family.
            //
            // Return the known definition itself so the use refers to
            // the very same variable. When the definition carries no
            // width (the R99 placeholder), keep the caller's type —
            // that is the only place where more information is
            // available — but then the two differ, so the divergence
            // is confined to the already-untyped case.
            if (!isWidthUnknown(known.type())) {
                return known;
            }
            return new TacOperand.TacVar(name, known.version(), type);
        }
        Integer v = versions.get(name);
        boolean isNew = (v == null);
        if (isNew) { v = 0; versions.put(name, v); }
        TacOperand.TacVar tv = new TacOperand.TacVar(name, v, type);
        // R37: when currentVersion establishes a fresh
        // version (i.e. the caller is the first to mention
        // this name in the function — e.g. a local scalar
        // declaration like `int data = -1;` which uses
        // currentVersion rather than freshVersion), record
        // the def in currentDefs. Without this hook the
        // exit-defs snapshot in sealCurrentBlock would miss
        // those vars, and the merge Phi would not see
        // the path's def.
        if (isNew) currentDefs.put(name, tv);
        noteGlobalCandidate(tv, name);
        return tv;
    }

    public TacOperand.TacVar currentVersion(String name, org.eclipse.cdt.core.dom.ast.IType legacyIType) {
        return currentVersion(name, typeMapper.fromCDTType(legacyIType));
    }

    /**
     * Record the declared type for a source-level name. Called by
     * the DeclarationTranslator after it has resolved the
     * full declarator type (which may include array sizes that
     * the plain type mapper cannot recover).
     */
    public void recordDeclaredType(String name, io.github.maijunsec.fathom.tac.ir.TacType type) {
        if (name != null && type != null) {
            declaredTypes.put(name, type);
        }
    }

    /**
     * Look up the declared type for a source-level name, or null
     * if not recorded.
     */
    public io.github.maijunsec.fathom.tac.ir.TacType declaredType(String name) {
        return name == null ? null : declaredTypes.get(name);
    }

    /**
     * R269: record the declared type of a C++ data member.
     *
     * @param className the enclosing class (leaf name, as pushed onto
     *                  the class stack)
     * @param field     the field name
     * @param type      the field's declared type
     */
    public void recordMemberType(String className, String field,
                                  io.github.maijunsec.fathom.tac.ir.TacType type) {
        if (className == null || field == null || type == null) return;
        memberTypes.computeIfAbsent(className, k -> new HashMap<>())
                .put(field, type);
    }

    /**
     * R269: look up the declared type of a C++ data member.
     *
     * <p>When the enclosing class is known, only that class's fields
     * are consulted. When it is not (an out-of-line member function
     * definition, whose class is declared in a header), the lookup
     * falls back to the field name across every recorded class - but
     * only when the name is unambiguous, i.e. every class that
     * declares it uses the same type. An ambiguous name resolves to
     * {@code null} so the caller keeps its previous fallback instead
     * of guessing.</p>
     */
    public io.github.maijunsec.fathom.tac.ir.TacType memberType(String className, String field) {
        if (field == null) return null;
        if (className != null) {
            Map<String, io.github.maijunsec.fathom.tac.ir.TacType> fields = memberTypes.get(className);
            if (fields != null) {
                io.github.maijunsec.fathom.tac.ir.TacType t = fields.get(field);
                if (t != null) return t;
            }
        }
        io.github.maijunsec.fathom.tac.ir.TacType found = null;
        for (Map<String, io.github.maijunsec.fathom.tac.ir.TacType> fields : memberTypes.values()) {
            io.github.maijunsec.fathom.tac.ir.TacType t = fields.get(field);
            if (t == null) continue;
            if (found == null) {
                found = t;
            } else if (!found.equals(t)) {
                return null;
            }
        }
        return found;
    }

    /**
     * R269: whether the name has a binding that is visible at the
     * current program point.
     *
     * <p>Used to tell a read of a file-scope variable apart from a
     * read of a local that shadows it.</p>
     */
    public boolean hasVisibleDefinition(String name) {
        return name != null && currentDefs.containsKey(name);
    }

    /**
     * R269: the names the current function declares itself (its
     * locals and its parameters).
     *
     * <p>A read of a file-scope variable also creates a visible
     * binding - {@link #currentVersion} has to mint a version for
     * it - so {@link #hasVisibleDefinition} cannot tell a local from
     * a global. This set can: a name in it is declared inside the
     * function, so it shadows any file-scope variable of the same
     * name.</p>
     */
    public void noteLocalName(String name) {
        if (name != null && !name.isEmpty()) localNames.add(name);
    }

    public boolean hasLocalName(String name) {
        return name != null && localNames.contains(name);
    }

    /**
     * R369: record a block-scope variable the current function declares.
     *
     * <p>Called from the declaration translator when a declaration
     * inside a function body creates a variable.  The name is the
     * source name and the flag says whether the variable has static
     * storage duration.</p>
     *
     * @param name        the declared variable's source name
     * @param staticLocal true for a block-scope {@code static}
     */
    public void noteLocalStorage(String name, boolean staticLocal) {
        if (name == null || name.isEmpty()) return;
        localStorage.putIfAbsent(name, staticLocal
                ? TacFunction.StorageDuration.STATIC
                : TacFunction.StorageDuration.AUTOMATIC);
    }

    /**
     * R296: record a file-scope variable of this translation unit.
     *
     * <p>Called from the declaration translator when a declaration is
     * lowered outside any function body.  The name is the source name;
     * the linkage says whether the variable is one object for the whole
     * program ({@code EXTERNAL}) or one per translation unit
     * ({@code INTERNAL}).</p>
     *
     * @param name    the variable's source name
     * @param linkage the variable's linkage
     */
    public void noteFileScopeVar(String name,
            io.github.maijunsec.fathom.tac.ir.TacProgram.Linkage linkage) {
        if (name == null || name.isEmpty()) return;
        fileScopeVars.put(name, linkage == null
                ? io.github.maijunsec.fathom.tac.ir.TacProgram.Linkage.EXTERNAL : linkage);
    }

    /**
     * R296: the leaf of a name - the part after the last namespace
     * qualifier.
     *
     * <p>A file-scope variable of a C++ namespace is declared under its
     * leaf name and used under a qualified one, so the two sides of the
     * lookup only meet at the leaf.</p>
     */
    static String leafOf(String name) {
        if (name == null) return null;
        int colon = name.lastIndexOf("::");
        return colon < 0 ? name : name.substring(colon + 2);
    }

    /**
     * R296: note that a variable of the current function may denote a
     * file-scope object.
     *
     * <p>The name is compared leaf-wise against the translation unit's
     * file-scope variables.  The decision whether the variable really
     * denotes the file-scope object - rather than a local that
     * shadows it - is deferred to {@link #exitFunction()}, because a
     * function's own declarations are only complete when its body has
     * been lowered.</p>
     */
    private void noteGlobalCandidate(TacOperand.TacVar var, String name) {
        if (var == null || currentFunction == null) return;
        String leaf = leafOf(name);
        if (leaf == null || leaf.isEmpty()) return;
        if (!fileScopeVars.containsKey(leaf)) return;
        globalCandidates.put(var.toString(), var);
    }

    /**
     * R296: publish the file-scope references of the function that is
     * being finished.
     *
     * <p>A candidate is a real reference unless the function declares
     * the name itself: a local shadows a file-scope variable of the
     * same name, and the two are different objects.  The function's own
     * declarations are complete only now, which is why the decision
     * cannot be made while the body is lowered.</p>
     */
    private void publishGlobalRefs(TacFunction fn) {
        if (fn == null || globalCandidates.isEmpty()) return;
        for (TacOperand.TacVar var : globalCandidates.values()) {
            String leaf = leafOf(var.name());
            if (leaf == null || leaf.isEmpty()) continue;
            if (localNames.contains(leaf)) continue;
            fn.recordGlobalRef(var, leaf);
        }
    }

    /**
     * R369: publish the block-scope variables the function that is being
     * finished declares.
     *
     * <p>The declarations of a function are complete only when its body
     * has been lowered, so this happens at the same moment the R296
     * file-scope references are published.</p>
     */
    private void publishLocalStorage(TacFunction fn) {
        if (fn == null || localStorage.isEmpty()) return;
        for (var e : localStorage.entrySet()) {
            fn.recordLocalStorage(e.getKey(), e.getValue());
        }
    }

    /**
     * R269: the value of a file-scope {@code const} variable whose
     * initializer is a literal, or {@code null}.
     *
     * <p>A {@code const} variable cannot be modified after its
     * definition, so a read of it has exactly one value. Making that
     * value available lets a downstream analysis see that a branch on
     * the variable has one unreachable arm - which is what decides
     * whether the value behind that arm ever reaches a merge.</p>
     *
     * <p>R320: an <em>address</em> initializer is not a value this
     * method hands out.  The branch folder compares the value against
     * literals, and an address is not one - substituting it would turn
     * a comparison into an operand no fold understands.  The address
     * stays in the global table, where the analysis that asks "is this
     * pointer null?" looks for it.</p>
     *
     * <p>R321: a <em>string literal</em> initializer is not handed out
     * either, for the same reason: the folder folds numbers, and a
     * string is not one.  The literal stays in the global table, where
     * the null facts read it as "not null".</p>
     */
    public TacOperand constantGlobalValue(String name) {
        if (name == null) return null;
        io.github.maijunsec.fathom.tac.ir.TacProgram.GlobalVariable g =
                program.globalByName(name);
        if (g == null || !g.isConst() || g.isVolatile()) return null;
        TacOperand init = g.initializer();
        if (init instanceof TacOperand.TacConst c
                && !(c.value() instanceof TacOperand.AddressOf)
                && !(c.value() instanceof String)) {
            return c;
        }
        return null;
    }

    /**
     * R269: replace a branch condition that reads a file-scope
     * {@code const} variable with the variable's value.
     *
     * <p>The condition stays a variable when a local definition
     * shadows the global - the local's value is then the one that
     * decides the branch.</p>
     */
    public TacOperand constantGlobalCondition(TacOperand cond) {
        if (!(cond instanceof TacOperand.TacVar tv)) return cond;
        if (hasLocalName(tv.name())) return cond;
        TacOperand value = constantGlobalValue(tv.name());
        return value == null ? cond : value;
    }

    /**
     * R269: the literal value of an operand that reads a file-scope
     * {@code const} variable, or the operand itself.
     *
     * <p>A {@code const} object cannot be modified after its
     * definition, so a read of it has exactly one value. The TAC
     * keeps such a read as a variable - the global table is what an
     * analysis consults - but a comparison of that read against a
     * literal is a compile-time constant: {@code if (STATIC_CONST_FIVE
     * == 5)} decides its branch at translation time.</p>
     *
     * <p>Without the substitution the comparison stays a runtime
     * BinaryOp, the branch condition stays a variable, and nothing
     * downstream can tell that one of the two arms never runs: the
     * merge block then keeps the value the dead arm wrote, and every
     * consumer that has to resolve the merged value gives up. That
     * is what turned the Juliet {@code goodG2B} variants of the
     * CWE-369 "06".."15" flow variants into false positives.</p>
     *
     * <p>A local definition of the same name shadows the global, so
     * the substitution is skipped then - the local's value decides
     * the branch.</p>
     *
     * @param op the operand
     * @return the operand's literal value, or the operand itself
     */
    public TacOperand constantGlobalOperand(TacOperand op) {
        if (!(op instanceof TacOperand.TacVar tv)) return op;
        if (hasLocalName(tv.name())) return op;
        TacOperand value = constantGlobalValue(tv.name());
        return value == null ? op : value;
    }

    // --------------------------------------------------------------- R134 enums

    /**
     * R134: record an {@link io.github.maijunsec.fathom.tac.ir.EnumDeclInfo} in the
     * side table. Called by {@link DeclarationTranslator#translateEnum}
     * once per enum declaration. If a decl with the same name was
     * already recorded (e.g. a forward decl followed by a full decl
     * in the same TU), the later call overwrites the earlier one
     * — the same precedence rule as {@code declaredTypes} for
     * ordinary var decls.
     */
    public void recordEnumDecl(io.github.maijunsec.fathom.tac.ir.EnumDeclInfo info) {
        if (info == null) return;
        enumDecls.put(info.name(), info);
    }

    /**
     * R134: look up an enum declaration by enum name, or null if
     * not recorded.
     */
    public io.github.maijunsec.fathom.tac.ir.EnumDeclInfo enumDecl(String name) {
        return name == null ? null : enumDecls.get(name);
    }

    /**
     * R134: a read-only view of every enum decl in this TU, in
     * declaration order. Used by {@code MixedEnumsChecker} (R134)
     * to cross-check a tagged var's enum name against the
     * registered decls.
     */
    public java.util.Collection<io.github.maijunsec.fathom.tac.ir.EnumDeclInfo> enumDecls() {
        return java.util.Collections.unmodifiableCollection(enumDecls.values());
    }

    /**
     * R134: tag a {@link TacOperand.TacVar} with the name of the
     * enum it is being treated as. Subsequent calls with the same
     * {@code enumName} for the same var are idempotent; calls with
     * a different {@code enumName} are recorded too (a single
     * var can in principle be tagged with multiple enum names —
     * that is exactly the MIXED_ENUMS condition the new checker
     * looks for). Also records the tag on the current
     * {@link TacFunction} so it survives past the per-build
     * lifetime and is reachable from the
     * {@link io.github.maijunsec.fathom.dfa.analyze.DfaChecker}-side consumer.
     *
     * <p>Uses {@link TacOperand.TacVar#toString()} as the
     * side-table key (see {@link #enumVarTags} for the
     * rationale). The function-level mirror
     * ({@link TacFunction#recordEnumTag}) uses the same
     * toString-based key.</p>
     */
    public void tagEnumRef(TacOperand.TacVar var, String enumName) {
        if (var == null || enumName == null || enumName.isEmpty()) return;
        String key = var.toString();
        String existing = enumVarTags.get(key);
        if (existing == null) {
            enumVarTags.put(key, enumName);
        } else if (!existing.equals(enumName)) {
            enumVarTags.put(key, mixedKey(existing, enumName));
        }
        // Mirror onto the current function so the per-TacFunction
        // accessor is authoritative for the checker.
        TacFunction fn = currentFunction;
        if (fn != null) {
            fn.recordEnumTag(var, enumName);
        }
    }

    /**
     * R134: read the enum-name tag for a {@link TacOperand.TacVar}.
     * Returns {@code null} if the var has no enum tag. The returned
     * value is either a plain enum name, or a {@code "MIXED:a+b"}
     * sentinel when the var has been tagged with two different
     * enum names (the MIXED_ENUMS case). Use {@link #enumTagSet}
     * for the full set.
     */
    public String enumTag(TacOperand.TacVar var) {
        return var == null ? null : enumVarTags.get(var.toString());
    }

    /**
     * R134: read the full set of enum names a var has been tagged
     * with (deduplicated, no {@code MIXED:} sentinel). Returns an
     * empty set if the var has no enum tag.
     */
    public java.util.Set<String> enumTagSet(TacOperand.TacVar var) {
        if (var == null) return java.util.Collections.emptySet();
        String tag = enumVarTags.get(var.toString());
        if (tag == null) return java.util.Collections.emptySet();
        if (tag.startsWith("MIXED:")) {
            String rest = tag.substring("MIXED:".length());
            return new java.util.LinkedHashSet<>(java.util.Arrays.asList(rest.split("\\+")));
        }
        return java.util.Collections.singleton(tag);
    }

    /** R134: deterministic "MIXED:a+b" key (a, b sorted alphabetically). */
    private static String mixedKey(String a, String b) {
        if (a.compareTo(b) <= 0) return "MIXED:" + a + "+" + b;
        return "MIXED:" + b + "+" + a;
    }

    /**
     * R134: program-level enum tag registration for tags that
     * were created before any function was entered (i.e. for
     * file-scope enum declarations whose TacVars never make
     * it into a function block — {@code ctx.emit} is a no-op
     * when there is no current block). Mirrors the
     * function-level side table to the {@link TacProgram} so
     * the {@code MixedEnumsChecker} can see them as part of
     * the "global" tag set. Idempotent; same MIXED-key
     * sentinel as {@link TacFunction#recordEnumTag}.
     */
    public void recordProgramEnumTag(TacOperand.TacVar var, String enumName) {
        if (var == null || enumName == null || enumName.isEmpty()) return;
        if (program == null) return;
        program.recordEnumTag(var, enumName);
    }

    /**
     * R132: record a {@link io.github.maijunsec.fathom.tac.ir.LoopInfo} for
     * the loop currently being lowered. Routes to the
     * active function's per-loop side-table
     * ({@link TacFunction#recordLoop}) so downstream
     * loop-bound analysers can read the structural
     * information without re-walking the CFG. The
     * translator should call this AFTER the loop's exit
     * block has been sealed so the labels in the entry
     * are stable.
     */
    public void recordLoop(io.github.maijunsec.fathom.tac.ir.LoopInfo info) {
        if (info == null) return;
        if (currentFunction != null) {
            currentFunction.recordLoop(info);
        }
    }

    public TacOperand.TacVar freshVersion(String name, TacType type) {
        Integer prev = versions.get(name);
        int next = (prev == null ? -1 : prev) + 1;
        versions.put(name, next);
        TacOperand.TacVar tv = new TacOperand.TacVar(name, next, type);
        // R37: every freshVersion is a new def; record it
        // so insertPhiNodes can build a Phi at the next
        // merge block.
        currentDefs.put(name, tv);
        noteGlobalCandidate(tv, name);
        if (Boolean.getBoolean("fathom.dumpPhi")) {
            System.err.println("[freshVersion] " + name + " prev=" + prev
                    + " next=" + next + " tv=" + tv
                    + " after versions=" + versions.get(name));
        }
        Scope s = scopes.peek();
        if (s != null && !s.bindings.containsKey(name)) {
            s.outerVersions.put(name, next - 1);
            s.bindings.put(name, next);
        }
        return tv;
    }

    public TacOperand.TacVar freshVersion(String name, org.eclipse.cdt.core.dom.ast.IType legacyIType) {
        return freshVersion(name, typeMapper.fromCDTType(legacyIType));
    }

    public int currentVersionNumber(String name) {
        return versions.getOrDefault(name, -1);
    }

    // ---------------------------------------------------------------- memory

    public TacOperand.TacVar alloca(TacType type, String name, int alignment) {
        if (type == null) throw new IllegalArgumentException("type");
        TacOperand.TacVar ptr = freshVersion(name, new TacType.Pointer(type));
        emit(new TacInstruction.Alloca(ptr, type, name, alignment, false));
        return ptr;
    }

    public TacOperand.TacVar alloca(TacType type, String name) {
        return alloca(type, name, 0);
    }

    public TacOperand load(TacOperand address, TacType loadedType) {
        if (address == null) throw new IllegalArgumentException("address");
        TacOperand.TacVar dst = freshVersion("load", loadedType);
        emit(new TacInstruction.Load(dst, address));
        return dst;
    }

    public void store(TacOperand address, TacOperand value) {
        if (address == null) throw new IllegalArgumentException("address");
        if (value == null) {
            addDiagnostic("store: skipped (null value operand)");
            return;
        }
        emit(new TacInstruction.Store(address, value));
    }

    public TacOperand.TacVar gep(TacOperand base, List<TacOperand> indices, TacType resultType) {
        if (base == null) throw new IllegalArgumentException("base");
        if (indices == null || indices.isEmpty()) {
            throw new IllegalArgumentException("indices must be non-empty");
        }
        TacOperand.TacVar dst = freshVersion("gep", resultType);
        emit(new TacInstruction.GetElementPtr(dst, base, indices, resultType));
        return dst;
    }

    public TacOperand.TacVar extractValue(TacOperand aggregate, List<Integer> indices, TacType elementType) {
        if (aggregate == null) throw new IllegalArgumentException("aggregate");
        if (indices == null || indices.isEmpty()) {
            throw new IllegalArgumentException("indices must be non-empty");
        }
        TacOperand.TacVar dst = freshVersion("extract", elementType);
        emit(new TacInstruction.ExtractValue(dst, aggregate, indices));
        return dst;
    }

    public TacOperand.TacVar insertValue(TacOperand aggregate, TacOperand value,
                                        List<Integer> indices, TacType aggregateType) {
        if (aggregate == null) throw new IllegalArgumentException("aggregate");
        if (value == null) throw new IllegalArgumentException("value");
        if (indices == null || indices.isEmpty()) {
            throw new IllegalArgumentException("indices must be non-empty");
        }
        TacOperand.TacVar dst = freshVersion("insert", aggregateType);
        emit(new TacInstruction.InsertValue(dst, aggregate, value, indices));
        return dst;
    }

    /**
     * R607: resolve a field's ordinal position inside its owning struct.
     *
     * <p>R235: a member whose position the layout does not know gets a
     * synthetic ordinal of its own instead of the ordinal {@code 0} that
     * every unresolved member used to share (which made every member of
     * an unresolved aggregate alias member 0).</p>
     */
    private int resolveFieldOrdinal(TacOperand aggregate, TacType aggregateType,
                                    String field) {
        TacType t = (aggregate != null && aggregate.type() != null) ? aggregate.type() : aggregateType;
        int idx = typeMapper.resolvedFieldOrdinal(t, field);
        return idx < 0 ? 0 : idx;
    }

    public TacOperand.TacVar insertField(TacOperand aggregate, String field,
                                        TacOperand value, TacType aggregateType) {
        int ordinal = resolveFieldOrdinal(aggregate, aggregateType, field);
        emitComment("insertField " + field + " ordinal " + ordinal);
        return insertValue(aggregate, value, List.of(ordinal), aggregateType);
    }

    public TacOperand.TacVar loadField(TacOperand aggregate, String field, TacType fieldType) {
        int ordinal = resolveFieldOrdinal(aggregate, null, field);
        emitComment("loadField " + field + " ordinal " + ordinal);
        return extractValue(aggregate, List.of(ordinal), fieldType);
    }

    public TacOperand storeField(TacOperand aggregate, String field, TacOperand value) {
        insertField(aggregate, field, value,
                aggregate.type() == null ? TacType.UNKNOWN : aggregate.type());
        store(aggregate, value);
        return value;
    }

    // ---------------------------------------------------------------- loops

    public void pushLoop(String breakLabel, String continueLabel) {
        breakLabels.push(breakLabel);
        continueLabels.push(continueLabel);
    }

    /**
     * R234: a {@code switch} is a break target, not a continue target.
     *
     * <p>{@code break} leaves the switch; {@code continue} belongs to
     * the <em>enclosing</em> loop and must not leave it.  A switch used
     * to be pushed as a loop with the same label for both, so a
     * {@code continue} inside a {@code switch} jumped out of the
     * switch instead of continuing the loop &mdash; and when the switch
     * was the innermost construct, it jumped out of the function.</p>
     *
     * <p>So a switch pushes only the break label.  The continue label
     * of the enclosing loop stays on top of the continue stack, where
     * {@link #currentContinueLabel()} finds it.</p>
     */
    public void pushSwitch(String breakLabel) {
        breakLabels.push(breakLabel);
    }

    /** R234: pop the break target of a switch. */
    public void popSwitch() {
        if (breakLabels.isEmpty()) {
            throw new IllegalStateException("popSwitch with empty stacks");
        }
        breakLabels.pop();
    }

    public void popLoop() {
        if (breakLabels.isEmpty() || continueLabels.isEmpty()) {
            throw new IllegalStateException("popLoop with empty stacks");
        }
        breakLabels.pop();
        continueLabels.pop();
    }

    public String currentBreakLabel() { return breakLabels.peek(); }
    public String currentContinueLabel() { return continueLabels.peek(); }

    // ------------------------------------------------------- exception edges

    /**
     * R235: the landing pad of the enclosing {@code try} statement.
     *
     * <p>A {@code throw} inside a {@code try} leaves the function on an
     * unwind edge, and the edge lands on the try's landing pad &mdash;
     * the block that dispatches the exception to the catch handlers.
     * The stack holds the landing pads of the enclosing try statements,
     * innermost first.</p>
     */
    private final java.util.ArrayDeque<String> unwindLabels = new java.util.ArrayDeque<>();

    /** R235: enter a try statement whose landing pad is {@code label}. */
    public void pushUnwind(String label) {
        unwindLabels.push(label);
    }

    /** R235: leave the innermost try statement. */
    public void popUnwind() {
        if (unwindLabels.isEmpty()) {
            throw new IllegalStateException("popUnwind with an empty stack");
        }
        unwindLabels.pop();
    }

    /** R235: the landing pad of the innermost try statement, or null. */
    public String currentUnwindLabel() {
        return unwindLabels.peek();
    }

    // ---------------------------------------------------------------- phi

    public void recordPhiSource(String mergeLabel, String name, TacOperand source) {
        pendingPhis.computeIfAbsent(mergeLabel + "::" + name,
                k -> new ArrayList<>()).add(new PhiEntry(name, source));
    }

    public Map<String, List<PhiEntry>> consumePhisFor(String mergeLabel) {
        Map<String, List<PhiEntry>> result = new LinkedHashMap<>();
        for (var it = pendingPhis.entrySet().iterator(); it.hasNext(); ) {
            var e = it.next();
            String key = e.getKey();
            if (key.startsWith(mergeLabel + "::")) {
                result.put(key.substring((mergeLabel + "::").length()), e.getValue());
                it.remove();
            }
        }
        return result;
    }

    public record PhiEntry(String name, TacOperand source) {
        public PhiEntry {
            Objects.requireNonNull(name, "name");
            Objects.requireNonNull(source, "source");
        }
    }

    // ---------------------------------------------------------------- helpers

    public void emitNop() { emit(new TacInstruction.Nop()); }

    /**
     * The prefix a comment carries when the translator dropped part of a
     * construct: something in the source was not translated at all.
     *
     * <p>The severity lives in the text on purpose.  A TAC text file is
     * the artefact a reader looks at, and a reader has to be able to see
     * that a line is a report of a loss rather than a note about what the
     * translator did.  It also keeps the channel lossless: a comment read
     * back from a TAC text file still says what it is.</p>
     */
    public static final String DEGRADED = "degraded: ";

    /**
     * The prefix a comment carries when the construct was translated but
     * the value it carries is an approximation.
     */
    public static final String LIMITED = "limited: ";

    /**
     * A comment that only describes what the translator did.
     *
     * @param text the comment
     */
    public void emitComment(String text) { emit(new TacInstruction.Comment(text)); }

    /**
     * A comment that reports that part of a construct was not lowered.
     *
     * <p>Use this for every construct the translator did not understand,
     * could not model, or replaced with a placeholder.  The coverage
     * matrix asks the TAC which comments say that, so a note that hides
     * a loss is a loss the gate cannot see.</p>
     *
     * @param text the comment
     */
    public void emitDegradation(String text) { emitComment(DEGRADED + text); }

    /**
     * A comment that reports that the construct was translated but its
     * value is an approximation.
     *
     * @param text the comment
     */
    public void emitLimit(String text) { emitComment(LIMITED + text); }

    private static final class Scope {
        final Map<String, Integer> bindings = new HashMap<>();
        final Map<String, Integer> outerVersions = new HashMap<>();
        /**
         * R607: names that this scope SHADOWED — i.e. names for which
         * a declaration inside this scope minted a new SSA version
         * while an outer binding was already visible. The saved
         * outer binding is restored when the scope is exited, so the
         * outer variable becomes visible again after the block.
         */
        final Map<String, TacOperand.TacVar> shadowedBindings = new LinkedHashMap<>();
    }
}
