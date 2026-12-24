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
package io.github.maijunsec.fathom.dfa.checkers.memory;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;

import io.github.maijunsec.fathom.dfa.analyze.pointer.AddressCells;
import io.github.maijunsec.fathom.dfa.analyze.pointer.AddressOfResolver;
import io.github.maijunsec.fathom.dfa.analyze.ContainerElements;
import io.github.maijunsec.fathom.dfa.analyze.CheckerContext;
import io.github.maijunsec.fathom.dfa.analyze.CfgLiveness;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.dfa.analyze.pointer.GlobalVarScopes;
import io.github.maijunsec.fathom.dfa.analyze.MemberCalls;
import io.github.maijunsec.fathom.dfa.analyze.pointer.MemoryOps;
import io.github.maijunsec.fathom.dfa.analyze.pointer.PointerOffsets;
import io.github.maijunsec.fathom.dfa.analyze.ParamPath;
import io.github.maijunsec.fathom.dfa.analyze.ParamReads;
import io.github.maijunsec.fathom.dfa.analyze.pointer.StorageScopes;
import io.github.maijunsec.fathom.dfa.cg.ReceiverAllocation;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.TUCatalogEntry;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.dfa.analyze.CalleeTargets;
import io.github.maijunsec.fathom.dfa.analyze.CommonKinds;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.reporter.format.Severity;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;

/**
 * CWE-590 / CWE-761 / CWE-762: free of non-heap memory / wrong offset
 * / allocator mismatch.
 *
 * <h3>Strategy (v1 + R84)</h3>
 *
 * <p>Track the "allocation kind" of each pointer:</p>
 *
 * <ul>
 *   <li>{@code MALLOC}: a {@code Call} into the glibc allocator
 *       (alloc family: {@code malloc, calloc, realloc, strdup, ...}) or
 *       C++ {@code new/new[]}.</li>
 *   <li>{@code STACK}: a {@code Call} into the stack family
 *       ({@code alloca}) or a C-style {@code TacInstruction.Alloca}.</li>
 *   <li>{@code STATIC}: everything else (globals / parameters).</li>
 *   <li>{@code NEW}: C++ {@code new T} (scalar, non-array).</li>
 *   <li>{@code NEW_ARRAY}: C++ {@code new T[]} (array form).</li>
 * </ul>
 *
 * <h4>R84: C++ delete / delete[] ambiguity</h4>
 *
 * <p>The C++ TAC builder lowers both {@code delete} and {@code delete[]}
 * to {@link TacInstruction.Free} without preserving the bracket suffix.
 * This makes the form ambiguous at the IR level. R84 takes a
 * conservative split:</p>
 *
 * <ul>
 *   <li>{@code Free} on a {@code MALLOC}/{@code calloc}/{@code realloc}
 *       pointer is <em>always</em> a mismatch: C/C++ require
 *       {@code free()} for those, not {@code delete}/{@code delete[]}.</li>
 *   <li>{@code Free} on a {@code NEW} / {@code NEW_ARRAY} pointer is
 *       ambiguous (could be the correct {@code delete}/{@code delete[]},
 *       or the wrong one). R84 does <em>not</em> flag this case — the
 *       source-level distinction is lost at the IR boundary, and
 *       flagging would create false positives on the G2B Juliet
 *       variants ({@code new[]} + {@code delete[]}, which is correct).</li>
 *   <li>{@code Call} to {@code free} on a {@code NEW}/{@code NEW_ARRAY}
 *       pointer is a mismatch (C++ requires {@code delete}/{@code delete[]}).</li>
 *   <li>{@code Call} to {@code operator delete[]} on a {@code MALLOC}/
 *       {@code NEW} (non-array) pointer is a mismatch.</li>
 *   <li>{@code Call} to {@code operator delete} (no {@code []}) on a
 *       {@code NEW_ARRAY} pointer is a mismatch.</li>
 *   <li>{@code Free}/{@code Call} on a {@code STACK} / {@code STATIC}
 *       pointer is the CWE-590 case ("free of non-heap memory").</li>
 * </ul>
 *
 * <h4>R291: the delete / delete[] form is no longer lost</h4>
 *
 * <p>R291 keeps the bracket on {@link TacInstruction.Free}
 * ({@code arrayForm}) and marks an array allocation in the
 * {@link TacInstruction.Alloc} type name, so the two allocation forms
 * and the two release forms can be compared:</p>
 *
 * <ul>
 *   <li>{@code delete[]} on a scalar {@code new T} is a mismatch.</li>
 *   <li>{@code delete} on an array {@code new T[]} is a mismatch.</li>
 *   <li>{@code delete} on a scalar {@code new T} and {@code delete[]}
 *       on an array {@code new T[]} are the correct pairings and stay
 *       silent.</li>
 * </ul>
 *
 * <p>R291 also propagates the allocation kind across a call boundary:
 * a caller that hands a heap pointer to a callee tells the callee which
 * allocator owns it, so a {@code delete} of a {@code malloc} pointer
 * (or a {@code free} of a {@code new} pointer) is visible even when
 * the allocation and the release sit in different functions.</p>
 *
 * <h4>R294: a function pointer, and a C++ reference parameter</h4>
 *
 * <p>Two shapes of call were still invisible to the cross-function
 * view:</p>
 *
 * <ul>
 *   <li>a call through a <b>function pointer</b> names a variable, and
 *       the IR carries the function it points at as a string constant
 *       ({@code funcPtr = "badSink"}).  Resolving the pointer makes
 *       the call site reach the function it really calls - the Juliet
 *       CWE-762 flows 44 and 65 are that shape.</li>
 *   <li>a C++ <b>reference parameter</b> is the caller's own variable,
 *       so an assignment to it inside the callee changes what the
 *       caller holds.  The front end keeps the reference in the
 *       parameter's type ({@code char *&}), so the write is visible
 *       and the caller can learn the new pointer from it - the Juliet
 *       CWE-762 flows 43 and 62 are that shape.</li>
 * </ul>
 *
 * <h4>R295: a pointer that travels inside a container</h4>
 *
 * <p>Three shapes of a call were still invisible to the cross-function
 * view, and they have one root: the caller does not hand the pointer
 * over, it hands over something that <em>holds</em> the pointer, and
 * the callee reads the pointer out of it.</p>
 *
 * <ul>
 *   <li>the caller passes the <b>address</b> of its pointer
 *       ({@code badSink(&data)}), and the callee dereferences it - the
 *       Juliet CWE-762 flow 63 is that shape, and flow 64 with a
 *       {@code void *} in between;</li>
 *   <li>the caller puts the pointer into an <b>array element</b>
 *       ({@code dataArray[2] = data; badSink(dataArray);}), and the
 *       callee reads the element - the flow 66 shape;</li>
 *   <li>the caller puts the pointer into a <b>struct member</b>
 *       ({@code myStruct.structFirst = data; badSink(myStruct);}), and
 *       the callee reads the member - the flow 67 shape.</li>
 * </ul>
 *
 * <p>All three are one mechanism: the callee reads a value out of its
 * parameter at a <em>path</em>, and the caller filled that same path.
 * The path is the one the taint side already keeps
 * ({@link ParamPath}): a dereference, an array element and a struct
 * member are three different places, and a value in one of them says
 * nothing about the others.</p>
 *
 * <p>The kind is used only when every call site that fills the
 * parameter says the same thing.  A parameter that two callers fill
 * with different allocators has no single kind, and a release that
 * contradicts one of them is not a finding - that is the
 * domain-sensitive part, and it is what keeps a shared helper from
 * reporting on the caller that was right.</p>
 *
 * <p>The v1 path also ignores the wrong-offset variant (CWE-761)
 * because that requires tracking the freed pointer's offset relative
 * to a base pointer. R84 adds a partial CWE-761 detection by
 * recognising {@code free(data + N)} and {@code free(&data[N])} as
 * the canonical "free of offset pointer" pattern; the {@code data++}
 * in a loop case is not yet handled (loop induction tracking is
 * out of scope).</p>
 *
 * <h4>R296: a file-scope variable</h4>
 *
 * <p>Every mechanism above hands a pointer over <em>through a
 * call</em>.  A file-scope variable does it without one: the write and
 * the release sit in two functions and the object between them is the
 * variable itself, so there is no call site to look at.</p>
 *
 * <p>The IR had no way to say that a variable is file-scope: a use of
 * a file-scope variable and a local of the same name were the same
 * SSA name ({@code data_0}).  R296 adds the marker
 * ({@link TacFunction#globalRefs()}), and this checker uses it for two
 * things:</p>
 *
 * <ul>
 *   <li>a <b>write</b> to a file-scope variable establishes the
 *       allocation kind of that object for every function that reads
 *       it - across functions and across translation units, because a
 *       variable with external linkage is one object for the whole
 *       program;</li>
 *   <li>a file-scope variable that <em>is</em> an object in static
 *       storage (an array, a struct) has the kind STATIC by
 *       definition - that is where it lives.</li>
 * </ul>
 *
 * <p>The kind of a global is a <em>set</em>, not a single value: two
 * functions may write two different allocators into the same
 * variable, and the release sees whichever ran last.  A release is
 * therefore reported only when <em>every</em> kind the variable can
 * hold contradicts the release - a release that one of the writers
 * would make correct stays silent.  That is the domain-sensitive part
 * of this round, and it is what keeps a shared helper from reporting
 * on the caller that was right.</p>
 */
public final class FreeNonHeapChecker extends DfaChecker {

    public enum AllocKind { MALLOC, STACK, STATIC, NEW, NEW_ARRAY, UNKNOWN }

    /**
     * R291: how the memory was released.  The form is what decides
     * which allocation form the pointer may carry: {@code delete} and
     * {@code delete[]} are not interchangeable, and neither is
     * interchangeable with {@code free}.
     */
    private enum DeallocForm {
        /** {@code delete p} */
        DELETE,
        /** {@code delete[] p} */
        DELETE_ARRAY,
        /** {@code free(p)} */
        FREE,
        /** {@code operator delete(p)} */
        OPERATOR_DELETE,
        /** {@code operator delete[](p)} */
        OPERATOR_DELETE_ARRAY,
        /**
         * A C++ delete whose form could not be read.  The release is
         * then compatible with every allocation form: a wrong guess
         * would report a correct program.
         */
        UNKNOWN;

        /** The release form of an instruction, or {@code null} when the
         *  instruction does not release anything. */
        static DeallocForm of(TacInstruction ins) {
            if (ins instanceof TacInstruction.Free f) {
                if (!f.isFormKnown()) return UNKNOWN;
                return f.isArrayForm() ? DELETE_ARRAY : DELETE;
            }
            if (ins instanceof TacInstruction.Call c
                    && !c.arguments().isEmpty()) {
                String callee = calleeName(c.function());
                if (matchesAny(Set.of("free", "free_0", "_free"), callee)) {
                    return FREE;
                }
                if (matchesAny(Set.of("operator delete[]"), callee)) {
                    return OPERATOR_DELETE_ARRAY;
                }
                if (matchesAny(Set.of("operator delete"), callee)) {
                    return OPERATOR_DELETE;
                }
            }
            return null;
        }

        /** The released operand of an instruction, or {@code null}. */
        static TacOperand operandOf(TacInstruction ins) {
            if (ins instanceof TacInstruction.Free f) return f.operand();
            if (ins instanceof TacInstruction.Call c
                    && !c.arguments().isEmpty()) return c.arguments().get(0);
            return null;
        }
    }

    private final FactKind freeSinkKind = CommonKinds.FREE_SINK;

    /** R291: how many times the cross-function resolution may run
     *  before it is considered stable.  A pointer travels through at
     *  most a handful of functions, so a small bound is enough - and
     *  it keeps a pathological call graph from spinning. */
    private static final int MAX_RESOLUTION_ROUNDS = 16;

    private final Map<TacFunction, Map<String, AllocKind>> allocKindByFunction = new LinkedHashMap<>();

    /**
     * R372: the allocation kinds of every SSA VERSION of a function.
     *
     * <p>The table above is keyed by the BASE name of a variable, and a
     * base name holds one kind at a time.  A merge breaks that: the two
     * arms of a branch define two different VERSIONS of the same
     * variable, and the merge produces a third one that may carry
     * either kind.  The version-keyed table keeps both, and the merge
     * inherits their union - the last write does not win any more.</p>
     *
     * <p>The union is a MAY set: the release of a merged value may see
     * any of the kinds, so a kind that contradicts the release is a
     * potential flaw (the Juliet CWE-590 flow 12 family asks for
     * exactly that: "POTENTIAL FLAW: possibly deallocating memory
     * allocated on the stack").</p>
     */
    private final Map<TacFunction, Map<TacOperand.TacVar, Set<AllocKind>>>
            versionKindsByFunction = new LinkedHashMap<>();

    /** R291: every call site of every analyzed function, with the
     *  <em>name</em> of the variable each argument reads.  The
     *  allocation kind of the argument is deliberately not resolved
     *  here: the argument may be a parameter whose own kind is only
     *  known once the call graph has been walked, so the resolution
     *  happens in {@link #postPass}. */
    private final Map<TacFunction, List<CallArgRef>> callArgsByFunction =
            new LinkedHashMap<>();

    /** R291/R295: one argument of one call site.
     *
     *  <p>R295 adds how the argument carries the caller's value: by
     *  value, or by address ({@code &x}).  The two are different
     *  things - the address of a pointer is not the pointer - and
     *  mixing them would put the caller's allocation kind on the
     *  callee's pointer-to-pointer.</p> */
    private record CallArgRef(String calleeName, int argIndex, String argVarName,
                              ArgForm form, TacInstruction callIns) {}

    /** R295: how a call argument carries the caller's value. */
    private enum ArgForm {
        /** The argument is the variable itself. */
        BY_VALUE,
        /** The argument is the address of the variable. */
        BY_ADDRESS
    }

    /**
     * R295: the parameter path each variable of a function was read
     * from.
     *
     * <p>A local that was read out of a parameter carries the path that
     * says where inside the parameter it came from: the parameter's own
     * value, the value one dereference below it, one element of it or
     * one member of it.  The four are different places, and the release
     * of the local has to be judged against the kind that sits at that
     * place.</p>
     *
     * <p>Keyed by the versioned variable name: two versions of one
     * variable are two different places.</p>
     */
    private final Map<TacFunction, Map<String, ParamReads.Read>> paramReadsByFunction =
            new LinkedHashMap<>();

    /**
     * R295: the allocation kinds stored at a path inside a variable.
     *
     * <p>A pointer that the caller puts into an array element or into a
     * struct member is invisible to a view that only knows whole
     * variables: the caller hands the container over, and the callee
     * reads the pointer out of it.  This map says which kind sits at
     * which path inside which variable.</p>
     */
    private final Map<TacFunction, Map<String, Map<ParamPath, AllocKind>>>
            containerKindsByFunction = new LinkedHashMap<>();

    /**
     * R295: the kinds the callers handed over inside a container, per
     * callee, per parameter and per path.
     *
     * <p>The value is a set: a parameter that two call sites fill with
     * different allocators has no single kind, and the release inside
     * the callee cannot be judged against either of them.  Only a set
     * of one is a kind.</p>
     */
    private final Map<TacFunction, Map<Integer, Map<ParamPath, Set<AllocKind>>>>
            handedKindsByFunction = new LinkedHashMap<>();

    /** R293: the variable whose pointer a function hands back.
     *
     *  <p>A function that allocates and then returns the pointer
     *  ({@code char * f() { char * p = new char; return p; }}) tells
     *  its caller what the pointer is - but the caller only learns it
     *  across the call boundary, so the kind is resolved in
     *  {@link #postPass}.</p> */
    private final Map<TacFunction, String> returnSourceByFunction =
            new LinkedHashMap<>();

    /** R293: every call site whose result lands in a variable. */
    private final Map<TacFunction, List<CallResultRef>> callResultsByFunction =
            new LinkedHashMap<>();

    /** R293: one call result: the callee and the variable it lands in. */
    private record CallResultRef(String calleeName, String resultVarName) {}

    /** R294: the reference parameters of every analyzed function. */
    private final Map<TacFunction, ReferenceParams> referenceParamsByFunction =
            new LinkedHashMap<>();

    /**
     * R294: the reference parameters of a function, and what it writes
     * into them.
     *
     * <p>A C++ reference parameter <em>is</em> the caller's variable:
     * when the callee assigns to it, the caller's variable changes
     * too.  The front end keeps the reference in the parameter's type
     * ({@code char *&}), so the reference is visible in the IR even
     * though the assignment itself is lowered as an ordinary store.</p>
     */
    private static final class ReferenceParams {
        /** The base name of each reference parameter, by parameter index. */
        final Map<Integer, String> baseByIndex = new LinkedHashMap<>();
        /** The variable whose value is assigned to the parameter, by
         *  parameter index. */
        final Map<Integer, String> reboundFrom = new LinkedHashMap<>();
    }

    /**
     * R353: the index of the reference parameter with that base name, or
     * -1 when the function has no such reference parameter.
     *
     * <p>The base name is the identity here: a parameter and a local of
     * one function cannot share a name, so a match is the same
     * variable.</p>
     */
    private static int indexOfReferenceParam(ReferenceParams refs,
                                              String varName) {
        if (refs == null || varName == null) return -1;
        String base = stripSuffix(varName);
        for (var e : refs.baseByIndex.entrySet()) {
            if (e.getValue().equals(base)) return e.getKey();
        }
        return -1;
    }

    /** R84: set of vars per function whose value has been modified
     *  by pointer arithmetic since allocation (e.g. via
     *  {@code data++} in a for-loop). Freeing such a var is the
     *  CWE-761 pattern. The CWE-761 check is heuristic — true
     *  offset tracking would also handle cases like
     *  {@code free(data + 5)} where the arg is computed inline at
     *  the free site (the CWE-761 arg-side check in
     *  {@link #offsetBase} handles that). */
    private final Map<TacFunction, Set<String>> advancedVarsByFunction = new LinkedHashMap<>();

    /**
     * R360: the class-field writes of every CONSTRUCTOR: the class-field
     * key and the variable the written value came from.
     *
     * <p>A constructor stores what the caller handed over into a member,
     * and a destructor releases that member.  The two are the same
     * logical field - the IR names them the same way, with the R450
     * class-field key ({@code "ClassName.fieldName"}) - so the
     * allocation kind the constructor received can travel to the
     * destructor.</p>
     *
     * <p>Without the link the destructor knows nothing about the
     * allocation: the {@code malloc} sits in the caller's body, and the
     * destructor's own body has no {@code malloc} at all.  The release
     * is then skipped before it can be judged, and the Juliet CWE-761
     * flows 83 and 84 - the release in a destructor, of a pointer the
     * constructor was handed - stay silent.</p>
     *
     * <p>R361: EVERY write is recorded, not only the first one.  A
     * constructor may write the field more than once - the Juliet
     * CWE-762 flows 83 and 84 store the caller's pointer and then
     * overwrite the field with their own allocation - and the write
     * that decides what the field holds is not necessarily the first
     * one.  The value of the map is therefore a LIST of the variables
     * the written values came from; the kinds they stand for form the
     * SET of kinds the field can hold (see {@code resolveKinds}).</p>
     */
    private final Map<TacFunction, Map<String, List<String>>> classFieldWritesByFunction =
            new LinkedHashMap<>();

    /**
     * R352: the net offset of the pointers of each function.
     *
     * <p>The release rule asks "is this pointer at the start of its
     * buffer?", and the offset is the answer - see
     * {@link io.github.maijunsec.fathom.dfa.analyze.pointer.PointerOffsets}.</p>
     */
    private final Map<TacFunction, PointerOffsets> pointerOffsetsByFunction =
            new LinkedHashMap<>();

    /**
     * R339: the producer map of every function, so that a release site
     * can resolve the BASE of a pointer-arithmetic expression
     * ({@code free(p + 1)} releases a temporary, and the temporary
     * carries no allocation kind of its own).
     */
    private final Map<TacFunction, Map<String, TacInstruction>>
            producerMapsByFunction = new LinkedHashMap<>();

    /** R296: the store the analysed functions came from.  The scope
     *  tables below are built from it, once per analysis. */
    private volatile GlobalTACStore globalStore;

    /** R296: the file each analysed function belongs to.  A
     *  file-scope variable with internal linkage is one object per
     *  translation unit, so the file is part of its identity. */
    private final Map<TacFunction, String> fileByFunction =
            new java.util.concurrent.ConcurrentHashMap<>();

    /** R296: the scope key of every file-scope variable of every
     *  translation unit - the same keys the taint side uses, so the two
     *  sides of an analysis name the same object the same way. */
    private GlobalVarScopes globalVarScopes;

    /** R296: the file-scope variables of every translation unit, by
     *  file and by name.  The table says which of them are objects in
     *  static storage (an array, a struct, a union) - those have the
     *  kind STATIC by definition. */
    private final Map<String, Map<String, TacProgram.GlobalVariable>>
            globalsByFile = new LinkedHashMap<>();

    /** R296: every write to a file-scope variable the analysis saw.
     *
     *  <p>A write says which object was written (its scope key) and
     *  what was written into it: a kind the writing function knew, or
     *  the scope key of another global the value was copied from.  The
     *  second form is what makes a chain - a global that holds
     *  another global's pointer - resolvable.</p>
     */
    private final List<GlobalWrite> globalWrites =
            java.util.Collections.synchronizedList(new ArrayList<>());

    /**
     * R296: one write to a file-scope variable.
     *
     * @param targetKey the scope key of the written variable
     * @param localKind the kind the writing function knew, or null
     * @param sourceKey the scope key of the global the value was
     *                  copied from, or null
     */
    private record GlobalWrite(String targetKey, AllocKind localKind,
                                String sourceKey) {}

    /** R296: the file-scope variable each variable of a function got
     *  its value from, by scope key.
     *
     *  <p>The release of a file-scope variable usually happens on a
     *  <em>copy</em> of it: {@code char *data = global; delete[] data;}
     *  releases the copy, and the copy is a local - so the local is
     *  the thing the release names, and the global is the thing whose
     *  kind decides the verdict.  This table says which global each
     *  local carries.</p>
     */
    private final Map<TacFunction, Map<String, String>> globalOriginByFunction =
            new java.util.concurrent.ConcurrentHashMap<>();

    /** R299: the names that are classes in the analysed program.
     *
     *  <p>A member function carries the class it lives in at the front
     *  of its qualified name, so the prefix of that name is a class -
     *  and a class is what a <em>constructor</em> call names.  The
     *  table is what tells the two apart: a call to a plain function
     *  does not build an object, a call to a class does.</p>
     */
    private final Set<String> classNames =
            java.util.Collections.synchronizedSet(new HashSet<>());

    public FreeNonHeapChecker() {
        declareKinds(freeSinkKind);
    }

    @Override public String id() { return "FreeNonHeap"; }
    @Override public String description() {
        return "CWE-590 / CWE-761 / CWE-762: free of non-heap / wrong offset / allocator mismatch";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.HIGH; }

    @Override public Set<FactKind> readKinds() { return Set.of(freeSinkKind); }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        Set<String> alloc = SinkFamilyRegistry.defaults().family("alloc");
        Map<String, AllocKind> map = new LinkedHashMap<>();
        // R373: the type of every variable of this function.  A call
        // argument that carries the address of one of the caller's
        // variables is read in two ways, and the type of the variable
        // says which - see argTarget.
        Map<String, TacType> varTypes = variableTypes(fn);
        // R372: the kinds of the SSA VERSIONS of this function.  The
        // table above answers "what does this NAME hold", and a name
        // holds one kind at a time; a merge needs the kinds of the
        // values that arrive at it, and those live in different
        // versions.
        Map<TacOperand.TacVar, Set<AllocKind>> versionKinds =
                new LinkedHashMap<>();
        // R369: where the block-scope VARIABLES of this function live.
        // The front end records it, because the declaration is where
        // the fact is - a scalar local produces no Alloca, so the IR
        // used to say nothing at all about where it lives.
        Map<String, AllocKind> localStorage = new LinkedHashMap<>();
        for (var e : fn.localStorage().entrySet()) {
            localStorage.put(e.getKey(),
                    e.getValue() == TacFunction.StorageDuration.STATIC
                            ? AllocKind.STATIC : AllocKind.STACK);
        }
        // R296: the file-scope references of this function, and the
        // scope tables they are keyed by.
        ensureGlobalScopeTables(fs.context());
        Map<String, String> globalRefs = fn.globalRefs();
        String file = fileByFunction.get(fn);
        // R296: a file-scope variable that IS an object in static
        // storage (an array, a struct, a union) has the kind STATIC
        // by definition - that is where it lives.
        for (var e : globalRefs.entrySet()) {
            if (!isStaticStorage(file, e.getValue())) continue;
            map.putIfAbsent(baseNameOf(e.getKey()), AllocKind.STATIC);
        }
        // R84: track the set of vars that have been modified by
        // pointer arithmetic (e.g. `data = data + 1` from
        // `data++`, or `data = data + k` from `data += k`).
        // Freeing such a var is the CWE-761 pattern (free of
        // pointer not at start of buffer). The TAC builder
        // lowers the increment to an Assign whose source is
        // a BinaryOp (PLUS / MINUS) of the same var.
        Set<String> advancedVars = new HashSet<>();

        // R291: the call sites of this function, collected below and
        // published for the cross-function resolution in postPass.
        List<CallArgRef> callArgs = new ArrayList<>();
        // R293: the call sites whose result lands in a variable, and the
        // pointer this function hands back.
        List<CallResultRef> callResults = new ArrayList<>();
        String returnSource = null;
        // R84: the producer of every variable, so the self-advance
        // pattern (`p = p + k`) can be detected: the Assign's source
        // is the TacVar a BinaryOp produced, and the BinaryOp is
        // found by following the versioned name back to the
        // instruction that produced it.
        //
        // R339 (2026-12-19): this map is the SHARED reader
        // (`AddressOfResolver.producerMap`), not a private copy of
        // it.  The private copy was keyed by the BASE name, and the
        // TAC builder reuses ONE temporary name per kind of expression
        // inside a function: the pointer increment of a
        // `for (; *p; p++)` loop is `incdec_0` and the loop counter's
        // increment is `incdec_1` - two different variables that share
        // the base name `incdec`.  The map therefore held only the
        // LAST of them, so the self-advance of the pointer was never
        // recognised and the CWE-761 "free of a pointer that is not at
        // the start of the buffer" family stayed silent (the Juliet
        // flows 17 and 54, whose bad side increments the pointer in a
        // for loop and frees it afterwards).
        //
        // The shared reader is keyed by `TacVar.toString()`
        // (`name_version`), the canonical SSA identity, and the taint
        // side already reads its producer map that way - two readers
        // of one shape must not use two key spaces.
        Map<String, TacInstruction> producerByName =
                AddressOfResolver.producerMap(fn);
        // R295: the producer of every variable, so the shape of a read
        // out of a container can be recovered from the IR.  The map is
        // keyed by the versioned name: two versions of one variable are
        // two different places.
        Map<String, TacInstruction> producerOf = new LinkedHashMap<>();
        // R295: the kinds stored at a path inside a variable.
        Map<String, Map<ParamPath, AllocKind>> containers =
                new LinkedHashMap<>();
        // R295: the cell model, which knows which object an address
        // designates.
        AddressCells cells = AddressCells.of(fn);
        // R299: the class each of this function's objects was built as,
        // so that a member call can be resolved to the override it
        // really runs.  The walk is done once for the function: a
        // function with many member calls would otherwise pay for one
        // walk per call.
        Map<String, Set<String>> receiverClasses =
                ReceiverAllocation.allocatedClassesByVariable(fn,
                        this::isClassName);
        // R297: how many elements each container of this function
        // holds, so the element an append fills can be named.  The
        // count is per container and per function: a container that
        // arrived as a parameter already holds elements the function
        // cannot see, and then the names are off - which costs a
        // finding, not a false one, because the two sides of a call
        // have to name the same element.
        Map<String, Integer> containerLength = new LinkedHashMap<>();
        // R297: the kind each container's final append put in, which is
        // the element the container's last element holds.
        Map<String, AllocKind> lastAppend = new LinkedHashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                // R295: remember what produced this variable.
                String defined = definedName(ins);
                if (defined != null) {
                    producerOf.put(defined, ins);
                }
                // R297: a container that takes a pointer in.  The
                // container is what travels to the callee, so the kind
                // of the pointer has to be remembered at the element
                // the append fills.
                if (ins instanceof TacInstruction.Call appendCall) {
                    recordContainerAppend(appendCall, producerOf, map,
                            containers, containerLength, lastAppend);
                }
                if (ins instanceof TacInstruction.Alloca a) {
                    // R296: a block-scope `static` has STATIC storage
                    // duration - it lives for the whole run of the
                    // program, not for the life of the block.  The IR
                    // says so ({@code Alloca.staticLocal}), and the
                    // kind follows: a release of it is a release of
                    // static memory.
                    AllocKind storage = a.staticLocal()
                            ? AllocKind.STATIC : AllocKind.STACK;
                    map.put(a.target().name(), storage);
                    // R372: the version carries the kind too.
                    versionKinds.put(a.target(), Set.of(storage));
                } else if (ins instanceof TacInstruction.Alloc al
                        && al.target() instanceof TacOperand.TacVar dst) {
                    // R13: C++ `new T` lowers to TacInstruction.Alloc
                    // (capital A). ctorArgs carry the initializers;
                    // the type name distinguishes array vs scalar.
                    // Scalars are tagged NEW, the "[]" array form is
                    // tagged NEW_ARRAY so a later delete[] mismatch
                    // can be flagged.
                    //
                    // R291: the array form is spelled `char[50]` (a
                    // constant bound) or `char[]` (a bound the
                    // translator could not fold), so the bracket -
                    // not the literal "[]" suffix - is what marks an
                    // array allocation.  The old `endsWith("[]")`
                    // test never matched the `char[50]` spelling and
                    // every `new T[N]` was tagged as a scalar.
                    //
                    // R370: a PLACEMENT new (`new (buf) T`) builds the
                    // object inside the buffer the caller supplies - it
                    // allocates nothing at all.  The memory the object
                    // lives in is therefore the BUFFER's memory, and the
                    // kind of the allocation is the kind of that buffer:
                    // an object in a stack buffer is a STACK object, and
                    // releasing it gives back a stack address (the
                    // Juliet CWE-590 `delete_<type>_placement_new_*`
                    // families).  A buffer whose kind is not known
                    // leaves the allocation UNKNOWN, and an UNKNOWN
                    // allocation is not judged - a wrong guess would
                    // report a correct program.
                    AllocKind kind;
                    if (al.isPlacement()) {
                        kind = placementKind(al.placement(), map);
                    } else {
                        kind = isArrayAllocType(al.typeName())
                                ? AllocKind.NEW_ARRAY
                                : AllocKind.NEW;
                    }
                    map.put(dst.name(), kind);
                    // R372: the version carries the kind too.
                    versionKinds.put(dst, Set.of(kind));
                    // R360: a `new T(args)` carries the CONSTRUCTOR's
                    // arguments.  A constructor is named after its
                    // class, so the type name is the callee's name -
                    // the same way a call to a constructor is recorded.
                    //
                    // Without this the constructor's parameter never
                    // learns what the caller handed over, so the class
                    // field it stores has no allocation kind, and the
                    // destructor that releases that field cannot judge
                    // the release at all.  The Juliet CWE-761 flow 84 -
                    // the object on the heap, deleted after use - is
                    // this shape.
                    for (int ai = 0; ai < al.ctorArgs().size(); ai++) {
                        ArgTarget at = argTarget(al.ctorArgs().get(ai),
                                cells, varTypes);
                        if (at == null) continue;
                        callArgs.add(new CallArgRef(al.typeName(), ai,
                                at.varName(), at.form(), ins));
                    }
                } else if (ins instanceof TacInstruction.Call c
                        && c.target() instanceof TacOperand.TacVar dst) {
                    String name = calleeName(c.function());
                    if (name == null) continue;
                    // R293: the result of the call carries the callee's
                    // return value into this function.  The kind is
                    // resolved in postPass - the callee may only learn
                    // it from its own caller.
                    //
                    // R294: the call may go through a function pointer,
                    // and then the callee is the function the pointer
                    // points at.
                    for (String resolved
                            : CalleeTargets.resolveCalleeNames(c, fn)) {
                        callResults.add(
                                new CallResultRef(resolved, dst.name()));
                    }
                    String lower = name.toLowerCase(java.util.Locale.ROOT);
                    while (lower.startsWith("_")) lower = lower.substring(1);
                    if (lower.startsWith("operator new[]")) {
                        map.put(dst.name(), AllocKind.NEW_ARRAY);
                        versionKinds.put(dst, Set.of(AllocKind.NEW_ARRAY));
                    } else if (lower.startsWith("operator new")) {
                        map.put(dst.name(), AllocKind.NEW);
                        versionKinds.put(dst, Set.of(AllocKind.NEW));
                    } else if (lower.equals("alloca") || lower.startsWith("alloca_")
                            || lower.equals("__builtin_alloca") || lower.startsWith("__builtin_alloca_")) {
                        // R8.B3 / R13: `alloca` belongs to the alloc
                        // family but allocates on the stack rather
                        // than the heap. Tagged STACK so a later
                        // free() can be marked as free-of-stack.
                        // The C/C++ IR builder may keep the macro's
                        // original case (`ALLOCA` / `_alloca`), so
                        // we lowercase before matching.
                        map.put(dst.name(), AllocKind.STACK);
                        versionKinds.put(dst, Set.of(AllocKind.STACK));
                    } else if (matchesAny(alloc, name)) {
                        map.put(dst.name(), AllocKind.MALLOC);
                        versionKinds.put(dst, Set.of(AllocKind.MALLOC));
                    }
                } else if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar dst) {
                    // p = q -> inherit q's alloc kind (by base name)
                    if (a.source() instanceof TacOperand.TacVar sv) {
                        AllocKind k = map.get(sv.name());
                        if (k != null) map.put(dst.name(), k);
                    }
                    // R295: `char **p = &data;` - the address of the
                    // caller's variable is stored in p, so the value that
                    // sits at p's location is the variable's own value.
                    if (TacAddresses.addressOf(a.source()) != null) {
                        String root = TacAddresses.rootVariable(a.source());
                        AllocKind k = root == null ? null : map.get(root);
                        // R369: the address of a local VARIABLE designates
                        // that variable's own storage, and the front end
                        // says where the variable lives.  Without this a
                        // scalar local was invisible - the IR carried no
                        // Alloca for it - so the address of one carried
                        // no storage duration and a release of it stayed
                        // silent.
                        //
                        // The two questions stay apart: `map` says what
                        // a pointer VARIABLE holds, and the local-storage
                        // table says where a VARIABLE lives.  So the fact
                        // lands under the POINTER's name, never under
                        // the variable's own name - a copy of the
                        // variable's value is not the variable.
                        //
                        // The R295 reading below is untouched: it says
                        // what the value AT `*dst` is, and that is a
                        // different question.
                        AllocKind objKind = root == null
                                ? null : localStorage.get(root);
                        if (objKind != null) {
                            map.put(dst.name(), objKind);
                        }
                        if (k != null) {
                            containers.computeIfAbsent(dst.name(),
                                    x -> new LinkedHashMap<>())
                                    .put(ParamPath.deref(), k);
                        }
                    }
                    // R84: detect self-advance pattern. The Assign's
                    // source can be either a TacVar (the versioned
                    // result of a BinaryOp) or directly a TacVar
                    // (when the TAC builder elides the temp). We
                    // check both shapes.
                    if (a.source() instanceof TacOperand.TacVar src) {
                        TacInstruction producer =
                                producerByName.get(src.toString());
                        if (producer instanceof TacInstruction.BinaryOp bo
                                && (bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.PLUS
                                    || bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.MINUS)) {
                            String baseName = stripSuffix(dst.name());
                            // Match the same base var on either side
                            // of the binary op.
                            boolean leftMatch = bo.left() instanceof TacOperand.TacVar lv
                                    && stripSuffix(lv.name()).equals(baseName);
                            boolean rightMatch = bo.right() instanceof TacOperand.TacVar rv
                                    && stripSuffix(rv.name()).equals(baseName);
                            if (leftMatch || rightMatch) {
                                // R345: an advance by a KNOWN zero is
                                // not an advance.  `p = p + 0` leaves
                                // the pointer where it was - at the
                                // start of the buffer - so a release
                                // of it is legal, and calling it a
                                // release at an offset is a false
                                // positive.
                                //
                                // An UNKNOWN step is still an advance:
                                // the pointer may have moved, and the
                                // rule has to stay on the safe side.
                                TacOperand step = leftMatch ? bo.right() : bo.left();
                                if (!isZeroConstant(step)) {
                                    advancedVars.add(baseName);
                                }
                            }
                        } else if (producer instanceof TacInstruction.GetElementPtr gep
                                && gep.base() instanceof TacOperand.TacVar bv
                                && stripSuffix(bv.name()).equals(stripSuffix(dst.name()))) {
                            // R345: the same rule for the element
                            // form: `&data[0]` is the START of the
                            // buffer, so it is not an advance.
                            List<TacOperand> indices = gep.indices();
                            boolean zeroStep = !indices.isEmpty()
                                    && isZeroConstant(
                                            indices.get(indices.size() - 1));
                            if (!zeroStep) {
                                advancedVars.add(stripSuffix(dst.name()));
                            }
                        }
                    }
                } else if (ins instanceof TacInstruction.Cast c
                        && c.target() instanceof TacOperand.TacVar dst
                        && c.source() instanceof TacOperand.TacVar sv) {
                    AllocKind k = map.get(sv.name());
                    if (k != null) map.put(dst.name(), k);
                } else if (ins instanceof TacInstruction.Store st
                        && st.address() instanceof TacOperand.TacVar av) {
                    // R295: a pointer stored into an element of a local
                    // array.  The element is a place of its own, so the
                    // kind that sits there is not the kind of the array.
                    TacInstruction p = producerOf.get(av.toString());
                    if (p instanceof TacInstruction.GetElementPtr gep
                            && gep.base() instanceof TacOperand.TacVar bv) {
                        ParamPath path = elementPath(gep, producerOf);
                        AllocKind k = kindOfOperand(st.value(), map);
                        if (path != null && k != null) {
                            containers.computeIfAbsent(bv.name(),
                                    x -> new LinkedHashMap<>()).put(path, k);
                        }
                    }
                } else if (ins instanceof TacInstruction.InsertValue iv) {
                    // R295: a pointer stored into a member of a local
                    // aggregate.
                    AllocKind k = kindOfOperand(iv.value(), map);
                    if (k != null && !iv.indices().isEmpty()) {
                        containers.computeIfAbsent(iv.target().name(),
                                x -> new LinkedHashMap<>())
                                .put(ParamPath.member(iv.indices().get(0)), k);
                    }
                } else if (ins instanceof TacInstruction.Return r
                        && r.value() instanceof TacOperand.TacVar rv) {
                    // R293: the pointer this function hands back.  Only
                    // the variable is recorded here; its kind is
                    // resolved across the call boundary in postPass.
                    if (returnSource == null) returnSource = rv.name();
                }
                // R291: record every call site, so the allocation
                // kind can be resolved across the call boundary in
                // postPass.  The kind of the argument is deliberately
                // NOT resolved here: the argument may be a parameter
                // whose own kind is only known after the call graph
                // has been walked (a pointer that travels through
                // several functions before it is released).
                if (ins instanceof TacInstruction.Call cc) {
                    // R294: the callee may be a function pointer, and
                    // the IR carries the function it points at - so the
                    // call site is recorded under the name of the
                    // function the call really reaches.
                    //
                    // R299: a member call names the method and not the
                    // class it runs on, and the bad class and the good
                    // class of a test case share that name.  The
                    // receiver says which class the object really is,
                    // so the call site is recorded under the qualified
                    // name of the override it reaches.
                    // R347: a member call carries its name and the
                    // object it is made on in the IR - but only in ONE
                    // of the two lowerings is that the call itself: the
                    // R88A-1 one puts the name in the callee and the
                    // object in the receiver, and the older one keeps
                    // the member READ and calls through it, so the name
                    // is one step further back - the ExtractValue that
                    // names the member and the aggregate it was read
                    // from.
                    //
                    // The shared reader knows both lowerings, and the
                    // call site has to be recorded under the METHOD's
                    // name and the receiver's CLASS.  Under the name of
                    // the temporary the call site reaches no function at
                    // all, so the kind of the argument never arrives -
                    // and the callee that releases the pointer has
                    // nothing to judge it against.
                    MemberCalls.MemberCall member = MemberCalls.of(cc, producerOf);
                    String dynamicClass = memberCalleeClass(member, receiverClasses);
                    Set<String> calleeNames = member == null
                            ? CalleeTargets.resolveCalleeNames(cc, fn)
                            : Set.of(member.memberName());
                    for (String calleeNameStr : calleeNames) {
                        for (int ai = 0;
                                ai < cc.arguments().size(); ai++) {
                            // R295: the argument may be the address of
                            // the caller's variable rather than the
                            // variable itself - the callee then reads
                            // the variable through it.
                            ArgTarget at = argTarget(cc.arguments().get(ai),
                                    cells, varTypes);
                            if (at == null) continue;
                            callArgs.add(new CallArgRef(
                                    calleeKey(dynamicClass, calleeNameStr),
                                    ai, at.varName(), at.form(), cc));
                        }
                    }
                }
            }
        }
        // R297: the container's final append fills its last element, and
        // the callee may read that one without ever seeing how many
        // elements the container holds.  The element is named on both
        // sides, so the two meet.
        for (var e : lastAppend.entrySet()) {
            containers.computeIfAbsent(e.getKey(), x -> new LinkedHashMap<>())
                    .put(ParamPath.index(ContainerElements.LAST), e.getValue());
        }
        // R372: the kinds a merge inherits.  The copies and the merges
        // are propagated here, after the walk, because the walk visits
        // the blocks in order and a use may come before its definition.
        computeVersionKinds(fn, localStorage, versionKinds);
        versionKindsByFunction.put(fn, versionKinds);
        // Parameters: default UNKNOWN — we don't know the
        // caller's allocation kind; tagging them STATIC would
        // make every "good" function that frees a parameter
        // report a false positive.
        for (TacOperand.TacVar p : fn.parameters()) {
            map.putIfAbsent(p.name(), AllocKind.UNKNOWN);
        }
        allocKindByFunction.put(fn, map);
        // R360: the class field this CONSTRUCTOR fills, and the variable
        // the value came from.  The R450 class-field key names the field
        // on both sides - the constructor that stores into it and the
        // destructor that releases it - so this write is the link
        // between the two.
        //
        // Only a constructor is a writer of that kind: the R450 marker
        // (`ctorFirstAssignField`) is set on a constructor and on
        // nothing else, and it names the field the constructor took
        // over from its caller.
        if (fn.ctorFirstAssignField() != null) {
            // R362: the reader of "what a constructor writes into a
            // class field" knows BOTH shapes - the plain one
            // (`data = value`) and the explicit one
            // (`this->data = value`, which the front end lowers to
            // an insertvalue).  A field written more than once holds
            // the kinds of BOTH values, and the set of kinds is what
            // the release is judged against.
            Map<String, List<String>> classFieldWrites =
                    io.github.maijunsec.fathom.dfa.analyze.ClassFieldWrites.of(fn);
            if (!classFieldWrites.isEmpty()) {
                synchronized (classFieldWritesByFunction) {
                    classFieldWritesByFunction.put(fn, classFieldWrites);
                }
            }
        }

        // R296: which file-scope variable each variable of this
        // function carries, and which file-scope variables this
        // function writes.
        Map<String, String> origins = globalOrigins(fn, globalRefs, file);
        if (!origins.isEmpty()) {
            synchronized (globalOriginByFunction) {
                globalOriginByFunction.put(fn, origins);
            }
        }
        if (!globalRefs.isEmpty() && file != null) {
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (!(ins instanceof TacInstruction.Assign a)) continue;
                    if (!(a.target() instanceof TacOperand.TacVar dst)) continue;
                    String globalName = globalRefs.get(dst.toString());
                    if (globalName == null) continue;
                    recordGlobalWrite(file, globalName, a.source(),
                            map, globalRefs, origins);
                }
            }
        }

        // R294: the reference parameters of this function.  Only a
        // reference *to a pointer* can be rebound: for `T &obj` the
        // assignment writes the object's contents, it does not change
        // what the caller's variable points at.
        ReferenceParams referenceParams = new ReferenceParams();
        List<TacOperand.TacVar> params = fn.parameters();
        for (int i = 0; i < params.size(); i++) {
            TacType ptype = params.get(i).type();
            if (!(ptype instanceof TacType.Reference ref)) continue;
            if (!(ref.referent() instanceof TacType.Pointer)) continue;
            referenceParams.baseByIndex.put(i,
                    stripSuffix(params.get(i).name()));
        }
        // R294: the assignments that rebind them.  An assignment to a
        // reference parameter is a write through the caller's
        // variable, so the caller has to learn the new pointer from it.
        if (!referenceParams.baseByIndex.isEmpty()) {
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    TacOperand dst = null;
                    TacOperand src = null;
                    if (ins instanceof TacInstruction.Assign a) {
                        dst = a.target();
                        src = a.source();
                    } else if (ins instanceof TacInstruction.Cast c) {
                        dst = c.target();
                        src = c.source();
                    }
                    if (!(dst instanceof TacOperand.TacVar dv)
                            || !(src instanceof TacOperand.TacVar sv)) {
                        continue;
                    }
                    String base = stripSuffix(dv.name());
                    for (var e : referenceParams.baseByIndex.entrySet()) {
                        if (e.getValue().equals(base)) {
                            referenceParams.reboundFrom.putIfAbsent(
                                    e.getKey(), sv.name());
                        }
                    }
                }
            }
        }
        synchronized (referenceParamsByFunction) {
            referenceParamsByFunction.put(fn, referenceParams);
        }
        advancedVarsByFunction.put(fn, advancedVars);
        // R352: the NET offset of the pointers of this function.  The
        // set of advanced variables answers "was this pointer advanced?",
        // and a pointer that was advanced and then moved back is at the
        // start of its buffer again - so the release of it is legal and
        // the rule has to ask for the offset, not for the advance.
        pointerOffsetsByFunction.put(fn, PointerOffsets.of(fn, call -> {
            String name = calleeName(call.function());
            return name != null && matchesAny(alloc, name);
        }));
        // R339: publish the producer map, so a release site can ask
        // what the base of a pointer-arithmetic expression is.
        producerMapsByFunction.put(fn, producerByName);
        // R291: publish the call sites. Use a synchronized block
        // because the engine may run initFunction concurrently
        // (R171a parallel mode); the table is shared.
        synchronized (callArgsByFunction) {
            callArgsByFunction.put(fn, callArgs);
        }
        // R295: the parameter path each local was read from, and the
        // kinds stored at a path inside a variable.
        synchronized (paramReadsByFunction) {
            paramReadsByFunction.put(fn, paramReads(fn, producerOf));
        }
        synchronized (containerKindsByFunction) {
            containerKindsByFunction.put(fn, containers);
        }
        // R293: publish the returned pointer and the call results.
        synchronized (returnSourceByFunction) {
            if (returnSource != null) {
                returnSourceByFunction.put(fn, returnSource);
            }
        }
        synchronized (callResultsByFunction) {
            callResultsByFunction.put(fn, callResults);
        }
    }

    @Override
    public void initState(DfaState s) {
        TacInstruction ins = s.instruction();
        if (ins instanceof TacInstruction.Free f
                && f.operand() instanceof TacOperand.TacVar) {
            s.annotate(freeSinkKind);
        } else if (ins instanceof TacInstruction.Call c
                && matchesAny(Set.of("free", "free_0", "_free",
                        "operator delete", "operator delete[]"),
                        calleeName(c.function()))
                && !c.arguments().isEmpty()) {
            s.annotate(freeSinkKind);
        }
    }

    @Override
    public void checkState(DfaState s, FindingReporter reporter) {
        // Per-finding handling is centralized in checkFunction
        // below, to keep the logic in one place.
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        Map<String, AllocKind> map = allocKindByFunction.get(fn);
        if (map == null) return;
        Set<String> advanced = advancedVarsByFunction.getOrDefault(fn, Set.of());
        // R339: the producer map, so a release site can resolve the
        // base of a pointer-arithmetic expression.
        Map<String, TacInstruction> producerMap =
                producerMapsByFunction.get(fn);
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                DeallocForm form = DeallocForm.of(ins);
                if (form == null) continue;
                TacOperand target = DeallocForm.operandOf(ins);
                if (!(target instanceof TacOperand.TacVar tv)) continue;
                // R339: a release of a pointer-arithmetic expression
                // names a TEMPORARY (`free(p + 1)` releases `binop_0`),
                // and the temporary carries no kind of its own - the
                // kind belongs to the base the arithmetic started
                // from.  R84's offset check could never run, because
                // the lookup by the temporary's name found nothing
                // and the release was skipped before it.
                String base = tv.name();
                AllocKind kind = map.get(base);
                if (kind == null) {
                    String offsetBase = offsetBase(target, producerMap);
                    if (offsetBase != null) {
                        base = offsetBase;
                        kind = map.get(base);
                    }
                }
                if (kind == null) continue;
                // R372: a merge carries the kinds of the values that
                // arrive at it, so the release may see ANY of them.
                // The set is a may set: a kind that contradicts the
                // release is a potential flaw, and the report names the
                // kind that contradicts it.
                Set<AllocKind> merged = mergedKindsOf(fn, tv);
                if (merged != null && merged.size() > 1) {
                    String mergedMsg = null;
                    for (AllocKind k : merged) {
                        mergedMsg = mismatchMessage(k, form, tv.name());
                        if (mergedMsg != null) break;
                    }
                    if (mergedMsg != null) {
                        reporter.report(new Finding(
                                Finding.Kind.SUSPICIOUS_PATH,
                                defaultSeverity(),
                                mergedMsg, fn, ins, null, null));
                        continue;
                    }
                }
                String msg = mismatchMessage(kind, form, tv.name());
                if (msg == null) {
                    // R339: the offset check is ONE reader, and the
                    // cross-function path calls it too.
                    msg = offsetReleaseMessage(target, tv, base, kind, form,
                            advanced, producerMap,
                            pointerOffsetsByFunction.get(fn));
                }
                if (msg != null) {
                    reporter.report(new Finding(
                            Finding.Kind.SUSPICIOUS_PATH,
                            defaultSeverity(),
                            msg, fn, ins, null, null));
                }
            }
        }
    }

    @Override
    public void postPass(FindingReporter reporter) {
        // R291: cross-function alloc-kind resolution. A callee that
        // releases a pointer it received from a caller cannot know on
        // its own which allocator owns that pointer - the parameter
        // defaults to UNKNOWN. The call sites collected in
        // initFunction say who handed over what, so the parameter
        // kinds are resolved here and the mismatches the callee's own
        // body could not see are reported at the release site.
        //
        // R293: the same view has to cover the pointer that travels
        // the other way - the callee allocates and hands the pointer
        // back, and the caller releases it.
        Map<TacFunction, Map<String, AllocKind>> extraKinds = resolveKinds();
        reportCrossFunctionMismatches(reporter, extraKinds);
        // R341: the "advanced" fact travels with the pointer.
        reportAdvancedCrossFunctionReleases(reporter);
        // R354: the pointer the callee moved through a reference
        // parameter - the caller's release of it is at an offset.
        reportAdvancedThroughReference(reporter);
        // R295: the releases of a value the function read out of its
        // parameter at a path.
        reportContainerMismatches(reporter);
        // R296: the releases of a file-scope variable - the object
        // outlives the function that wrote it.
        reportGlobalMismatches(reporter, resolveGlobalKinds());
    }

    // ---------------------------------------------------------- R296

    /**
     * R296: build the scope tables the file-scope references need.
     *
     * <p>The tables are built once per analysis: the store has already
     * loaded every translation unit by the time a function is walked,
     * so the walk costs one pass over the units and one over the
     * functions.</p>
     */
    private void ensureGlobalScopeTables(CheckerContext ctx) {
        GlobalTACStore store = ctx == null ? null : ctx.store();
        if (store == null) return;
        if (globalStore == store && globalVarScopes != null) return;
        synchronized (this) {
            if (globalStore == store && globalVarScopes != null) return;
            // R318: the scope table belongs to the program, so it is
            // built once per run and shared - this checker used to
            // build a copy of its own.
            GlobalVarScopes scopes = ctx.programTables().scopes();
            Map<TacFunction, String> files = new LinkedHashMap<>();
            // R299: the classes of the program, read off the qualified
            // names of its functions.
            Set<String> classes = new HashSet<>();
            for (GlobalFunctionId id : store.allFunctionIds()) {
                TacFunction fn = store.function(id).orElse(null);
                if (fn == null) continue;
                String qualified = fn.qualifiedName();
                if (qualified != null) {
                    int colon = qualified.lastIndexOf("::");
                    if (colon > 0) classes.add(qualified.substring(0, colon));
                }
                // A method defined inside its class body carries the
                // class in the enclosing-class field instead.
                String enclosing = fn.enclosingClass();
                if (enclosing != null && !enclosing.isEmpty()) {
                    classes.add(enclosing);
                }
                String file = StorageScopes.fileOf(id);
                if (file == null) continue;
                files.putIfAbsent(fn, file);
            }
            Map<String, Map<String, TacProgram.GlobalVariable>> globals =
                    new LinkedHashMap<>();
            for (TUCatalogEntry tu : store.allTUs()) {
                Map<String, TacProgram.GlobalVariable> vars =
                        new LinkedHashMap<>();
                for (TacProgram.GlobalVariable g : tu.program().globals()) {
                    vars.put(g.name(), g);
                }
                globals.put(tu.sourceFile(), vars);
            }
            globalVarScopes = scopes;
            fileByFunction.clear();
            fileByFunction.putAll(files);
            globalsByFile.clear();
            globalsByFile.putAll(globals);
            classNames.clear();
            classNames.addAll(classes);
            // The store is published last: a reader that sees it has to
            // see the tables that belong to it.
            globalStore = store;
        }
    }

    /**
     * R296: whether a file-scope variable is an object in static
     * storage - an array, a struct or a union.
     *
     * <p>Such a variable <em>is</em> the memory it holds: it lives for
     * the whole run of the program, so a release of it is a release of
     * static memory whatever the pointer arithmetic says.</p>
     *
     * <p>A pointer is not one of them: a file-scope pointer holds an
     * address, and the memory at that address may be anywhere.</p>
     */
    private boolean isStaticStorage(String file, String name) {
        if (file == null || name == null) return false;
        Map<String, TacProgram.GlobalVariable> vars = globalsByFile.get(file);
        if (vars == null) return false;
        TacProgram.GlobalVariable g = vars.get(name);
        if (g == null) return false;
        TacType t = g.type();
        return t instanceof TacType.Array
                || t instanceof TacType.Struct
                || t instanceof TacType.Union;
    }

    /**
     * R296: which file-scope variable each variable of a function got
     * its value from.
     *
     * <p>A release of a file-scope variable usually happens on a
     * <em>copy</em> of it - {@code char *data = global; delete[] data;}
     * releases the local copy, and the copy is what the release names.
     * The copy carries the global's value, so the copy carries the
     * global's scope key, and the verdict is the global's to decide.</p>
     *
     * <p>The resolution runs to a fixed point: a copy of a copy only
     * learns where it came from once the first copy has.</p>
     *
     * @param fn         the function
     * @param globalRefs the function's file-scope references
     * @param file       the file the function belongs to
     * @return the scope key of the file-scope variable each variable
     *         carries, by variable name
     */
    private Map<String, String> globalOrigins(TacFunction fn,
            Map<String, String> globalRefs, String file) {
        if (globalRefs.isEmpty() || file == null) return Map.of();
        Map<String, String> origins = new LinkedHashMap<>();
        boolean grew = true;
        int rounds = 0;
        while (grew && rounds < MAX_RESOLUTION_ROUNDS) {
            grew = false;
            rounds++;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    TacOperand dst = null;
                    TacOperand src = null;
                    if (ins instanceof TacInstruction.Assign a) {
                        dst = a.target();
                        src = a.source();
                    } else if (ins instanceof TacInstruction.Cast c) {
                        dst = c.target();
                        src = c.source();
                    }
                    if (!(dst instanceof TacOperand.TacVar dv)
                            || !(src instanceof TacOperand.TacVar sv)) {
                        continue;
                    }
                    String origin = globalRefs.get(sv.toString());
                    if (origin == null) {
                        origin = origins.get(sv.name());
                    } else {
                        origin = globalVarScopes.keyOfInFile(origin, file);
                        if (origin == null) continue;
                    }
                    if (origin == null) continue;
                    String old = origins.put(dv.name(), origin);
                    if (!origin.equals(old)) grew = true;
                }
            }
        }
        return origins;
    }

    /**
     * R296: record a write to a file-scope variable.
     *
     * <p>The write says which object was written (its scope key) and
     * what was written into it: the kind the writing function knew, or
     * the scope key of another global the value was copied from.  The
     * second form is what lets a chain resolve - a global that holds
     * another global's pointer.</p>
     */
    private void recordGlobalWrite(String file, String globalName,
            TacOperand source, Map<String, AllocKind> map,
            Map<String, String> globalRefs, Map<String, String> origins) {
        String targetKey = globalVarScopes.keyOfInFile(globalName, file);
        if (targetKey == null) return;
        AllocKind localKind = null;
        String sourceKey = null;
        if (source instanceof TacOperand.TacVar sv) {
            AllocKind k = map.get(sv.name());
            if (k != null && k != AllocKind.UNKNOWN) localKind = k;
            String srcGlobal = globalRefs.get(sv.toString());
            if (srcGlobal != null) {
                sourceKey = globalVarScopes.keyOfInFile(srcGlobal, file);
            } else {
                sourceKey = origins.get(sv.name());
            }
        }
        if (localKind == null && sourceKey == null) return;
        globalWrites.add(new GlobalWrite(targetKey, localKind, sourceKey));
    }

    /**
     * R296: the allocation kinds each file-scope variable can hold.
     *
     * <p>The resolution runs to a fixed point: a global that holds
     * another global's pointer only learns its kind once the other
     * global's kind is known, so one round over the writes is not
     * enough.</p>
     */
    private Map<String, Set<AllocKind>> resolveGlobalKinds() {
        Map<String, Set<AllocKind>> kinds = new LinkedHashMap<>();
        boolean changed = true;
        int rounds = 0;
        while (changed && rounds < MAX_RESOLUTION_ROUNDS) {
            changed = false;
            rounds++;
            for (GlobalWrite w : globalWrites) {
                Set<AllocKind> target = kinds.computeIfAbsent(
                        w.targetKey(), k -> new LinkedHashSet<>());
                int before = target.size();
                if (w.localKind() != null) target.add(w.localKind());
                if (w.sourceKey() != null) {
                    Set<AllocKind> src = kinds.get(w.sourceKey());
                    if (src != null) target.addAll(src);
                }
                if (target.size() != before) changed = true;
            }
        }
        return kinds;
    }

    /**
     * R296: the releases of a file-scope variable.
     *
     * <p>The release sits in a function that did not write the
     * variable, so the function's own body knows nothing about the
     * kind - the writers do.  A variable with external linkage is one
     * object for the whole program, so a writer in another translation
     * unit counts too.</p>
     *
     * <p>The kind is a set: two functions may write two different
     * allocators into the same variable, and the release sees whichever
     * ran last.  The release is therefore reported only when
     * <em>every</em> kind the variable can hold contradicts it - a
     * release one of the writers would make correct stays silent.</p>
     */
    private void reportGlobalMismatches(FindingReporter reporter,
            Map<String, Set<AllocKind>> kinds) {
        if (kinds == null || kinds.isEmpty()) return;
        for (var entry : allocKindByFunction.entrySet()) {
            TacFunction fn = entry.getKey();
            Map<String, AllocKind> local = entry.getValue();
            Map<String, String> globalRefs = fn.globalRefs();
            if (globalRefs.isEmpty()) continue;
            String file = fileByFunction.get(fn);
            if (file == null) continue;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    DeallocForm form = DeallocForm.of(ins);
                    if (form == null) continue;
                    TacOperand target = DeallocForm.operandOf(ins);
                    if (!(target instanceof TacOperand.TacVar tv)) continue;
                    // The release names either the file-scope variable
                    // itself, or a local that carries its value.
                    String key = null;
                    String globalName = globalRefs.get(tv.toString());
                    if (globalName != null) {
                        key = globalVarScopes.keyOfInFile(globalName, file);
                    } else {
                        Map<String, String> origins =
                                globalOriginByFunction.get(fn);
                        if (origins != null) key = origins.get(tv.name());
                    }
                    if (key == null) continue;
                    AllocKind localKind = local.get(tv.name());
                    if (localKind != null && localKind != AllocKind.UNKNOWN) {
                        // The body's own check already handled it.
                        continue;
                    }
                    Set<AllocKind> possible = kinds.get(key);
                    if (possible == null || possible.isEmpty()) continue;
                    String msg = null;
                    boolean allMismatch = true;
                    for (AllocKind k : possible) {
                        String m = mismatchMessage(k, form, tv.name());
                        if (m == null) {
                            allMismatch = false;
                            break;
                        }
                        msg = m;
                    }
                    if (!allMismatch || msg == null) {
                        // R346: the kind is RIGHT, and the release is
                        // still a defect: the pointer is not at the
                        // start of the buffer.  The function advanced
                        // what it read out of the file-scope variable,
                        // so the release gives back an OFFSET of the
                        // block the variable holds - CWE-761.
                        //
                        // The kind question and the offset question
                        // are two questions: the first one did not
                        // fire, and that is no reason for the second
                        // one not to be asked.
                        msg = null;
                        for (AllocKind k : possible) {
                            msg = offsetReleaseMessage(target, tv,
                                    baseNameOf(tv.name()), k, form,
                                    advancedVarsByFunction.getOrDefault(
                                            fn, Set.of()),
                                    producerMapsByFunction.get(fn),
                                    pointerOffsetsByFunction.get(fn));
                            if (msg != null) break;
                        }
                    }
                    if (msg == null) continue;
                    reporter.report(new Finding(
                            Finding.Kind.SUSPICIOUS_PATH,
                            defaultSeverity(),
                            msg, fn, ins, null, null));
                }
            }
        }
    }

    /**
     * R291/R293: the allocation kinds that only a cross-function view
     * can produce.
     *
     * <p>Three things travel across a call boundary:</p>
     * <ul>
     *   <li>a <b>parameter</b> - the caller hands a pointer over and the
     *       callee releases it;</li>
     *   <li>a <b>return value</b> - the callee allocates and hands the
     *       pointer back, and the caller releases it;</li>
     *   <li>a <b>call result</b> - the variable the call's return value
     *       lands in.</li>
     * </ul>
     *
     * <p>The resolution runs to a fixed point: a pointer that travels
     * through several functions before it is released only reaches the
     * last function after the intermediate ones have been resolved, so
     * one round over the call sites is not enough.</p>
     *
     * @return the kinds each function learned from outside its own body
     */
    private Map<TacFunction, Map<String, AllocKind>> resolveKinds() {
        Map<TacFunction, Map<String, AllocKind>> paramKinds =
                new LinkedHashMap<>();
        Map<TacFunction, Map<String, AllocKind>> callResultKinds =
                new LinkedHashMap<>();
        Map<TacFunction, AllocKind> returnKinds = new LinkedHashMap<>();
        // R294: the kind a function writes into a reference parameter,
        // and the kind that write hands back to the caller.
        Map<TacFunction, Map<Integer, AllocKind>> referenceWrites =
                new LinkedHashMap<>();
        Map<TacFunction, Map<String, AllocKind>> writeBackKinds =
                new LinkedHashMap<>();
        // R360: the allocation kind each class field holds, by its
        // class-field key.  A constructor stores what the caller handed
        // over into the member, so the kind of the constructor's
        // parameter is the kind of the field.
        Map<String, Set<AllocKind>> classFieldKinds = new LinkedHashMap<>();
        Map<String, List<TacFunction>> byName = indexByName();
        // R299: the same functions, by their qualified name - a member
        // call whose receiver's class is known reaches one override.
        Map<String, List<TacFunction>> byQualifiedName = indexByQualifiedName();
        boolean changed = true;
        int rounds = 0;
        while (changed && rounds < MAX_RESOLUTION_ROUNDS) {
            changed = false;
            rounds++;
            for (var entry : callArgsByFunction.entrySet()) {
                TacFunction caller = entry.getKey();
                Map<String, AllocKind> local = allocKindByFunction.get(caller);
                if (local == null) continue;
                Map<String, AllocKind> callerParams = paramKinds.get(caller);
                for (CallArgRef ref : entry.getValue()) {
                    // R295: the argument is the address of the caller's
                    // variable, so the callee's parameter is a
                    // pointer-to-pointer - the caller's allocation kind
                    // does not belong to it.
                    if (ref.form() == ArgForm.BY_ADDRESS) continue;
                    AllocKind kind = local.get(ref.argVarName());
                    if ((kind == null || kind == AllocKind.UNKNOWN)
                            && callerParams != null) {
                        kind = callerParams.get(ref.argVarName());
                    }
                    if (kind == null || kind == AllocKind.UNKNOWN) continue;
                    for (TacFunction callee : calleesOf(ref.calleeName(),
                                    byName, byQualifiedName)) {
                        List<TacOperand.TacVar> params = callee.parameters();
                        if (ref.argIndex() >= params.size()) continue;
                        String paramName = params.get(ref.argIndex()).name();
                        Map<String, AllocKind> kinds = paramKinds
                                .computeIfAbsent(callee,
                                        k -> new LinkedHashMap<>());
                        AllocKind current = kinds.get(paramName);
                        if (current == null || current == AllocKind.UNKNOWN) {
                            kinds.put(paramName, kind);
                            changed = true;
                        }
                    }
                }
            }
            // R293: the kind a function hands back.
            for (var entry : returnSourceByFunction.entrySet()) {
                TacFunction fn = entry.getKey();
                AllocKind kind = kindOf(fn, entry.getValue(),
                        paramKinds, callResultKinds, 0);
                if (kind == null || kind == AllocKind.UNKNOWN) continue;
                AllocKind current = returnKinds.get(fn);
                if (current == null || current == AllocKind.UNKNOWN) {
                    returnKinds.put(fn, kind);
                    changed = true;
                }
            }
            // R293: the kind a call site receives.
            for (var entry : callResultsByFunction.entrySet()) {
                TacFunction caller = entry.getKey();
                for (CallResultRef ref : entry.getValue()) {
                    for (TacFunction callee : calleesOf(ref.calleeName(),
                                    byName, byQualifiedName)) {
                        AllocKind kind = returnKinds.get(callee);
                        if (kind == null || kind == AllocKind.UNKNOWN) continue;
                        Map<String, AllocKind> kinds = callResultKinds
                                .computeIfAbsent(caller,
                                        k -> new LinkedHashMap<>());
                        AllocKind current = kinds.get(ref.resultVarName());
                        if (current == null || current == AllocKind.UNKNOWN) {
                            kinds.put(ref.resultVarName(), kind);
                            changed = true;
                        }
                    }
                }
            }
            // R360: the kind a CLASS FIELD holds.  A constructor stores
            // what the caller handed over into a member, and a
            // destructor releases that member; the IR names the member
            // the same way on both sides (the R450 class-field key), so
            // the kind the constructor received is the kind of the
            // field.
            //
            // The kind is a SET, like the kind of a file-scope
            // variable: two constructors of the same class may hand the
            // field different allocators, and the release sees whichever
            // ran last.  A field with more than one kind is not judged
            // - a release one of the writers would make correct stays
            // silent.
            for (var entry : classFieldWritesByFunction.entrySet()) {
                TacFunction ctor = entry.getKey();
                for (var w : entry.getValue().entrySet()) {
                    // R361: a field can be written more than once, and
                    // every write contributes a kind.  The set is what
                    // the release is judged against: a field whose kind
                    // is not settled is not judged at all.
                    for (String source : w.getValue()) {
                        AllocKind kind = kindOf(ctor, source,
                                paramKinds, callResultKinds, 0);
                        if (kind == null || kind == AllocKind.UNKNOWN) continue;
                        Set<AllocKind> set = classFieldKinds.computeIfAbsent(
                                w.getKey(), k -> new LinkedHashSet<>());
                        if (set.add(kind)) changed = true;
                    }
                }
            }
            // R295: the pointer the caller put into a container and
            // the callee reads out of its parameter.  The path says
            // where inside the parameter the value sits, and the caller
            // has to have filled that same path.
            for (var entry : callArgsByFunction.entrySet()) {
                TacFunction caller = entry.getKey();
                for (CallArgRef ref : entry.getValue()) {
                    for (TacFunction callee : calleesOf(ref.calleeName(),
                                    byName, byQualifiedName)) {
                        Map<String, ParamReads.Read> reads =
                                paramReadsByFunction.get(callee);
                        if (reads == null) continue;
                        for (var read : reads.entrySet()) {
                            ParamReads.Read pr = read.getValue();
                            if (pr.paramIndex() != ref.argIndex()) continue;
                            // The whole parameter is R291's case.
                            if (pr.path().isWhole()) continue;
                            AllocKind kind = callerKindAt(caller, ref,
                                    pr.path(), paramKinds, callResultKinds);
                            if (kind == null || kind == AllocKind.UNKNOWN) {
                                continue;
                            }
                            Map<ParamPath, Set<AllocKind>> byPath =
                                    handedKindsByFunction
                                            .computeIfAbsent(callee,
                                                    k -> new LinkedHashMap<>())
                                            .computeIfAbsent(pr.paramIndex(),
                                                    k -> new LinkedHashMap<>());
                            Set<AllocKind> set = byPath.computeIfAbsent(
                                    pr.path(), k -> new LinkedHashSet<>());
                            if (set.add(kind)) changed = true;
                        }
                    }
                }
            }
            // R294: the kind a function writes into a reference
            // parameter.  A reference parameter is the caller's own
            // variable, so the caller has to learn the pointer from
            // this edge.
            for (var entry : referenceParamsByFunction.entrySet()) {
                TacFunction fn = entry.getKey();
                for (var e : entry.getValue().reboundFrom.entrySet()) {
                    AllocKind kind = kindOf(fn, e.getValue(),
                            paramKinds, callResultKinds, 0);
                    if (kind == null || kind == AllocKind.UNKNOWN) continue;
                    Map<Integer, AllocKind> writes = referenceWrites
                            .computeIfAbsent(fn, k -> new LinkedHashMap<>());
                    AllocKind current = writes.get(e.getKey());
                    if (current == null || current == AllocKind.UNKNOWN) {
                        writes.put(e.getKey(), kind);
                        changed = true;
                    }
                }
            }
            // R353: the reference parameter is PASSED ON.  The caller hands
            // its own reference parameter to a callee's reference
            // parameter, so the callee's write lands in the caller's
            // reference parameter - and the caller's caller has to
            // learn it from there.
            //
            // The argument has to BE one of the caller's reference
            // parameters: a local handed over by address is a
            // different thing, and the write that lands in it stays
            // there.
            for (var entry : callArgsByFunction.entrySet()) {
                TacFunction caller = entry.getKey();
                ReferenceParams callerRefs =
                        referenceParamsByFunction.get(caller);
                if (callerRefs == null || callerRefs.baseByIndex.isEmpty()) {
                    continue;
                }
                for (CallArgRef ref : entry.getValue()) {
                    for (TacFunction callee : calleesOf(ref.calleeName(),
                                    byName, byQualifiedName)) {
                        Map<Integer, AllocKind> writes =
                                referenceWrites.get(callee);
                        if (writes == null) continue;
                        AllocKind kind = writes.get(ref.argIndex());
                        if (kind == null || kind == AllocKind.UNKNOWN) continue;
                        int callerIndex = indexOfReferenceParam(callerRefs,
                                ref.argVarName());
                        if (callerIndex < 0) continue;
                        Map<Integer, AllocKind> own = referenceWrites
                                .computeIfAbsent(caller,
                                        k -> new LinkedHashMap<>());
                        AllocKind current = own.get(callerIndex);
                        if (current == null || current == AllocKind.UNKNOWN) {
                            own.put(callerIndex, kind);
                            changed = true;
                        }
                    }
                }
            }
            // R294: the write reaches the caller.  The argument the
            // caller passed is the variable the callee rebound, so the
            // caller holds that pointer after the call.
            for (var entry : callArgsByFunction.entrySet()) {
                TacFunction caller = entry.getKey();
                for (CallArgRef ref : entry.getValue()) {
                    for (TacFunction callee : calleesOf(ref.calleeName(),
                                    byName, byQualifiedName)) {
                        Map<Integer, AllocKind> writes =
                                referenceWrites.get(callee);
                        if (writes == null) continue;
                        AllocKind kind = writes.get(ref.argIndex());
                        if (kind == null || kind == AllocKind.UNKNOWN) continue;
                        Map<String, AllocKind> kinds = writeBackKinds
                                .computeIfAbsent(caller,
                                        k -> new LinkedHashMap<>());
                        AllocKind current = kinds.get(ref.argVarName());
                        if (current == null || current == AllocKind.UNKNOWN) {
                            kinds.put(ref.argVarName(), kind);
                            changed = true;
                        }
                    }
                }
            }
        }
        Map<TacFunction, Map<String, AllocKind>> extra = new LinkedHashMap<>();
        for (var e : paramKinds.entrySet()) {
            extra.computeIfAbsent(e.getKey(), k -> new LinkedHashMap<>())
                    .putAll(e.getValue());
        }
        for (var e : callResultKinds.entrySet()) {
            extra.computeIfAbsent(e.getKey(), k -> new LinkedHashMap<>())
                    .putAll(e.getValue());
        }
        // R294: the kinds the caller learned from a callee's write
        // through a reference parameter.
        for (var e : writeBackKinds.entrySet()) {
            extra.computeIfAbsent(e.getKey(), k -> new LinkedHashMap<>())
                    .putAll(e.getValue());
        }
        // R360: the kind of a class field reaches every function that
        // reads the field.  The destructor releases the member, and its
        // own body knows nothing about the allocation - the constructor
        // does.
        //
        // A field whose kind is not settled (no constructor, or
        // constructors that disagree) carries no kind at all: the
        // release stays silent rather than being judged against a
        // guess.
        for (var entry : allocKindByFunction.entrySet()) {
            TacFunction fn = entry.getKey();
            Map<String, String> keys = fn.classFieldKeys();
            if (keys.isEmpty()) continue;
            Map<String, AllocKind> resolved = extra.computeIfAbsent(
                    fn, k -> new LinkedHashMap<>());
            for (var e : keys.entrySet()) {
                Set<AllocKind> set = classFieldKinds.get(e.getValue());
                if (set == null || set.size() != 1) continue;
                AllocKind kind = set.iterator().next();
                // The class-field key is the VERSIONED name of the
                // variable; the kinds are keyed by the base name.
                String base = stripSuffix(e.getKey());
                AllocKind current = resolved.get(base);
                if (current == null || current == AllocKind.UNKNOWN) {
                    resolved.put(base, kind);
                }
            }
        }
        return extra;
    }

    /**
     * R293: the allocation kind of a variable of a function, as far as
     * the cross-function view knows it.
     *
     * <p>The body's own kinds come first, then the kinds the function
     * received for a parameter or for a call result, and finally the
     * variable the name was copied from - the returned pointer is often
     * a copy of what the function received.</p>
     */
    private AllocKind kindOf(TacFunction fn, String varName,
                             Map<TacFunction, Map<String, AllocKind>> paramKinds,
                             Map<TacFunction, Map<String, AllocKind>> callResultKinds,
                             int depth) {
        if (depth > 4) return null;
        Map<String, AllocKind> local = allocKindByFunction.get(fn);
        AllocKind kind = local == null ? null : local.get(varName);
        if (kind == null || kind == AllocKind.UNKNOWN) {
            Map<String, AllocKind> p = paramKinds.get(fn);
            if (p != null) kind = p.get(varName);
        }
        if (kind == null || kind == AllocKind.UNKNOWN) {
            Map<String, AllocKind> c = callResultKinds.get(fn);
            if (c != null) kind = c.get(varName);
        }
        if (kind == null || kind == AllocKind.UNKNOWN) {
            String copyOf = copySource(fn, varName);
            if (copyOf != null && !copyOf.equals(varName)) {
                kind = kindOf(fn, copyOf, paramKinds, callResultKinds, depth + 1);
            }
        }
        return kind;
    }

    /**
     * R293: the variable a local was copied from, when the copy is the
     * last thing that happened to it.
     */
    private static String copySource(TacFunction fn, String varName) {
        String found = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand dst = null;
                TacOperand src = null;
                if (ins instanceof TacInstruction.Assign a) {
                    dst = a.target();
                    src = a.source();
                } else if (ins instanceof TacInstruction.Cast c) {
                    dst = c.target();
                    src = c.source();
                }
                if (dst instanceof TacOperand.TacVar d
                        && d.name().equals(varName)
                        && src instanceof TacOperand.TacVar s) {
                    found = s.name();
                }
            }
        }
        return found;
    }

    /**
     * R341: a pointer that the CALLER advanced and handed over.
     *
     * <p>The local rule reads the advance out of the function's own set
     * of advanced variables, so it holds only for an advance that
     * happened in that function.  A pointer the caller advanced is a
     * different question: the fact lives in the caller's body, and the
     * callee cannot see it.</p>
     *
     * <p>So the fact travels the way the allocation kind travels, and
     * the judgement stays where the knowledge is: the CALLER binds its
     * own argument against the callee's statement ("I release my
     * parameter"), and the finding lands on the caller.  Two callers
     * of one helper - one that advanced the pointer and one that did
     * not - get two different verdicts, and only the wrong one is
     * reported.  A shared helper that is called both ways does not
     * report on itself.</p>
     *
     * <p>The callee's statement is read with the shared reader
     * ({@link MemoryOps#freedParamSitesOf}), so the two sides spell
     * the release the same way, and the release SITE comes with it: a
     * {@code free} and a {@code delete} are different releases, and
     * only the first one is the CWE-761 shape.</p>
     */
    private void reportAdvancedCrossFunctionReleases(FindingReporter reporter) {
        Map<String, List<TacFunction>> byName = indexByName();
        Map<String, List<TacFunction>> byQualifiedName =
                indexByQualifiedName();
        Map<TacFunction, Map<Integer, MemoryOps.FreedParam>> freedSites =
                new LinkedHashMap<>();
        for (var entry : callArgsByFunction.entrySet()) {
            TacFunction caller = entry.getKey();
            Set<String> advanced =
                    advancedVarsByFunction.getOrDefault(caller, Set.of());
            if (advanced.isEmpty()) continue;
            Map<String, AllocKind> local = allocKindByFunction.get(caller);
            if (local == null) continue;
            for (CallArgRef ref : entry.getValue()) {
                // R295: the argument is the address of the caller's
                // variable, so the callee receives a pointer TO the
                // pointer - the advanced fact is not about it.
                if (ref.form() != ArgForm.BY_VALUE) continue;
                if (ref.callIns() == null) continue;
                if (!advanced.contains(ref.argVarName())) continue;
                // The local rule only judges a heap block of the C
                // allocator; the same discipline here keeps the two
                // rules from reporting one defect twice.
                if (local.get(ref.argVarName()) != AllocKind.MALLOC) continue;
                for (TacFunction callee : calleesOf(ref.calleeName(),
                                byName, byQualifiedName)) {
                    Map<Integer, MemoryOps.FreedParam> sites =
                            freedSites.computeIfAbsent(callee,
                                    k -> MemoryOps.freedParamSitesOf(k));
                    MemoryOps.FreedParam site = sites.get(ref.argIndex());
                    if (site == null) continue;
                    // The callee releases the parameter itself, not a
                    // value inside it.
                    if (!site.path().isWhole()) continue;
                    if (DeallocForm.of(site.at()) != DeallocForm.FREE) continue;
                    reporter.report(new Finding(
                            Finding.Kind.SUSPICIOUS_PATH,
                            defaultSeverity(),
                            "free() called on advanced pointer (not at start of buffer): "
                                    + ref.argVarName(),
                            caller, ref.callIns(), null, null));
                    break;
                }
            }
        }
    }

    /**
     * R354/R355: a pointer the CALLEE moved through a reference parameter.
     *
     * <p>R341 is the mirror image of this one: there the CALLER moved the
     * pointer and the callee released it.  Here the callee holds the
     * caller's variable BY REFERENCE, so a movement of its parameter is a
     * movement of the caller's pointer - and the caller releases it at an
     * offset:</p>
     *
     * <pre>
     *   void advance(char *&amp;data) { data = data + 1; }   // moves the caller's pointer
     *   void bad() { char *data = (char *)malloc(10); advance(data); free(data); }
     * </pre>
     *
     * <p>The movement is the callee's NET movement of its reference
     * parameter - counted from the value the parameter arrived with, the
     * same discipline the offset itself obeys.  A parameter that was moved
     * out and back is at the start again, and releasing it is legal, so
     * "an advance happened" is not the question: the net movement is.</p>
     *
     * <p>R355: the movement travels the chain.  A middle function that
     * hands its OWN reference parameter on does not move it itself, so
     * its own movement is zero - but the function it handed the parameter
     * to moves it, and that movement is the middle function's movement as
     * well.  The movements therefore form a fixed point, exactly like
     * the allocation kinds do (R353):</p>
     *
     * <pre>
     *   void source(char *&amp;d) { d = d + 1; }
     *   void middle(char *&amp;d) { source(d); }          // passes its parameter on
     *   void bad() { char *d = (char *)malloc(10); middle(d); free(d); }
     * </pre>
     *
     * <p>The finding lands on the release: that is where the defect
     * is.</p>
     *
     * <p>R355: every round of the fixed point RECOMPUTES the totals
     * from the local movements.  A fixed point that accumulates its
     * edges into the table it reads from applies one edge once per
     * round - the movement then grows with the number of rounds, and
     * a movement that cancels out no longer cancels out.</p>
     */
    private void reportAdvancedThroughReference(FindingReporter reporter) {
        reportMovements(mergedMovements(), reporter);
    }

    /**
     * R356: the movements the call sites handed on, of both kinds.
     *
     * <p>Two edges carry a movement across a call:</p>
     * <ul>
     *   <li>the caller hands its OWN reference parameter to the callee's
     *       reference parameter (R354/R355) - the movement continues in
     *       the caller's parameter;</li>
     *   <li>the caller hands the ADDRESS of its variable to a callee that
     *       writes THROUGH it (R356) - the movement is the caller's
     *       variable's movement.</li>
     * </ul>
     *
     * <p>The two kinds are merged into one table, so a variable that both
     * of them moved is moved by the sum - and reported once.</p>
     */
    private Map<TacFunction, Map<String, Integer>> mergedMovements() {
        Map<TacFunction, Map<String, Integer>> out = new LinkedHashMap<>();
        mergeMovements(out, referenceChainMovements());
        mergeMovements(out, addressMovements());
        return out;
    }

    /**
     * R356: adds the movements of one table into another.  A movement of
     * "not known" plus anything is "not known".
     */
    private static void mergeMovements(
            Map<TacFunction, Map<String, Integer>> into,
            Map<TacFunction, Map<String, Integer>> from) {
        for (var entry : from.entrySet()) {
            Map<String, Integer> byVar = into.computeIfAbsent(entry.getKey(),
                    k -> new LinkedHashMap<>());
            for (var e : entry.getValue().entrySet()) {
                Integer current = byVar.containsKey(e.getKey())
                        ? byVar.get(e.getKey()) : Integer.valueOf(0);
                byVar.put(e.getKey(), combine(current, e.getValue()));
            }
        }
    }

    /**
     * R356: the movement a callee applied to the caller's variable when
     * the caller handed over the ADDRESS of that variable.
     *
     * <p>The callee then writes THROUGH the pointer it received, and the
     * caller's variable is moved.  The parameter has to be a pointer to
     * a pointer - a callee that takes a plain pointer and the caller
     * that hands over an address of something else are a different
     * thing.</p>
     */
    private Map<TacFunction, Map<String, Integer>> addressMovements() {
        Map<String, List<TacFunction>> byName = indexByName();
        Map<String, List<TacFunction>> byQualifiedName = indexByQualifiedName();
        Map<TacFunction, Map<String, Integer>> movements = new LinkedHashMap<>();
        for (var entry : callArgsByFunction.entrySet()) {
            TacFunction caller = entry.getKey();
            for (CallArgRef ref : entry.getValue()) {
                // The argument is the address of the caller's variable.
                if (ref.form() != ArgForm.BY_ADDRESS) continue;
                for (TacFunction callee : calleesOf(ref.calleeName(),
                                byName, byQualifiedName)) {
                    String paramBase = pointerToPointerParam(callee, ref.argIndex());
                    if (paramBase == null) continue;
                    PointerOffsets offsets = pointerOffsetsByFunction.get(callee);
                    if (offsets == null) continue;
                    Integer movement = offsets.movementThroughParameter(paramBase);
                    // A movement of zero is not a movement, and a movement
                    // that is not known is reported (see the reference
                    // chain above).
                    if (movement != null && movement.intValue() == 0) continue;
                    Map<String, Integer> byVar = movements.computeIfAbsent(caller,
                            k -> new LinkedHashMap<>());
                    Integer current = byVar.containsKey(ref.argVarName())
                            ? byVar.get(ref.argVarName()) : Integer.valueOf(0);
                    byVar.put(ref.argVarName(), combine(current, movement));
                }
            }
        }
        return movements;
    }

    /**
     * R356: the base name of the parameter at that index, when the
     * parameter is a pointer to a pointer.
     *
     * <p>Only such a parameter can carry the caller's pointer: the callee
     * reads one level below it, and that is the caller's variable.</p>
     */
    private static String pointerToPointerParam(TacFunction callee, int index) {
        List<TacOperand.TacVar> params = callee.parameters();
        if (index < 0 || index >= params.size()) return null;
        TacType type = params.get(index).type();
        if (!(type instanceof TacType.Pointer pointer)) return null;
        if (!(pointer.pointee() instanceof TacType.Pointer)) return null;
        return stripSuffix(params.get(index).name());
    }

    /**
     * R355: the movement a caller received through a reference parameter.
     */
    private Map<TacFunction, Map<String, Integer>> referenceChainMovements() {
        Map<String, List<TacFunction>> byName = indexByName();
        Map<String, List<TacFunction>> byQualifiedName = indexByQualifiedName();
        // R355: the movement each function applies to its reference
        // parameter, over the WHOLE chain.  The key is the parameter's
        // index, and a present key with a null value is "not known".
        Map<TacFunction, Map<Integer, Integer>> totals = localTotals();
        // R355: the movement each caller's own variables took.
        Map<TacFunction, Map<String, Integer>> variables = new LinkedHashMap<>();
        boolean changed = true;
        int rounds = 0;
        while (changed && rounds < MAX_RESOLUTION_ROUNDS) {
            changed = false;
            rounds++;
            // R355: every round RECOMPUTES the totals from the local
            // movements and the previous round's totals.  Adding the
            // edges into the same table would apply one edge once per
            // round and inflate the movement.
            Map<TacFunction, Map<Integer, Integer>> nextTotals = localTotals();
            Map<TacFunction, Map<String, Integer>> nextVariables =
                    new LinkedHashMap<>();
            for (var entry : callArgsByFunction.entrySet()) {
                TacFunction caller = entry.getKey();
                for (CallArgRef ref : entry.getValue()) {
                    // The reference binds to the caller's variable itself.
                    // A local handed over by address is a different thing.
                    if (ref.form() != ArgForm.BY_VALUE) continue;
                    for (TacFunction callee : calleesOf(ref.calleeName(),
                                    byName, byQualifiedName)) {
                        ReferenceParams calleeRefs =
                                referenceParamsByFunction.get(callee);
                        if (calleeRefs == null) continue;
                        String paramBase = calleeRefs.baseByIndex.get(ref.argIndex());
                        if (paramBase == null) continue;
                        Map<Integer, Integer> calleeTotals = totals.get(callee);
                        if (calleeTotals == null) continue;
                        if (!calleeTotals.containsKey(ref.argIndex())) continue;
                        Integer movement = calleeTotals.get(ref.argIndex());
                        // A movement of zero is not a movement: the
                        // callee left the pointer where it was, and
                        // saying so about a caller's pointer whose own
                        // offset is not known would invent a finding.
                        if (movement != null && movement.intValue() == 0) {
                            continue;
                        }
                        // R355: the argument may be the caller's OWN
                        // reference parameter - then the movement
                        // continues in the caller's parameter, and the
                        // caller's caller has to learn it from there.
                        ReferenceParams callerRefs =
                                referenceParamsByFunction.get(caller);
                        if (callerRefs != null) {
                            int callerIndex = indexOfReferenceParam(callerRefs,
                                    ref.argVarName());
                            if (callerIndex >= 0) {
                                Map<Integer, Integer> byIndex = nextTotals
                                        .get(caller);
                                Integer current = byIndex.containsKey(callerIndex)
                                        ? byIndex.get(callerIndex)
                                        : Integer.valueOf(0);
                                byIndex.put(callerIndex,
                                        combine(current, movement));
                            }
                        }
                        // The movement applies to the caller's variable -
                        // that is where it is released.
                        Map<String, Integer> byVar = nextVariables
                                .computeIfAbsent(caller,
                                        k -> new LinkedHashMap<>());
                        Integer currentVar = byVar.containsKey(ref.argVarName())
                                ? byVar.get(ref.argVarName())
                                : Integer.valueOf(0);
                        byVar.put(ref.argVarName(),
                                combine(currentVar, movement));
                    }
                }
            }
            if (!sameTotals(totals, nextTotals)
                    || !sameVariables(variables, nextVariables)) {
                changed = true;
            }
            totals = nextTotals;
            variables = nextVariables;
        }
        return variables;
    }

    /**
     * R354/R355/R356: the releases that are at an offset because a
     * callee moved the pointer.
     *
     * @param movements the movement each caller's variable took
     */
    private void reportMovements(Map<TacFunction, Map<String, Integer>> movements,
                                  FindingReporter reporter) {
        if (movements.isEmpty()) return;
        for (var entry : movements.entrySet()) {
            TacFunction caller = entry.getKey();
            Map<String, Integer> byVar = entry.getValue();
            Map<String, AllocKind> local = allocKindByFunction.get(caller);
            if (local == null) continue;
            Set<String> advanced = advancedVarsByFunction.getOrDefault(caller, Set.of());
            PointerOffsets offsets = pointerOffsetsByFunction.get(caller);
            for (TacBasicBlock block : caller.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    DeallocForm form = DeallocForm.of(ins);
                    if (form != DeallocForm.FREE) continue;
                    TacOperand target = DeallocForm.operandOf(ins);
                    if (!(target instanceof TacOperand.TacVar tv)) continue;
                    String base = tv.name();
                    if (!byVar.containsKey(base)) continue;
                    Integer movement = byVar.get(base);
                    // The rule judges the heap blocks of the C allocator
                    // only - the same discipline the other rules keep, so
                    // one defect is not reported twice.
                    if (local.get(base) != AllocKind.MALLOC) continue;
                    // The release of a pointer this function advanced is
                    // the body's own rule - it has already been reported.
                    if (advanced.contains(base) && offsets != null
                            && !offsets.isAtStart(tv.toString())) {
                        continue;
                    }
                    // R352: the release is legal when the pointer is at
                    // the start of its buffer - and it is at the start
                    // when the movement that reached it cancels out.
                    Integer own = offsets == null ? null
                            : offsets.offsetOf(tv.toString());
                    Integer total = (own == null || movement == null) ? null
                            : Integer.valueOf(own.intValue() + movement.intValue());
                    if (total != null && total == 0) continue;
                    reporter.report(new Finding(
                            Finding.Kind.SUSPICIOUS_PATH,
                            defaultSeverity(),
                            "free() called on advanced pointer (not at start of buffer): "
                                    + base,
                            caller, ins, null, null));
                }
            }
        }
    }

    /**
     * R355: the movement a function applied to its reference parameter,
     * counted from the value the parameter arrived with.
     *
     * <p>"Not known" is a movement only when the function advanced the
     * parameter at all: a parameter that was REPLACED by something else
     * was not moved, it was given a different value - and that is a
     * different question.</p>
     */
    private Integer localMovement(TacFunction fn, String paramBase) {
        PointerOffsets offsets = pointerOffsetsByFunction.get(fn);
        if (offsets == null) return Integer.valueOf(0);
        Integer movement = offsets.movementOfParameter(paramBase);
        if (movement != null) return movement;
        if (advancedVarsByFunction.getOrDefault(fn, Set.of()).contains(paramBase)) {
            return null;
        }
        return Integer.valueOf(0);
    }

    /**
     * R355: two movements added.  "Not known" plus anything is "not
     * known" - and "not known" is never zero.
     */
    private static Integer combine(Integer a, Integer b) {
        if (a == null || b == null) return null;
        return Integer.valueOf(a.intValue() + b.intValue());
    }

    /**
     * R355: the movement each function applies to its OWN reference
     * parameters, before any chain is taken into account.
     */
    private Map<TacFunction, Map<Integer, Integer>> localTotals() {
        Map<TacFunction, Map<Integer, Integer>> out = new LinkedHashMap<>();
        for (var entry : referenceParamsByFunction.entrySet()) {
            TacFunction fn = entry.getKey();
            Map<Integer, Integer> byIndex = new LinkedHashMap<>();
            for (var e : entry.getValue().baseByIndex.entrySet()) {
                byIndex.put(e.getKey(), localMovement(fn, e.getValue()));
            }
            out.put(fn, byIndex);
        }
        return out;
    }

    /**
     * R355: whether two rounds of the fixed point agree.  A movement of
     * "not known" has to compare as a movement of its own - a null
     * value is not the same as an absent entry.
     */
    private static boolean sameTotals(Map<TacFunction, Map<Integer, Integer>> a,
                                       Map<TacFunction, Map<Integer, Integer>> b) {
        if (a.size() != b.size()) return false;
        for (var e : a.entrySet()) {
            Map<Integer, Integer> other = b.get(e.getKey());
            if (other == null || !sameMovements(e.getValue(), other)) return false;
        }
        return true;
    }

    /**
     * R355: whether two rounds of the variable movements agree.
     */
    private static boolean sameVariables(Map<TacFunction, Map<String, Integer>> a,
                                         Map<TacFunction, Map<String, Integer>> b) {
        if (a.size() != b.size()) return false;
        for (var e : a.entrySet()) {
            Map<String, Integer> other = b.get(e.getKey());
            if (other == null || !sameMovements(e.getValue(), other)) return false;
        }
        return true;
    }

    /**
     * R355: whether two movement tables hold the same movements.
     */
    private static boolean sameMovements(Map<?, Integer> a, Map<?, Integer> b) {
        if (a.size() != b.size()) return false;
        for (var e : a.entrySet()) {
            if (!b.containsKey(e.getKey())) return false;
            if (!java.util.Objects.equals(e.getValue(), b.get(e.getKey()))) {
                return false;
            }
        }
        return true;
    }

    /**
     * R291/R293: report the mismatches a function could not see on its
     * own.
     *
     * <p>The finding lands on the function that holds the release: that
     * is where the mismatch is.  A release whose kind the function's
     * own body already knew is skipped - the body's own check reported
     * it.</p>
     */
    private void reportCrossFunctionMismatches(FindingReporter reporter,
            Map<TacFunction, Map<String, AllocKind>> extraKinds) {
        for (var entry : extraKinds.entrySet()) {
            TacFunction calleeFn = entry.getKey();
            Map<String, AllocKind> resolved = entry.getValue();
            if (resolved.isEmpty()) continue;
            // R339: the producer map of the callee.
            Map<String, TacInstruction> producerMap =
                    producerMapsByFunction.get(calleeFn);
            Map<String, AllocKind> local = allocKindByFunction.get(calleeFn);
            if (local == null) continue;
            Map<String, AllocKind> effective =
                    effectiveKinds(calleeFn, local, resolved);
            for (TacBasicBlock block : calleeFn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    DeallocForm form = DeallocForm.of(ins);
                    if (form == null) continue;
                    TacOperand target = DeallocForm.operandOf(ins);
                    if (!(target instanceof TacOperand.TacVar tv)) continue;
                    AllocKind localKind = local.get(tv.name());
                    if (localKind != null
                            && localKind != AllocKind.UNKNOWN) {
                        // The body's own check already handled it.
                        continue;
                    }
                    // R295: a release of a value the function read out
                    // of a parameter at a path is judged against the
                    // kind that sits at that path - see
                    // reportContainerMismatches.
                    if (readAtPath(calleeFn, tv.toString()) != null) continue;
                    // R339: the same base resolution as the local
                    // path - a release of a pointer-arithmetic
                    // expression names a temporary.
                    String base = tv.name();
                    AllocKind kind = effective.get(base);
                    if (kind == null) {
                        String offsetBase = offsetBase(target, producerMap);
                        if (offsetBase != null) {
                            base = offsetBase;
                            kind = effective.get(base);
                        }
                    }
                    if (kind == null || kind == AllocKind.UNKNOWN) continue;
                    String msg = mismatchMessage(kind, form, tv.name());
                    if (msg == null) {
                        // R339: the release is of a pointer that
                        // ARRIVED from the caller, so the function's
                        // own body cannot see whether it is still at
                        // the start of the buffer - but the body does
                        // know whether it advanced the pointer, and
                        // that is the CWE-761 defect.  The Juliet flow
                        // 54 (the pointer is advanced and released in
                        // the LAST file of a four-file chain) is this
                        // shape.
                        msg = offsetReleaseMessage(target, tv, base, kind, form,
                                advancedVarsByFunction.getOrDefault(
                                        calleeFn, Set.of()),
                                producerMap,
                                pointerOffsetsByFunction.get(calleeFn));
                    }
                    if (msg == null) continue;
                    reporter.report(new Finding(
                            Finding.Kind.SUSPICIOUS_PATH,
                            defaultSeverity(),
                            msg, calleeFn, ins, null, null));
                }
            }
        }
    }

    /**
     * R291: the allocation kind of every variable of a function, with
     * the resolved parameter kinds folded in and the copies of a
     * parameter re-propagated.
     *
     * <p>A local copy of a parameter (`char *p = data; delete p;`)
     * inherits the parameter's kind, so the release of the copy is
     * seen as well.</p>
     */
    private static Map<String, AllocKind> effectiveKinds(TacFunction fn,
            Map<String, AllocKind> local,
            Map<String, AllocKind> paramKinds) {
        Map<String, AllocKind> out = new LinkedHashMap<>(local);
        for (var e : paramKinds.entrySet()) out.put(e.getKey(), e.getValue());
        boolean changed = true;
        int rounds = 0;
        while (changed && rounds < MAX_RESOLUTION_ROUNDS) {
            changed = false;
            rounds++;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    TacOperand.TacVar dst = null;
                    TacOperand src = null;
                    if (ins instanceof TacInstruction.Assign a) {
                        dst = a.target() instanceof TacOperand.TacVar d
                                ? d : null;
                        src = a.source();
                    } else if (ins instanceof TacInstruction.Cast c) {
                        dst = c.target() instanceof TacOperand.TacVar d
                                ? d : null;
                        src = c.source();
                    }
                    if (dst == null
                            || !(src instanceof TacOperand.TacVar sv)) {
                        continue;
                    }
                    AllocKind kind = out.get(sv.name());
                    if (kind == null || kind == AllocKind.UNKNOWN) continue;
                    AllocKind current = out.get(dst.name());
                    if (current == null || current == AllocKind.UNKNOWN) {
                        out.put(dst.name(), kind);
                        changed = true;
                    }
                }
            }
        }
        return out;
    }

    /**
     * R291: the mismatch message for an (allocation, release) pair, or
     * {@code null} when the pair is the correct one.
     *
     * <p>A C heap pointer ({@code malloc} / {@code calloc} /
     * {@code realloc}) is released with {@code free()}; a C++
     * {@code new T} with {@code delete}; a C++ {@code new T[]} with
     * {@code delete[]}. Every other combination is a CWE-762
     * mismatch.</p>
     */
    static String mismatchMessage(AllocKind kind, DeallocForm form,
            String varName) {
        switch (kind) {
            case STACK:
            case STATIC:
                return "free() called on " + kind + " memory: " + varName;
            case MALLOC:
                if (form == DeallocForm.FREE) return null;
                return "delete/delete[] called on non-heap (malloc/calloc) pointer: "
                        + varName;
            case NEW:
                switch (form) {
                    case DELETE:
                        return null;
                    case DELETE_ARRAY:
                        return "delete[] called on non-array new allocation: "
                                + varName;
                    case FREE:
                        return "free() called on C++ new/new[] allocation: "
                                + varName;
                    case OPERATOR_DELETE:
                        return null;
                    case OPERATOR_DELETE_ARRAY:
                        return "delete[] called on non-array allocation: "
                                + varName;
                    default:
                        return null;
                }
            case NEW_ARRAY:
                switch (form) {
                    case DELETE_ARRAY:
                        return null;
                    case DELETE:
                        return "delete (no []) called on new[] allocation: "
                                + varName;
                    case FREE:
                        return "free() called on C++ new/new[] allocation: "
                                + varName;
                    case OPERATOR_DELETE:
                        return "delete (no []) called on new[] allocation: "
                                + varName;
                    case OPERATOR_DELETE_ARRAY:
                        return null;
                    default:
                        return null;
                }
            default:
                // UNKNOWN: the caller's allocation is not known, so
                // nothing can be confirmed.
                return null;
        }
    }

    /**
     * R372: the kinds a merge inherits, and the kinds a copy carries.
     *
     * <p>Two rules are propagated here, and both of them are about a
     * VALUE and not about a name:</p>
     *
     * <ul>
     *   <li>a <b>copy</b> carries the kinds of the value it copies
     *       ({@code char *q = p;});</li>
     *   <li>a <b>merge</b> carries the union of the kinds that arrive at
     *       it - the two arms of a branch define two different versions
     *       of the same variable, and the merged version may hold
     *       either of their kinds.</li>
     * </ul>
     *
     * <p>Only the incoming edges control flow can actually take are
     * followed: an arm behind a constant branch condition never runs and
     * carries no value, so its kind must not join the set.</p>
     *
     * <p>The propagation runs to a fixed point: a merge may feed another
     * merge, and a use may come before its definition in the block
     * order, so a single pass would miss the later arms.</p>
     *
     * @param fn           the function
     * @param localStorage where the block-scope variables live
     * @param versionKinds the kinds of the versions, filled in here
     */
    private static void computeVersionKinds(
            TacFunction fn,
            Map<String, AllocKind> localStorage,
            Map<TacOperand.TacVar, Set<AllocKind>> versionKinds) {
        CfgLiveness liveness = CfgLiveness.of(fn);
        boolean changed = true;
        // The SSA versions form a DAG, so the propagation terminates;
        // the bound is only a safety net.
        int guard = 0;
        while (changed && guard++ < 64) {
            changed = false;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    Set<AllocKind> inherited = null;
                    TacOperand.TacVar target = null;
                    if (ins instanceof TacInstruction.Assign a) {
                        target = a.target() instanceof TacOperand.TacVar d
                                ? d : null;
                        if (a.source() instanceof TacOperand.TacVar src) {
                            inherited = versionKinds.get(src);
                        }
                        // The address of a local VARIABLE designates
                        // that variable's own storage (R369), so the
                        // pointer carries the storage duration of the
                        // variable it points at.
                        if (inherited == null
                                && TacAddresses.addressOf(a.source()) != null) {
                            String root =
                                    TacAddresses.rootVariable(a.source());
                            AllocKind storage = root == null
                                    ? null : localStorage.get(root);
                            if (storage != null) {
                                inherited = Set.of(storage);
                            }
                        }
                    } else if (ins instanceof TacInstruction.Cast c) {
                        target = c.target() instanceof TacOperand.TacVar d
                                ? d : null;
                        if (c.source() instanceof TacOperand.TacVar src) {
                            inherited = versionKinds.get(src);
                        }
                    } else if (ins instanceof TacInstruction.Phi phi) {
                        target = phi.target() instanceof TacOperand.TacVar d
                                ? d : null;
                        Set<AllocKind> union = new LinkedHashSet<>();
                        for (TacInstruction.Phi.Incoming inc
                                : liveness.liveIncoming(phi)) {
                            if (!(inc.source()
                                    instanceof TacOperand.TacVar src)) {
                                continue;
                            }
                            Set<AllocKind> k = versionKinds.get(src);
                            if (k != null) union.addAll(k);
                        }
                        if (!union.isEmpty()) inherited = union;
                    }
                    if (target == null || inherited == null
                            || inherited.isEmpty()) {
                        continue;
                    }
                    Set<AllocKind> current = versionKinds.get(target);
                    if (current == null) {
                        versionKinds.put(target,
                                new LinkedHashSet<>(inherited));
                        changed = true;
                    } else if (!current.containsAll(inherited)) {
                        current.addAll(inherited);
                        changed = true;
                    }
                }
            }
        }
    }

    /**
     * R372: the kinds the released value may carry at a merge, or
     * {@code null} when the value is not a merge.
     *
     * @param fn the function the release sits in
     * @param tv the released variable
     * @return the kinds the merge inherits, or null
     */
    private Set<AllocKind> mergedKindsOf(TacFunction fn,
            TacOperand.TacVar tv) {
        Map<TacOperand.TacVar, Set<AllocKind>> versions =
                versionKindsByFunction.get(fn);
        if (versions == null) return null;
        Set<AllocKind> kinds = versions.get(tv);
        if (kinds == null || kinds.isEmpty()) return null;
        return kinds;
    }

    /**
     * R291: the array allocation spells its type with a bracket:
     * {@code char[50]} for a constant bound, {@code char[]} for a bound
     * the translator could not fold.
     */
    static boolean isArrayAllocType(String typeName) {
        return typeName != null && typeName.indexOf('[') >= 0;
    }

    /**
     * R370: the kind of the buffer a placement allocation is built in.
     *
     * <p>A placement new ({@code new (buf) T}) builds the object inside
     * the buffer the caller supplies: it allocates nothing, so the
     * memory the object lives in is the BUFFER's memory.  The kind of
     * the allocation is therefore the kind of that buffer - a stack
     * array gives a STACK object, a block from the C allocator gives a
     * MALLOC one.</p>
     *
     * <p>The buffer is looked up by name, the way every other kind in
     * this checker travels: the kinds table is keyed by the base name
     * of a variable, and the placement operand names the buffer
     * variable.  A buffer whose kind is not known stays
     * {@link AllocKind#UNKNOWN}: an UNKNOWN allocation is not judged,
     * because a wrong guess would report a correct program.</p>
     *
     * @param buffer the placement operand of the allocation
     * @param kinds  the kinds known so far, by variable name
     * @return the kind of the buffer, or {@link AllocKind#UNKNOWN}
     */
    private static AllocKind placementKind(TacOperand buffer,
            Map<String, AllocKind> kinds) {
        if (buffer instanceof TacOperand.TacVar tv) {
            AllocKind k = kinds.get(tv.name());
            if (k != null) return k;
        }
        return AllocKind.UNKNOWN;
    }

    /**
     * R384: find every {@link TacFunction} in the global store
     * whose name (post SSA-strip) matches {@code calleeName}.
     * The same trick as {@link ReverseTaintWalker#resolveCallee}
     * but operates on the store directly so we don't need the
     * CalleeResolver hook. Returns an empty list if no match.
     */
    /**
     * R291: the analyzed functions by their SSA-stripped name.
     *
     * <p>The index is built once per resolution: scanning every
     * analyzed function for every call site would make the
     * resolution quadratic in the size of the program, and a
     * codebase scan runs the checker over thousands of functions.</p>
     */
    private Map<String, List<TacFunction>> indexByName() {
        Map<String, List<TacFunction>> index = new LinkedHashMap<>();
        for (TacFunction candidate : allocKindByFunction.keySet()) {
            if (candidate == null) continue;
            String n = candidate.name();
            if (n == null) continue;
            // Strip the SSA-version suffix for comparison.
            String stripped = stripSuffix(n);
            if (stripped == null) continue;
            index.computeIfAbsent(stripped, k -> new ArrayList<>())
                    .add(candidate);
        }
        return index;
    }

    /**
     * R299: the functions of the analysed program, by their qualified
     * name.
     *
     * <p>A member function's qualified name carries the class it lives
     * in, and that is what tells the bad class's method from the good
     * class's method - they share their plain name.</p>
     */
    private Map<String, List<TacFunction>> indexByQualifiedName() {
        Map<String, List<TacFunction>> index = new LinkedHashMap<>();
        for (TacFunction candidate : allocKindByFunction.keySet()) {
            if (candidate == null) continue;
            String qualified = qualifiedKeyOf(candidate);
            if (qualified == null || qualified.isEmpty()) continue;
            index.computeIfAbsent(qualified, k -> new ArrayList<>())
                    .add(candidate);
        }
        return index;
    }

    /**
     * R299: the name a member function is known by, class and method.
     *
     * <p>Two shapes carry the class.  A method defined inside the class
     * body has the class in its enclosing-class field and only the
     * method's name as its qualified name; a method defined out of
     * line has the class in its qualified name.  The key is the same
     * either way, so a call site and a definition meet.</p>
     */
    private static String qualifiedKeyOf(TacFunction fn) {
        String cls = fn.enclosingClass();
        if (cls != null && !cls.isEmpty()) {
            String name = fn.name();
            return (name == null || name.isEmpty()) ? null : cls + "::" + name;
        }
        return fn.qualifiedName();
    }

    /**
     * R299: the functions a recorded call site reaches.
     *
     * <p>A qualified key names one function: the override the
     * receiver's class runs.  A plain name may name several - the bad
     * class and the good class of a test case define the same method
     * name, and without the receiver's class there is no way to tell
     * them apart.</p>
     *
     * <p>A qualified key that names no definition falls back to the
     * method's plain name: the class the receiver was built as may not
     * be the class that defines the method, and the plain name is the
     * only answer left.</p>
     */
    private static List<TacFunction> calleesOf(String key,
            Map<String, List<TacFunction>> byName,
            Map<String, List<TacFunction>> byQualifiedName) {
        if (key != null && key.indexOf("::") >= 0) {
            List<TacFunction> qualified = byQualifiedName.get(key);
            if (qualified != null && !qualified.isEmpty()) return qualified;
            String leaf = key.substring(key.lastIndexOf("::") + 2);
            return byName.getOrDefault(leaf, List.of());
        }
        return byName.getOrDefault(key, List.of());
    }

    /**
     * R299: the class of the object a member call is made on, when the
     * program says which object it is.
     *
     * <p>The receiver holds the object.  The object was built by a
     * constructor call - a temporary bound to a reference never goes
     * through {@code new} - and a constructor is named after its
     * class, so the class of the object is the name of that call.  The
     * walk that finds it is the one the call graph uses
     * ({@link ReceiverAllocation}), so both sides of a call agree on
     * what "the class of the receiver" means.</p>
     *
     * <p>Nothing is returned when the class is not certain: a receiver
     * that came from a parameter, or an object that may be of several
     * classes, leaves the call reaching every override the static type
     * allows.  Guessing a class would report a defect against a method
     * the program never runs.</p>
     *
     * <p>R347: the receiver comes from the shared member-call reader,
     * which knows both lowerings - so a call the front end lowered
     * through a member READ names its receiver just as well as one it
     * lowered with the name in the callee.</p>
     */
    private String memberCalleeClass(MemberCalls.MemberCall member,
                                     Map<String, Set<String>> receiverClasses) {
        if (member == null) return null;
        if (!(member.aggregate() instanceof TacOperand.TacVar rv)) return null;
        // R366: the map is keyed by the VERSIONED name, because the
        // base name is shared by every temporary of the function and
        // two allocations would land in one entry.  The lookup has to
        // use the same name space as the map.
        Set<String> classes = receiverClasses.get(rv.toString());
        if (classes == null || classes.size() != 1) return null;
        return classes.iterator().next();
    }

    /** R299: is this name a class of the analysed program? */
    private boolean isClassName(String name) {
        return name != null && !name.isEmpty() && classNames.contains(name);
    }

    /**
     * R299: the key a call site is recorded under.
     *
     * <p>A call whose receiver's class is known reaches one override, so
     * it is recorded under the qualified name of that override.  A call
     * whose receiver's class is not known reaches every override the
     * static type allows, and those share their plain name - so it is
     * recorded under that name, as before.</p>
     */
    private static String calleeKey(String dynamicClass, String calleeName) {
        if (dynamicClass == null || dynamicClass.isEmpty()) return calleeName;
        return dynamicClass + "::" + calleeName;
    }

    /**
     * R84 / R339: the message a release of a heap pointer carries when
     * the released pointer is not at the start of the buffer.
     *
     * <p>CWE-761 is "free a pointer that is not at the start of the
     * buffer".  Two shapes produce it:</p>
     *
     * <ul>
     *   <li>the release takes the offset expression itself -
     *       {@code free(data + N)} or {@code free(&data[N])};</li>
     *   <li>the pointer was advanced and the release takes the
     *       pointer - {@code data++} in a for loop, then
     *       {@code free(data)}.</li>
     * </ul>
     *
     * <p>The second shape is read from the function's own set of
     * advanced variables, so it only holds for an advance that happened
     * in THIS function.  A pointer that was advanced by the CALLER
     * and handed over is a different question - the fact has to travel
     * with the pointer, and it does since R341 (see
     * {@link #reportAdvancedCrossFunctionReleases}).</p>
     *
     * <p>Stripping the SSA-version suffix is needed because
     * {@code advanced} records the variable under its base name (the
     * Assign's LHS), while the release site sees a versioned name
     * like {@code data_2}.</p>
     *
     * @param target   the released operand
     * @param tv       the released variable
     * @param base     the base name of the released pointer
     * @param kind     the allocation kind of the released pointer
     * @param form     the form of the release
     * @param advanced the variables this function advanced
     * @param producers the producer map of the function
     * @param offsets  the net offsets of the function's pointers
     * @return the message, or {@code null} when the release is fine
     */
    private static String offsetReleaseMessage(TacOperand target,
                                               TacOperand.TacVar tv,
                                               String base,
                                               AllocKind kind,
                                               DeallocForm form,
                                               Set<String> advanced,
                                               Map<String, TacInstruction> producers,
                                               PointerOffsets offsets) {
        if (kind != AllocKind.MALLOC || form != DeallocForm.FREE) return null;
        if (offsetBase(target, producers) != null) {
            return "free() called on offset pointer (not at start of buffer): "
                    + base;
        }
        if (advanced != null
                && (advanced.contains(tv.name())
                    || advanced.contains(stripSuffix(tv.name())))) {
            // R352: "was advanced" is not "is at an offset".  A pointer
            // that was advanced and then moved back is at the start of
            // its buffer again, and releasing it is legal.  The offset
            // reader answers that question, and it only says "at the
            // start" when it can PROVE it - a pointer whose offset it
            // cannot establish stays a finding.
            if (offsets != null && offsets.isAtStart(tv.toString())) return null;
            return "free() called on advanced pointer (not at start of buffer): "
                    + tv.name();
        }
        return null;
    }

    /**
     * R339: the base variable of a released pointer-arithmetic
     * expression, or {@code null} when the release is not one.
     *
     * <p>{@code free(p + 1)} releases the temporary the arithmetic
     * produced; the temporary carries no allocation kind of its own, so
     * the kind has to be read from the base the arithmetic started
     * from.</p>
     *
     * <p>The step has to be a KNOWN non-zero constant:
     * {@code free(&data[0])} releases the START of the buffer and is
     * legal, and an unknown step may well be zero - so neither is
     * reported.</p>
     *
     * <p>The producer map is keyed by {@code TacVar.toString()}, the
     * canonical SSA identity - see
     * {@link AddressOfResolver#producerMap}.</p>
     */
    private static String offsetBase(TacOperand target,
                                      Map<String, TacInstruction> producers) {
        if (!(target instanceof TacOperand.TacVar tv)) return null;
        if (producers == null) return null;
        TacInstruction producer = producers.get(tv.toString());
        if (producer instanceof TacInstruction.BinaryOp bo) {
            if (bo.op() != io.github.maijunsec.fathom.tac.ir.BinaryOperator.PLUS
                    && bo.op() != io.github.maijunsec.fathom.tac.ir.BinaryOperator.MINUS) {
                return null;
            }
            if (!isNonZeroConstant(bo.right())) return null;
            if (bo.left() instanceof TacOperand.TacVar lv) return lv.name();
            return null;
        }
        if (producer instanceof TacInstruction.GetElementPtr gep) {
            List<TacOperand> indices = gep.indices();
            if (indices.isEmpty()) return null;
            if (!isNonZeroConstant(indices.get(indices.size() - 1))) return null;
            if (gep.base() instanceof TacOperand.TacVar bv) return bv.name();
            return null;
        }
        return null;
    }

    /** R339: is this operand a constant with a non-zero value? */
    private static boolean isNonZeroConstant(TacOperand op) {
        if (!(op instanceof TacOperand.TacConst c)) return false;
        Object v = c.value();
        if (v == null) return false;
        if (v instanceof Number n) return n.doubleValue() != 0.0;
        return !"0".equals(String.valueOf(v));
    }

    /**
     * R345: is this operand a constant with a ZERO value?
     *
     * <p>The counterpart of {@link #isNonZeroConstant}, and the two
     * together are what "the step moved the pointer" rests on: a
     * KNOWN zero is not a move, and an unknown step is a move that
     * may or may not have happened.</p>
     */
    private static boolean isZeroConstant(TacOperand op) {
        if (!(op instanceof TacOperand.TacConst c)) return false;
        Object v = c.value();
        if (v == null) return false;
        if (v instanceof Number n) return n.doubleValue() == 0.0;
        return "0".equals(String.valueOf(v));
    }



    // ---------------------------------------------------------- R295

    /**
     * R295: the variable a call argument carries, and how.
     *
     * <p>An argument that is the address of a variable carries the
     * <em>pointee</em>, not the pointer: the callee reads the caller's
     * variable through it.  The two are told apart here, because they
     * are different things, and mixing them would put the caller's
     * allocation kind on the callee's pointer-to-pointer.</p>
     */
    private record ArgTarget(String varName, ArgForm form) {}

    /**
     * R295: the variable a call argument carries.
     *
     * <p>The cell model already knows which object an address
     * designates, so the address shape is read off it rather than
     * re-implemented here.</p>
     */
    private static ArgTarget argTarget(TacOperand argOp, AddressCells cells,
            Map<String, TacType> varTypes) {
        TacOperand.AddressOf direct = TacAddresses.addressOf(argOp);
        if (direct != null && direct.designatesNamedObject()
                && direct.memberPath().isEmpty()) {
            return new ArgTarget(direct.baseName(), ArgForm.BY_ADDRESS);
        }
        String root = cells.designatedObject(argOp);
        if (root != null) {
            // R373: the argument carries the ADDRESS of the caller's
            // variable `root`, and such an argument is read in two
            // ways.  A variable that HOLDS A POINTER is read by the
            // callee as a pointer to that pointer (the R295 shape), and
            // any other variable is read as the object itself - so the
            // argument carries a pointer VALUE and the caller's kind of
            // it belongs to the callee's parameter.
            //
            // The type is what tells the two apart.  Without it the
            // reader asked "which object does this pointer designate?"
            // and answered "the callee reads a pointer through it" -
            // which is wrong for a pointer to a plain object, and that
            // is exactly the shape the Juliet CWE-590 flow 41 family
            // uses (the caller hands over the address of a scalar
            // local).
            //
            // A variable whose type is not known keeps the old
            // reading: the callee reads a pointer through it.
            TacType type = varTypes.get(root);
            if (type == null || ParamReads.isPointerType(type)) {
                return new ArgTarget(root, ArgForm.BY_ADDRESS);
            }
        }
        if (argOp instanceof TacOperand.TacVar av) {
            return new ArgTarget(av.name(), ArgForm.BY_VALUE);
        }
        return null;
    }

    /**
     * R373: the type of every variable of a function, by base name.
     *
     * <p>The argument reader needs the type of the variable an
     * argument designates, and the IR keeps the type on the variable
     * itself - the declaration and the definition are the two places
     * it appears.</p>
     *
     * @param fn the function
     * @return the type of each variable, by base name
     */
    private static Map<String, TacType> variableTypes(TacFunction fn) {
        Map<String, TacType> out = new LinkedHashMap<>();
        if (fn == null) return out;
        for (TacOperand.TacVar p : fn.parameters()) {
            out.put(p.name(), p.type());
        }
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand target = ParamReads.targetOf(ins);
                if (target instanceof TacOperand.TacVar tv) {
                    out.put(tv.name(), tv.type());
                }
            }
        }
        return out;
    }

    /**
     * R295: the variable an instruction defines, or {@code null}.
     *
     * <p>The versioned name: two versions of one variable are two
     * different places.</p>
     */
    private static String definedName(TacInstruction ins) {
        return ParamReads.definedName(ins);
    }

    /**
     * R297: a container that takes a pointer in.
     *
     * <p>{@code v.insert(v.end(), 1, p)} and {@code v.push_back(p)} put
     * the pointer into the container, and the container - not the pointer
     * - is what the caller hands to the callee.  The kind of the pointer
     * therefore has to be remembered at the element the append fills, so
     * that the callee can read it back out of its own parameter.</p>
     *
     * <p>The element an append fills is the one after the elements the
     * container already holds, so the appends are counted.  A container
     * that arrived as a parameter already holds elements this function
     * cannot see, and the names are then off - which costs a finding
     * rather than making one, because the two sides of a call have to
     * name the same element.</p>
     *
     * @param call            the call
     * @param producerOf      what produced each variable of the function
     * @param map             the allocation kinds this function knows
     * @param containers      the kinds stored at a path inside a variable
     * @param containerLength how many elements each container holds
     */
    private static void recordContainerAppend(TacInstruction.Call call,
            Map<String, TacInstruction> producerOf,
            Map<String, AllocKind> map,
            Map<String, Map<ParamPath, AllocKind>> containers,
            Map<String, Integer> containerLength,
            Map<String, AllocKind> lastAppend) {
        MemberCalls.MemberCall member = MemberCalls.of(call, producerOf);
        if (member == null) return;
        if (!ContainerElements.isAppender(member.memberName())) return;
        if (!(member.aggregate() instanceof TacOperand.TacVar container)) {
            return;
        }
        // An append of several elements at once takes several places,
        // and the first of them is the one the container holds now.
        int count = Math.max(1, ContainerElements.appendCount(
                member.memberName(), call.arguments()));
        int index = containerLength.merge(container.name(), count,
                Integer::sum) - count;
        TacOperand value = ContainerElements.appendedValue(call.arguments());
        AllocKind kind = kindOfOperand(value, map);
        if (kind == null || kind == AllocKind.UNKNOWN) return;
        containers.computeIfAbsent(container.name(), x -> new LinkedHashMap<>())
                .put(ParamPath.index(String.valueOf(index)), kind);
        // The container's final append fills its last element, and the
        // callee may read that one without ever seeing the count.
        lastAppend.put(container.name(), kind);
    }

    /** R295: the allocation kind an operand carries, if it is a variable. */
    private static AllocKind kindOfOperand(TacOperand op,
            Map<String, AllocKind> map) {
        if (op instanceof TacOperand.TacVar v) return map.get(v.name());
        return null;
    }

    /**
     * R295: the path of the element a {@code gep} points at.
     *
     * <p>The two sides of a call have to name the same element, so a
     * constant index becomes the number itself.  An index that is not
     * a constant keeps its name - the two sides then agree only when
     * they use the same variable, which is the honest outcome.</p>
     */
    private static ParamPath elementPath(TacInstruction.GetElementPtr gep,
            Map<String, TacInstruction> producerOf) {
        return ParamReads.elementPath(gep, producerOf);
    }

    /**
     * R297: is this operand a pointer - something a step on it moves
     * along?
     *
     * <p>R295's discriminator was "an array or not", which was right
     * for the two shapes it knew - an array and a pointer.  A
     * standard-library container is neither: the TAC gives it no usable
     * type, and the element of it is read with a pointer arithmetic
     * step anyway.</p>
     *
     * <p>So the discriminator becomes the other way round: a step on a
     * <em>pointer</em> addresses the memory the pointer points at, one
     * dereference below it, while a step on anything else addresses a
     * place of its own - an array's element, an aggregate's member, an
     * element of a container.  A reference names an object rather than
     * an address, so it is one of those too: {@code v[0]} on a
     * {@code vector&lt;char *&gt; &amp;} is the container's first
     * element, not the memory below it.</p>
     */

    /** R297: does this type name a pointer? */

    /** R295: a path with more steps. */

    /** R295: a path with more steps. */

    /**
     * R295: the parameter path each variable of a function was read
     * from.
     *
     * <p>A parameter is read as a whole, through a dereference, as an
     * array element or as a struct member, and the four are different
     * places.  A local that was read out of a parameter keeps the path
     * it was read at, so that the release of the local can be judged
     * against the kind that sits at that place.</p>
     */
    private static Map<String, ParamReads.Read> paramReads(TacFunction fn,
            Map<String, TacInstruction> producerOf) {
        return ParamReads.of(fn, producerOf).reads();
    }

    /**
     * R295: where in a parameter the value an instruction produces sits.
     *
     * <p>A load from a pointer reads what the pointer points at - one
     * dereference below it.  A load from an element address reads the
     * element itself: the element is a place of its own, and what it
     * holds is not one step further in.</p>
     */

    /**
     * R295: the path at which a function read a variable out of one of
     * its parameters, or {@code null} when it did not.
     */
    private ParamReads.Read readAtPath(TacFunction fn, String varName) {
        Map<String, ParamReads.Read> reads = paramReadsByFunction.get(fn);
        if (reads == null) return null;
        ParamReads.Read r = reads.get(varName);
        if (r == null || r.path().isWhole()) return null;
        return r;
    }

    /**
     * R295: the kind the caller holds at the path the callee reads.
     *
     * <p>An argument that is the address of the caller's variable
     * carries the variable's own value, and the callee reads it with a
     * dereference.  An argument that is the variable itself carries
     * whatever the caller put at the same path inside it.</p>
     */
    private AllocKind callerKindAt(TacFunction caller, CallArgRef ref,
            ParamPath path,
            Map<TacFunction, Map<String, AllocKind>> paramKinds,
            Map<TacFunction, Map<String, AllocKind>> callResultKinds) {
        if (ref.form() == ArgForm.BY_ADDRESS) {
            if (!path.isDeref()) return null;
            return kindOf(caller, ref.argVarName(), paramKinds,
                    callResultKinds, 0);
        }
        if (path.isWhole()) {
            return kindOf(caller, ref.argVarName(), paramKinds,
                    callResultKinds, 0);
        }
        Map<String, Map<ParamPath, AllocKind>> containers =
                containerKindsByFunction.get(caller);
        if (containers == null) return null;
        Map<ParamPath, AllocKind> byPath = containers.get(ref.argVarName());
        if (byPath == null) return null;
        // R297: the two sides have to name the same element - but a
        // place whose position the caller could not resolve covers
        // every element of its container, so the match is the one
        // ParamPath.reaches decides.  A caller that filled element 2 and
        // a callee that reads element 3 still do not match: that is
        // what keeps the two apart.
        for (var e : byPath.entrySet()) {
            if (e.getKey().reaches(path)) return e.getValue();
        }
        return null;
    }

    /**
     * R295: the releases of a value the function read out of one of its
     * parameters.
     *
     * <p>A callee that releases a pointer it read out of a parameter
     * cannot know on its own which allocator owns that pointer: the
     * parameter holds a container, and the pointer sits somewhere
     * inside it.  The callers say where they put it, and the release
     * is judged against that.</p>
     *
     * <p>The kind is used only when every call site that fills the
     * parameter says the same thing.  A parameter that two callers fill
     * with different allocators has no single kind, and a release that
     * contradicts one of them is not a finding - that is the
     * domain-sensitive part, and it is what keeps a shared helper from
     * reporting on the caller that was right.</p>
     */
    private void reportContainerMismatches(FindingReporter reporter) {
        for (var entry : handedKindsByFunction.entrySet()) {
            TacFunction calleeFn = entry.getKey();
            Map<String, ParamReads.Read> reads = paramReadsByFunction.get(calleeFn);
            if (reads == null) continue;
            Map<String, AllocKind> local = allocKindByFunction.get(calleeFn);
            // The release sites of this function, by the variable they
            // release.
            Map<String, List<TacInstruction>> releases = new LinkedHashMap<>();
            for (TacBasicBlock block : calleeFn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (DeallocForm.of(ins) == null) continue;
                    TacOperand target = DeallocForm.operandOf(ins);
                    if (!(target instanceof TacOperand.TacVar tv)) continue;
                    releases.computeIfAbsent(tv.toString(), x -> new ArrayList<>())
                            .add(ins);
                }
            }
            for (var byIndex : entry.getValue().entrySet()) {
                int paramIndex = byIndex.getKey();
                for (var byPath : byIndex.getValue().entrySet()) {
                    ParamPath path = byPath.getKey();
                    Set<AllocKind> kinds = byPath.getValue();
                    for (var read : reads.entrySet()) {
                        ParamReads.Read pr = read.getValue();
                        if (pr.paramIndex() != paramIndex) continue;
                        if (!pr.path().equals(path)) continue;
                        String varName = read.getKey();
                        AllocKind localKind = local == null
                                ? null : local.get(baseNameOf(varName));
                        if (localKind != null
                                && localKind != AllocKind.UNKNOWN) {
                            // The body's own check already handled it.
                            continue;
                        }
                        for (TacInstruction ins : releases
                                .getOrDefault(varName, List.of())) {
                            DeallocForm form = DeallocForm.of(ins);
                            if (form == null) continue;
                            TacOperand target = DeallocForm.operandOf(ins);
                            if (!(target instanceof TacOperand.TacVar tv)) continue;
                            // R295: the callers do not all say the same
                            // thing, so the parameter has no single
                            // kind - but a release that contradicts one
                            // of them is still a finding, and the
                            // contexts are not merged into one
                            // answer.
                            String msg = null;
                            for (AllocKind k : kinds) {
                                msg = mismatchMessage(k, form,
                                        baseNameOf(varName));
                                if (msg != null) break;
                            }
                            if (msg == null) {
                                // R345: the kind is RIGHT, and the
                                // release is still a defect: the
                                // pointer is not at the start of the
                                // buffer.  The callee advanced what it
                                // read out of the parameter, so the
                                // release gives back an offset of the
                                // block the caller owns - CWE-761.
                                //
                                // The kind question and the offset
                                // question are two questions: the
                                // first one did not fire, and that is
                                // no reason for the second one not to
                                // be asked.
                                for (AllocKind k : kinds) {
                                    msg = offsetReleaseMessage(target, tv,
                                            baseNameOf(varName), k, form,
                                            advancedVarsByFunction.getOrDefault(
                                                    calleeFn, Set.of()),
                                            producerMapsByFunction.get(calleeFn),
                                            pointerOffsetsByFunction.get(calleeFn));
                                    if (msg != null) break;
                                }
                            }
                            if (msg == null) continue;
                            reporter.report(new Finding(
                                    Finding.Kind.SUSPICIOUS_PATH,
                                    defaultSeverity(),
                                    msg, calleeFn, ins, null, null));
                        }
                    }
                }
            }
        }
    }

    /** R295: the base name of a versioned variable name. */
    private static String baseNameOf(String versioned) {
        int at = versioned.indexOf('@');
        String s = at < 0 ? versioned : versioned.substring(0, at);
        int idx = s.lastIndexOf('_');
        if (idx < 0) return s;
        String tail = s.substring(idx + 1);
        if (tail.isEmpty()) return s;
        for (int i = 0; i < tail.length(); i++) {
            if (!Character.isDigit(tail.charAt(i))) return s;
        }
        return s.substring(0, idx);
    }

    private static boolean matchesAny(Set<String> family, String name) {
        if (name == null) return false;
        for (String f : family) {
            if (name.equals(f) || name.startsWith(f + "_")) return true;
        }
        return false;
    }

    /** R84: strip the trailing SSA version suffix (e.g. {@code data_2}
     *  → {@code data}). Used to canonicalise var names when the
     *  instruction-level representation carries a version (Assign
     *  LHS after the versioned Assign was emitted) and the
     *  free-side representation doesn't. */
    private static String stripSuffix(String name) {
        if (name == null) return null;
        int idx = name.lastIndexOf('_');
        if (idx < 0) return name;
        String tail = name.substring(idx + 1);
        if (tail.isEmpty()) return name;
        boolean allDigits = true;
        for (int i = 0; i < tail.length(); i++) {
            if (!Character.isDigit(tail.charAt(i))) { allDigits = false; break; }
        }
        return allDigits ? name.substring(0, idx) : name;
    }

    private static String calleeName(TacOperand calleeOp) {
        if (calleeOp instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) return s;
        if (calleeOp instanceof TacOperand.TacVar tv) {
            int idx = tv.name().lastIndexOf('_');
            if (idx > 0) {
                String tail = tv.name().substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    return tv.name().substring(0, idx);
                }
            }
            return tv.name();
        }
        return null;
    }
}
