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
package io.github.maijunsec.fathom.dfa.analyze.pointer;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.TUCatalogEntry;
import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R413: the functions a function pointer may hold.
 *
 * <p><b>One shape, one reader.</b>  A function pointer holds the name of
 * a function, and two analyses need that name: the null-dereference
 * checker asks it to find the body of the function a call goes to, and
 * the taint checker asks it to find the <em>sink</em> a call goes to.
 * Before R413 the table lived inside the null-dereference checker, so the
 * taint side could not see a sink behind a pointer at all - and the
 * second reader that was written for the taint side (a walk over the
 * assignment chain of one function) knew a different set of names than
 * the first one.  Two readers for one shape drift apart, and the drift
 * shows up as a flow that is silent on one side and reported on the
 * other.</p>
 *
 * <p><b>What is recorded.</b>  An assignment of a function reference to
 * a pointer:</p>
 *
 * <pre>
 *   Assign   funcPtr = TacConst("badSink");   // the name is a constant
 *   Assign   funcPtr = badSink;               // the front end lowers a
 *                                             // function reference to a
 *                                             // variable
 * </pre>
 *
 * <p>The second form needs one more fact: the name on the right has to
 * name a FUNCTION and not a variable.  A function the program defines is
 * in the store's function table; a function the program only DECLARES
 * ({@code extern int system(const char *cmd);}) is not - and R413 added
 * the declaration to the IR for exactly this reason.  A name that is
 * neither is not a function reference, and the assignment is not a
 * binding.</p>
 *
 * <p><b>Which object the binding belongs to.</b>  A local belongs to the
 * function that holds it, so those bindings are keyed by that function;
 * a file-scope variable is one object of the whole program, so its
 * bindings are keyed by the scope key the rest of the engine uses
 * ({@link GlobalVarScopes}).  A name is not an object, and the key says
 * which object a binding belongs to.</p>
 *
 * <p><b>R418: the COPY.</b>  A pointer may hold the value of ANOTHER
 * pointer - {@code cmd_fn p = g_addr;} - and that is not one of the
 * shapes above: the value is whatever the source holds, and the reader
 * of a binding value cannot tell that from the address of a function.
 * So the copy is recorded as an EDGE to the pointer it copies, and the
 * lookup follows the edge: the copy reaches the same functions the
 * source reaches, and the chain is bounded by the names already
 * visited, so a cycle cannot make the lookup spin.</p>
 *
 * <p>The copy of a FILE-SCOPE pointer that is initialised from another
 * one - {@code static cmd_fn g_copy = g_addr;} - is a different
 * mechanism: the initializer of that declaration is not in the IR at
 * all, because the front end records no value for it.  That gap is
 * R419's, and this reader has nothing to read until the front end
 * emits it.</p>
 */
public final class FunctionPointerTargets {

    /** The bindings of the LOCAL pointers, by the function that holds them. */
    private final Map<GlobalFunctionId, Map<String, Set<String>>> localTargets =
            new LinkedHashMap<>();

    /** The bindings of the FILE-SCOPE pointers, by their scope key. */
    private final Map<String, Set<String>> fileTargets = new LinkedHashMap<>();

    /**
     * R418: the LOCAL pointers that hold the value of ANOTHER pointer.
     *
     * <p>A copy is not a binding.  The value of {@code cmd_fn p = g_addr;}
     * is whatever {@code g_addr} holds, and the reader of a binding value
     * cannot tell that from the address of a function - so a copy is
     * recorded as an EDGE to the pointer it copies, and the lookup
     * follows the edge.</p>
     *
     * <p>The edge of a LOCAL is keyed by the function that holds it: a
     * local belongs to that function, so two functions may both name
     * their local {@code p} and the two are two edges.</p>
     */
    private final Map<GlobalFunctionId, Map<String, String>> localCopies =
            new LinkedHashMap<>();

    /**
     * R418: the FILE-SCOPE pointers that hold the value of another one.
     *
     * <p>Keyed by the scope key of the destination; the value is the
     * scope key of the source.  A file-scope pointer is one object of the
     * whole program, and the assignment that copies it may sit in
     * another function than the call - so the edge is not keyed by the
     * function that holds it.</p>
     */
    private final Map<String, String> fileCopies = new LinkedHashMap<>();

    /**
     * The names that are functions: the program's own definitions and the
     * functions its units declare.
     */
    private final Set<String> functionNames = new HashSet<>();

    private final GlobalVarScopes scopes;

    private FunctionPointerTargets(GlobalVarScopes scopes) {
        this.scopes = scopes;
    }

    /**
     * The table of one program.
     *
     * @param store  the program's TAC store
     * @param scopes the program's scope table
     * @return the table
     */
    public static FunctionPointerTargets of(GlobalTACStore store, GlobalVarScopes scopes) {
        FunctionPointerTargets out = new FunctionPointerTargets(scopes);
        if (store == null) return out;
        // The names that are functions.  The program's own definitions are
        // in the store; the functions a unit only DECLARES are in the IR
        // (R413) - and a declaration is what a call to a library
        // function looks like.
        for (GlobalFunctionId fid : store.allFunctionIds()) {
            out.functionNames.add(fid.symbol());
        }
        for (TUCatalogEntry tu : store.allTUs()) {
            if (tu == null || tu.program() == null) continue;
            out.functionNames.addAll(tu.program().declaredFunctions());
        }
        // R416: the bindings of the FILE-SCOPE pointers.  A file-scope
        // function pointer holds its target in the program's global
        // table - the initializer is a constant value - and not in an
        // instruction, so the walk of the functions below never sees it.
        for (TUCatalogEntry tu : store.allTUs()) {
            if (tu == null || tu.program() == null) continue;
            out.scanGlobals(tu.sourceFile(), tu.program());
        }
        // The bindings.
        for (GlobalFunctionId fid : store.allFunctionIds()) {
            TacFunction fn = store.function(fid).orElse(null);
            if (fn == null) continue;
            out.scan(fid, fn);
        }
        return out;
    }

    /**
     * R413: whether the name is a function of the program.
     *
     * <p>A function the program defines, or one it declares.  A name that
     * is neither names a variable, and a variable is not a function
     * reference.</p>
     *
     * @param name the name to test
     * @return whether the name is a function
     */
    public boolean isFunctionName(String name) {
        if (name == null || name.isBlank()) return false;
        return functionNames.contains(name);
    }

    /**
     * The functions the pointer may hold.
     *
     * <p>The local view is asked first: a local pointer belongs to the
     * function that holds it, and two functions may both name their
     * local {@code funcPtr}.  The file-scope view is the fallback, and
     * it is asked with the scope key of the CALLER's file - so the
     * lookup only falls back when the name really is a file-scope object
     * that the caller can see.</p>
     *
     * <p>R418: a COPY is followed.  The pointer holds the value of
     * another pointer, so the lookup asks the source - and the source may
     * be a copy as well.</p>
     *
     * @param fid  the function the question is asked in
     * @param name the pointer variable's base name
     * @return the target names, or null when the pointer is unknown
     */
    public Set<String> targetsOf(GlobalFunctionId fid, String name) {
        return targetsOf(fid, name, new HashSet<>());
    }

    /**
     * R418: the functions the pointer may hold, following the copies.
     *
     * <p>The chain is bounded by the names already visited, so a cycle -
     * {@code p = q; q = p;} - cannot make the lookup spin, and a pointer
     * that copies itself resolves to nothing rather than to itself.</p>
     *
     * @param fid      the function the question is asked in
     * @param name     the pointer variable's base name
     * @param visited  the names already asked, to stop a cycle
     * @return the target names, or null when the pointer is unknown
     */
    private Set<String> targetsOf(GlobalFunctionId fid, String name,
                                  Set<String> visited) {
        if (name == null) return null;
        if (!visited.add(String.valueOf(fid) + "::" + name)) return null;
        // The LOCAL bindings.
        if (fid != null) {
            Map<String, Set<String>> byVar = localTargets.get(fid);
            if (byVar != null) {
                Set<String> local = byVar.get(name);
                if (local != null) return local;
            }
        }
        // The FILE-SCOPE bindings, and the copy of another file-scope one.
        if (scopes != null && fid != null) {
            String scopeKey = scopes.keyOfInFile(name, StorageScopes.fileOf(fid));
            if (scopeKey != null) {
                Set<String> file = fileTargetsOf(scopeKey, visited);
                if (file != null) return file;
            }
        }
        // R418: the COPY of a local pointer.
        if (fid != null) {
            Map<String, String> copies = localCopies.get(fid);
            if (copies != null) {
                String src = copies.get(name);
                if (src != null) return targetsOf(fid, src, visited);
            }
        }
        return null;
    }

    /**
     * R418: the functions a file-scope pointer may hold, following the
     * copies of file-scope pointers.
     *
     * <p>The chain is followed to the end: a file-scope pointer that is
     * copied from another file-scope pointer that is itself copied -
     * {@code g_a = g_b; g_b = &system;} - reaches the same functions the
     * last one of the chain reaches.  The names already visited stop a
     * cycle, so {@code g_a = g_b; g_b = g_a;} resolves to nothing rather
     * than to itself.</p>
     *
     * @param scopeKey the scope key of the pointer
     * @param visited  the keys already asked, to stop a cycle
     * @return the target names, or null when the pointer is unknown
     */
    private Set<String> fileTargetsOf(String scopeKey, Set<String> visited) {
        if (scopeKey == null) return null;
        Set<String> file = fileTargets.get(scopeKey);
        if (file != null) return file;
        String srcScopeKey = fileCopies.get(scopeKey);
        if (srcScopeKey == null) return null;
        if (!visited.add(srcScopeKey)) return null;
        return fileTargetsOf(srcScopeKey, visited);
    }

    /**
     * The names a call may go to.
     *
     * <p>A direct call names its target, and the name is the callee's
     * own.  A call through a function pointer names the POINTER, and the
     * pointer's value is the name of the function it holds - so the
     * pointer's bindings are asked for it.</p>
     *
     * <p>The callee's own name comes FIRST, so that a caller which asks
     * "which of these is the sink" keeps the direct answer when there is
     * one.</p>
     *
     * @param fid       the function the call sits in
     * @param callee    the callee operand
     * @param calleeName the name the callee operand carries
     * @return the names the call may go to
     */
    public Set<String> calleeNamesOf(GlobalFunctionId fid, TacOperand callee,
                                      String calleeName) {
        Set<String> out = new LinkedHashSet<>();
        if (calleeName != null) out.add(calleeName);
        if (callee instanceof TacOperand.TacVar tv) {
            Set<String> targets = targetsOf(fid, tv.name());
            if (targets != null) out.addAll(targets);
        }
        return out;
    }

    /**
     * The bindings of one function.
     *
     * <p>Three forms bind a pointer to a function:</p>
     *
     * <pre>
     *   Assign   funcPtr = TacConst("name");   // direct
     *   Cast     funcPtr = TacConst("name");   // with a type cast
     *   Store  *funcPtr = TacConst("name");   // via a pointer
     *   Assign   funcPtr = badSink;            // the front end lowers
     *                                          // the identifier to a
     *                                          // variable, and the
     *                                          // variable's name has to
     *                                          // be a function for the
     *                                          // assignment to be a
     *                                          // binding
     * </pre>
     *
     * <p>R418: a fourth form is not a binding but a COPY - the value is
     * what the SOURCE pointer holds - and it is recorded as an edge
     * instead:</p>
     *
     * <pre>
     *   Assign   funcPtr = otherPtr;           // a copy of another pointer
     * </pre>
     */
    private void scan(GlobalFunctionId fid, TacFunction fn) {
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar dst = null;
                TacOperand src = null;
                if (ins instanceof TacInstruction.Assign a) {
                    if (a.target() instanceof TacOperand.TacVar tv) {
                        dst = tv;
                    }
                    src = a.source();
                } else if (ins instanceof TacInstruction.Cast c) {
                    if (c.target() instanceof TacOperand.TacVar tv) {
                        dst = tv;
                    }
                    src = c.source();
                } else if (ins instanceof TacInstruction.Store st) {
                    if (st.address() instanceof TacOperand.TacVar tv) {
                        dst = tv;
                    }
                    src = st.value();
                }
                if (dst == null || src == null) continue;
                String targetName = targetNameOf(src);
                // R401: a pointer is an OBJECT, and the key says which
                // object.  A local belongs to the function that HOLDS
                // it, so two functions' locals of the same name do not
                // share one table entry.
                String scopeKey = scopes == null ? null
                        : scopes.keyOfInFile(dst.name(), StorageScopes.fileOf(fid));
                if (targetName == null) {
                    // R418: a COPY.  The value is what the other pointer
                    // holds - it is neither the address of a function nor
                    // a reference to one - so it is not a binding.  The
                    // edge to the source is recorded, and the lookup
                    // follows it.
                    if (src instanceof TacOperand.TacVar srcVar) {
                        recordCopy(fid, dst.name(), srcVar.name(), scopeKey);
                    }
                    continue;
                }
                if (scopeKey != null) {
                    // A file-scope variable is one object of the whole
                    // program: the assignment may sit in another
                    // function than the call, so the entry is keyed by
                    // the scope key the rest of the engine uses.
                    fileTargets.computeIfAbsent(scopeKey, k -> new LinkedHashSet<>())
                            .add(targetName);
                } else {
                    localTargets.computeIfAbsent(fid, k -> new LinkedHashMap<>())
                            .computeIfAbsent(dst.name(), k -> new LinkedHashSet<>())
                            .add(targetName);
                }
            }
        }
    }

    /**
     * R418: the edge of a copy.
     *
     * <p>Three shapes copy a pointer, and they are the three the reader
     * of a binding value already knows: an assignment, an assignment
     * with a type cast, and a store through a pointer.  The source of a
     * store is the VALUE that goes into the memory the address
     * designates - and that memory is what the pointer points at, so the
     * edge names the pointer as well.</p>
     *
     * @param fid      the function the copy sits in
     * @param dstName  the base name of the pointer that is copied into
     * @param srcName  the base name of the pointer that is copied from
     * @param scopeKey the scope key of the destination, or null when the
     *                 destination is a local
     */
    private void recordCopy(GlobalFunctionId fid, String dstName, String srcName,
                            String scopeKey) {
        if (scopeKey != null) {
            // A file-scope pointer is one object of the whole program:
            // the edge is keyed by the scope key the rest of the engine
            // uses, and the source is named by ITS scope key.
            String srcScopeKey = scopes == null ? null
                    : scopes.keyOfInFile(srcName, StorageScopes.fileOf(fid));
            if (srcScopeKey == null) return;
            fileCopies.put(scopeKey, srcScopeKey);
            return;
        }
        // A local belongs to the function that holds it.
        localCopies.computeIfAbsent(fid, k -> new LinkedHashMap<>())
                .put(dstName, srcName);
    }

    /**
     * R416: the bindings of the FILE-SCOPE pointers.
     *
     * <p>A file-scope function pointer holds its target in the program's
     * global table - the initializer is a constant value - and not in an
     * instruction, so the walk of the functions' instructions never sees
     * it.  Before R416 a call through such a pointer reached no sink,
     * whatever the pointer held.</p>
     *
     * <p>Only the ADDRESS shape counts.  A global's initializer may also
     * be a string literal (R321), and the reader of a binding value
     * cannot tell the literal's text from a function's name - so the
     * address is the shape read here, and the question "does this name
     * name a FUNCTION?" is the one the other readers ask too.</p>
     *
     * @param file    the file the global belongs to
     * @param program the program of that file
     */
    private void scanGlobals(String file, TacProgram program) {
        for (TacProgram.GlobalVariable g : program.globals()) {
            if (g.initializer() == null) continue;
            // R420: a COPY of a file-scope pointer is the VARIABLE it
            // copies, and the edge to that variable is what the lookup
            // follows - the same edge a local copy is.
            if (g.initializer() instanceof TacOperand.TacVar srcVar) {
                String dstKey = scopes == null ? null
                        : scopes.keyOfInFile(g.name(), file);
                String srcKey = scopes == null ? null
                        : scopes.keyOfInFile(srcVar.name(), file);
                if (dstKey != null && srcKey != null) {
                    fileCopies.put(dstKey, srcKey);
                }
                continue;
            }
            String targetName = addressTargetNameOf(g.initializer());
            if (targetName == null) continue;
            // A file-scope variable is one object of the whole program:
            // the key is the one the rest of the engine uses for it.
            String scopeKey = scopes == null ? null
                    : scopes.keyOfInFile(g.name(), file);
            if (scopeKey == null) continue;
            fileTargets.computeIfAbsent(scopeKey, k -> new LinkedHashSet<>())
                    .add(targetName);
        }
    }

    /**
     * The name of the function the value names, or null when the value
     * does not name a function.
     *
     * <p>A string constant IS the name.  A variable is the name only if
     * the program says that the name is a function - the front end
     * lowers a function reference to a variable, and a variable that
     * holds an integer holds no function.</p>
     */
    private String targetNameOf(TacOperand src) {
        if (src instanceof TacOperand.TacConst cn) {
            if (cn.value() instanceof String s) {
                return s;
            }
            // R414: the ADDRESS of a function is a value inside a
            // constant too, so it reaches this reader as a constant
            // whose payload is not a String.  The reader that already
            // recognises addresses says which object the constant
            // designates; the name then has to name a FUNCTION, the
            // same question the other two shapes ask - an address of a
            // variable (&data) is not a function reference.
            //
            // R416: that question now has its own method, because the
            // reader of a global's initializer asks it too.
            return addressTargetNameOf(cn);
        }
        if (src instanceof TacOperand.TacVar srcTv) {
            // R322: the name is the BASE name - the SSA version is a
            // field of its own - so it is the same string the store's
            // function symbols carry.
            String candidate = srcTv.name();
            if (isFunctionName(candidate)) return candidate;
        }
        return null;
    }

    /**
     * R416: the name of the function an ADDRESS designates.
     *
     * <p>The address of a function names the same function, so it is a
     * binding value; the address of a VARIABLE names no function.  The
     * question is asked here, once: the reader of a binding value and
     * the reader of a global's initializer both come here.</p>
     *
     * @param src the value
     * @return the function's name, or null when the value is not the
     *         address of a function
     */
    private String addressTargetNameOf(TacOperand src) {
        if (!(src instanceof TacOperand.TacConst cn)) return null;
        TacOperand.AddressOf address = TacAddresses.addressOf(cn);
        if (address == null || !address.designatesNamedObject()) return null;
        String candidate = address.baseName();
        if (isFunctionName(candidate)) return candidate;
        return null;
    }
}
