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
package io.github.maijunsec.fathom.clang.translate;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.clang.ast.AstNode;
import io.github.maijunsec.fathom.clang.ast.AstTranslationUnit;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.LoopInfo;
import io.github.maijunsec.fathom.tac.ir.SourceLocation;
import io.github.maijunsec.fathom.tac.ir.SourceLanguage;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.tac.ir.UnaryOperator;
import io.github.maijunsec.fathom.tac.translate.Mem2Reg;
import io.github.maijunsec.fathom.tac.translate.TacBuilderContext;

/**
 * Lowers the compact Clang AST into the Fathom TAC IR.
 *
 * <p>The SSA / phi / CFG machinery is <em>not</em> re-implemented here:
 * every version bump, block seal and phi placement goes through the
 * shared {@link TacBuilderContext}, exactly like the Eclipse CDT
 * backend does.  That is deliberate — the merge-point phi semantics are
 * the part of the frontend that is easiest to get subtly wrong, and a
 * second implementation would be a second set of bugs.</p>
 *
 * <p>Clang shapes the translator has to know about:</p>
 * <ul>
 *   <li>an assignment is a <em>binary operator</em> with the {@code =}
 *       spelling, not a dedicated node;</li>
 *   <li>{@code +=} and friends are a separate compound-assignment
 *       operator;</li>
 *   <li>expression statements are not wrapped in a node of their own —
 *       they appear directly as a child of the compound statement;</li>
 *   <li>a {@code for} statement reports its three clauses as unnamed
 *       children, so they are told apart by source position.</li>
 * </ul>
 */
public final class ClangTranslator {

    private final TacBuilderContext ctx;
    private final ClangTypeMapper types;
    /** The file the translation unit came from — used for source ranges. */
    private final String file;
    /**
     * The source location of the statement / expression being lowered.
     * Every instruction emitted while it is current is tagged with it,
     * so the downstream findings point at real source ranges.
     */
    private SourceLocation current;

    /**
     * Lambdas that were written inside the function being lowered.  A
     * closure body is <em>not</em> inlined: inlining it would let the
     * closure's {@code return} terminate the enclosing function, which
     * destroys the control-flow graph.  The body is lowered afterwards
     * as a function of its own.
     */
    private final List<AstNode> pendingLambdas = new ArrayList<>();
    /** The lambda ids, in the order they were written. */
    private final Map<String, AstNode> lambdasById = new HashMap<>();
    /** Variables that hold a lambda, mapped to that lambda's id. */
    private final Map<String, String> lambdaByVariable = new HashMap<>();
    /** The class whose method is currently being lowered. */
    private String currentClass = "";
    /**
     * R236: the object the method being lowered belongs to - the {@code this}
     * of the enclosing class.  It is a value of the class's own type, so a
     * member of it is read and written as a member of a real object rather
     * than as a constant.
     */
    private TacOperand.TacVar thisObject;
    /**
     * R237: the receiver parameter of the member function being lowered -
     * the {@code this} the caller passes.  {@code null} for a function
     * that is not a method.
     */
    private TacOperand.TacVar thisReceiver;
    /**
     * R238: the variables that name an <em>object</em> - a class, a struct
     * or a union - in C++, mapped to the address of the memory the object
     * occupies.
     *
     * <p>An object has identity: two pointers to it are the same object,
     * and a write through one of them is visible through the other.  The
     * TAC can only say that when the object lives in memory, so in C++
     * mode an object variable names its address and the contents are read
     * and written through it.  In C mode a struct is a plain value, and
     * that is what the language says - so nothing is registered there and
     * the C shape is untouched.</p>
     */
    private final Map<String, TacOperand.TacVar> objectAddrs =
            new LinkedHashMap<>();
    /**
     * R244: the objects each open scope owns, the innermost scope last.
     *
     * <p>C++ destroys an automatic object when its scope ends.  The
     * scopes are the blocks of a function body, so the stack is pushed
     * and popped with them.</p>
     */
    private final List<List<TacOperand>> objectScopes = new ArrayList<>();
    /**
     * R244: the copies of the by-value object parameters a function
     * owns.  They are destroyed at the end of the function - after the
     * body's locals, because C++ destroys in the reverse order of
     * construction.
     */
    private final List<TacOperand> parameterObjects = new ArrayList<>();
    /** A counter that keeps the closure ids unique across the file. */
    private int lambdaCounter;

    private ClangTranslator(TacBuilderContext ctx, ClangTypeMapper types, String file) {
        this.ctx = ctx;
        this.types = types;
        this.file = file;
    }

    /**
     * R238: does this translator model objects in memory?
     *
     * <p>Only in C++.  In C a {@code struct} is a value: copying it
     * copies the bytes, and there is no identity behind the name.  In
     * C++ a class is an object with an address, a constructor and a
     * lifetime, and the analysis has to see that address or it cannot say
     * anything true about aliasing.</p>
     */
    private boolean objectsInMemory() {
        SourceLanguage language = ctx.program().language();
        return language != null && language.isCpp();
    }

    /**
     * R238: is the type itself an object - a class, a struct or a union?
     *
     * <p>A pointer to a struct is not an object, and neither is a
     * reference to one: both name something else.</p>
     */
    private static boolean isObjectType(TacType t) {
        TacType cur = t;
        for (int depth = 0; depth < 16 && cur != null; depth++) {
            if (cur instanceof TacType.Struct || cur instanceof TacType.Union) {
                return true;
            }
            if (cur instanceof TacType.Qualified q) {
                cur = q.inner();
                continue;
            }
            if (cur instanceof TacType.Atomic a) {
                cur = a.base();
                continue;
            }
            return false;
        }
        return false;
    }

    /**
     * R238: the type of the object a type names, or {@code null} when the
     * type does not name an object.
     *
     * <p>A record is the object itself.  A reference to a record names the
     * object it refers to - the caller keeps that object, so a parameter
     * of that kind is the caller's address rather than a copy.</p>
     */
    private static TacType objectTypeOf(TacType t) {
        if (isObjectType(t)) {
            return t;
        }
        if (t instanceof TacType.Reference r && isObjectType(r.referent())) {
            return r.referent();
        }
        return null;
    }

    /**
     * R244: record an object as owned by the innermost open scope.
     */
    private void recordLocalObject(TacOperand object) {
        if (objectScopes.isEmpty()) {
            objectScopes.add(new ArrayList<>());
        }
        objectScopes.get(objectScopes.size() - 1).add(object);
    }

    /**
     * R244: run the destructors of the objects this scope owns.
     *
     * <p>C++ destroys an automatic object when its scope ends, in the
     * reverse order of construction.</p>
     */
    private void destroyScopeObjects() {
        if (objectScopes.isEmpty() || !canDestroy()) {
            return;
        }
        List<TacOperand> scope = objectScopes.get(objectScopes.size() - 1);
        for (int i = scope.size() - 1; i >= 0; i--) {
            destroyObject(scope.get(i));
        }
        scope.clear();
    }

    /**
     * R244: run the destructors of every object that is still alive.
     *
     * <p>A {@code return} leaves every scope of the function, so every
     * object that is still alive is destroyed.</p>
     *
     * <p>The scopes keep their objects: the path that leaves through
     * the return has destroyed them, but the path that falls through
     * the scope has not - and that path destroys them when the scope
     * ends.  Clearing the scopes here would leave that path with
     * nothing to destroy.</p>
     */
    private void destroyAllObjects() {
        if (!canDestroy()) {
            return;
        }
        for (int s = objectScopes.size() - 1; s >= 0; s--) {
            List<TacOperand> scope = objectScopes.get(s);
            for (int i = scope.size() - 1; i >= 0; i--) {
                destroyObject(scope.get(i));
            }
        }
        for (int i = parameterObjects.size() - 1; i >= 0; i--) {
            destroyObject(parameterObjects.get(i));
        }
    }

    /**
     * R244: destroy the copies of the by-value object parameters.
     *
     * <p>They are destroyed last, because C++ destroys in the reverse
     * order of construction and the parameters were constructed first.</p>
     */
    private void destroyParameterObjects() {
        if (!canDestroy()) {
            return;
        }
        for (int i = parameterObjects.size() - 1; i >= 0; i--) {
            destroyObject(parameterObjects.get(i));
        }
        parameterObjects.clear();
    }

    /**
     * R244: can the destructors run here?
     *
     * <p>The block that follows a {@code return} is the code after the
     * return - C++ never gets there, so nothing is destroyed in it.
     * Without this check the destructors would run twice on the path
     * that leaves the function.</p>
     */
    private boolean canDestroy() {
        if (!objectsInMemory()) {
            return false;
        }
        if (!ctx.hasCurrentBlock() || ctx.currentBlock().isTerminated()) {
            return false;
        }
        return !ctx.currentBlock().label().startsWith("after_return");
    }

    /**
     * R244: run the destructor of one object.
     *
     * @param object the object to destroy
     */
    private void destroyObject(TacOperand object) {
        String dtor = destructorNameOf(object.type());
        if (dtor == null) {
            return;
        }
        TacOperand.TacVar dst = ctx.freshVersion("call", new TacType.Void());
        ctx.emitComment("destructor " + dtor + " runs on the object");
        emit(new TacInstruction.Call(dst,
                new TacOperand.TacConst(dtor, new TacType.Void()),
                List.of(), object));
    }

    /**
     * R243: the name of the destructor of an object type.
     *
     * <p>The TAC names a destructor after the class it belongs to, with a
     * tilde in front: the destructor of {@code T} is {@code ~T}.  In C++
     * a pointer to an object <em>is</em> the object (R238), so the
     * pointee is the type the destructor belongs to.</p>
     *
     * @param type the type of the deleted expression
     * @return the destructor's name, or {@code null} when the type names
     *         no object
     */
    private static String destructorNameOf(TacType type) {
        if (type instanceof TacType.Pointer p) {
            type = p.pointee();
        }
        String name = null;
        if (type instanceof TacType.Struct s) {
            name = s.name();
        } else if (type instanceof TacType.Union u) {
            name = u.name();
        }
        if (name == null || name.isEmpty()) {
            return null;
        }
        return "~" + name;
    }

    /**
     * R238: the address of the object a variable names, or {@code null}
     * when the variable does not name an object.
     */
    private TacOperand objectAddress(String name) {
        return objectAddrs.get(name);
    }

    /**
     * R238: a parameter that names an object.
     *
     * @param name       the parameter's name
     * @param type       the type of the object
     * @param parameter  the parameter variable - the address the caller
     *                   passes
     * @param byReference whether the parameter refers to the caller's
     *                   object (a {@code T&}) rather than to a copy
     */
    private record ObjectParam(String name, TacType type,
                                TacOperand.TacVar parameter,
                                boolean byReference) {
    }

    /**
     * R238: the address of an expression that denotes an object.
     *
     * <p>A variable names its object directly.  A member of an object is
     * reached through the object's address.  Anything else - a temporary,
     * the result of a function call - gets a slot of its own, because an
     * object that is passed around needs an address to live at.</p>
     */
    private TacOperand objectAddressOf(AstNode e, TacType objectType) {
        if (e == null) {
            return null;
        }
        if ("Ref".equals(e.kind())) {
            TacOperand addr = objectAddress(e.str("name", ""));
            if (addr != null) {
                return addr;
            }
        }
        if ("Member".equals(e.kind())) {
            return memberAddress(e);
        }
        TacOperand value = expression(e);
        if (value == null) {
            return null;
        }
        TacOperand.TacVar slot = ctx.alloca(objectType, "object", 0);
        ctx.store(slot, value);
        return slot;
    }

    /** Emit an instruction tagged with the current source location. */
    private void emit(TacInstruction ins) {
        ctx.emit(ins, current);
    }

    /** The source location of a node, or {@code null}. */
    private SourceLocation locationOf(AstNode node) {
        if (node == null || file == null) {
            return null;
        }
        int line = node.line();
        int column = node.column();
        if (line < 1 || column < 1) {
            return null;
        }
        int endLine = Math.max(line, node.endLine());
        int endColumn = node.endColumn();
        if (endLine == line && endColumn < column) {
            endColumn = column;
        }
        try {
            return new SourceLocation.Builder(file, line, column)
                    .end(endLine, endColumn)
                    .build();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /** Translate a whole translation unit into a {@link TacProgram}. */
    public static TacProgram translate(AstTranslationUnit tu) {
        ClangTypeMapper types = new ClangTypeMapper();
        types.harvest(tu.records());
        TacBuilderContext ctx = new TacBuilderContext();
        ctx.resetNamespaceStack();
        ctx.resetClassStack();
        ctx.resetClassFieldAssignments();

        ClangTranslator t = new ClangTranslator(ctx, types, tu.file());

        // The language of the translation unit.  C and C++ are two
        // languages, not one language with a flag: the same construct
        // means different things in the two, and a checker that does
        // not know which one it is looking at produces findings that
        // are wrong in one of them (see SourceLanguage).
        ctx.program().setLanguage(SourceLanguage.fromId(tu.language()));

        for (AstTranslationUnit.Diagnostic d : tu.diagnostics()) {
            // R613: a diagnostic from a system header is the build
            // environment talking about itself, not a problem of the code
            // under analysis.  It keeps its own prefix so that the two
            // kinds can be told apart.
            ctx.addDiagnostic((d.system() ? "clang-system " : "clang ")
                    + d.severity() + " " + d.line() + ":"
                    + d.column() + " " + d.message());
        }

        for (AstNode d : tu.declarations()) {
            try {
                t.declaration(d);
            } catch (Throwable ex) {
                ctx.addProgramProblem(new TacProgram.FunctionProblem(
                        "<global>",
                        "TRANSLATION_ERROR",
                        ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage(),
                        d == null ? "<null>" : d.kind(),
                        d == null ? -1 : d.line(),
                        d == null ? -1 : d.column()));
            }
        }

        int promoted = 0;
        for (TacFunction fn : ctx.program().functions()) {
            promoted += Mem2Reg.run(fn);
        }
        if (promoted > 0) {
            ctx.addDiagnostic("mem2reg: promoted " + promoted + " alloca(s)");
        }
        ctx.addDiagnostic("clang frontend: " + ctx.program().functions().size()
                + " fns, " + ctx.program().globals().size() + " globals");
        return ctx.program();
    }

    // ==================================================================
    //  declarations
    // ==================================================================

    private void declaration(AstNode d) {
        if (d == null) {
            return;
        }
        switch (d.kind()) {
            case "Function":
                function(d);
                return;
            case "Var":
                globalVariable(d);
                return;
            case "Namespace":
                namespace(d);
                return;
            case "Record":
                record(d);
                return;
            case "Enum":
                enumeration(d);
                return;
            case "Typedef":
                typedef(d);
                return;
            case "Template":
                template(d);
                return;
            case "Linkage":
                for (AstNode child : d.nodes("children")) {
                    declaration(child);
                }
                return;
            case "StaticAssert":
            case "Using":
            case "UnknownDecl":
                return;
            default:
                ctx.addDiagnostic("clang: unhandled declaration kind " + d.kind());
        }
    }

    private void function(AstNode fn) {
        function(fn, null);
    }

    /**
     * Lower one function.
     *
     * @param note a comment emitted as the first instruction of the
     *             function, used to report a limitation of the lowering
     */
    private void function(AstNode fn, String note) {
        // R611: a function *declaration* without a body is not a
        // definition.  The CDT backend lowers an IASTFunctionDefinition
        // only, so a declaration (`void *malloc(unsigned long);`)
        // never becomes a TAC function there.  Lowering it here would
        // make the two backends disagree on the set of functions, and
        // would put an empty function into the call graph that has no
        // counterpart in the CDT IR.
        if (fn.node("body") == null) {
            return;
        }
        String bare = fn.str("name", "anon_fn");
        String parent = fn.str("parent", "");
        String ns = ctx.currentNamespace();
        String qualified;
        if (!parent.isEmpty()) {
            qualified = parent + "::" + bare;
        } else if (!ns.isEmpty()) {
            qualified = ns + bare;
        } else {
            qualified = bare;
        }

        TacType ret = types.toTac(fn.type("ret"));
        List<TacOperand.TacVar> params = new ArrayList<>();
        // R238: the parameters that name an object.  The caller passes
        // the address of the object; a by-value parameter copies it, a
        // by-reference parameter works on the caller's object.
        List<ObjectParam> objectParams = new ArrayList<>();
        for (AstNode p : fn.nodes("params")) {
            String pname = p.str("name", "?");
            if (pname.isEmpty()) {
                pname = "?";
            }
            TacType ptype = types.toTac(p.type());
            TacType objectType = objectTypeOf(ptype);
            if (objectsInMemory() && objectType != null) {
                // R238: the parameter names an object, so it is the
                // address of that object.  A reference parameter is the
                // caller's object itself; a by-value parameter is a copy
                // the callee makes on entry.
                TacOperand.TacVar pv = new TacOperand.TacVar(
                        pname, 0, new TacType.Pointer(objectType));
                params.add(pv);
                ctx.recordDeclaredType(pname, ptype);
                boolean byReference = !isObjectType(ptype);
                objectParams.add(new ObjectParam(pname, objectType, pv, byReference));
                continue;
            }
            TacOperand.TacVar pv = new TacOperand.TacVar(pname, 0, ptype);
            params.add(pv);
            ctx.recordDeclaredType(pname, ptype);
        }

        TacFunction f = new TacFunction(bare, qualified, ret, params);
        if (!parent.isEmpty()) {
            f.setEnclosingClass(parent);
        }
        ctx.addFunction(f);
        ctx.recordFunctionLocation(bare, locationOf(fn));
        ctx.enterFunction(f);
        // R238: the objects of this function start empty; the ones it
        // declares are registered as it declares them.
        objectAddrs.clear();
        // R244: the objects this function owns start empty too - the
        // scopes of the body are pushed as the body is lowered.
        objectScopes.clear();
        parameterObjects.clear();
        // R238: a by-value object parameter is the callee's own copy: the
        // caller passes an address, and the copy is made here, on entry.
        for (ObjectParam op : objectParams) {
            if (op.byReference) {
                objectAddrs.put(op.name, op.parameter);
                continue;
            }
            TacOperand.TacVar copy = ctx.alloca(op.type, op.name, 0);
            ctx.store(copy, ctx.load(op.parameter, op.type));
            objectAddrs.put(op.name, copy);
            // R244: the copy is the callee's own object, so the
            // callee destroys it.
            parameterObjects.add(copy);
        }
        // R237: a member function's `this` is the receiver the caller
        // passes.  It is a parameter of the function, so it is defined
        // here, at function entry - not created when the body first
        // mentions it, which would give the body an object of its own
        // instead of the caller's.
        TacOperand.TacVar receiver = null;
        if (hasReceiver(fn, parent)) {
            TacType objectType = types.recordTypeOf(parent);
            if (objectType == null) {
                objectType = TacType.UNKNOWN;
            }
            // R238: the receiver is the address of the object the method
            // is called on - the same thing C++'s `this` is.
            receiver = new TacOperand.TacVar(
                    "this", 0, new TacType.Pointer(objectType));
            f.setReceiverParameter(receiver);
            ctx.declareReceiverParameter(receiver);
        }
        // R609: the function's own location is the fall-back for
        // everything the body does not narrow down itself.
        ctx.pushLocation(locationOf(fn));
        String previousClass = currentClass;
        currentClass = parent;
        // R236: every function has its own `this`; the object of the
        // method being lowered is created when the body mentions it.
        TacOperand.TacVar previousThis = thisObject;
        thisObject = null;
        // R237: a member function's `this` is its receiver parameter, so
        // the body reads the object the caller passed.
        TacOperand.TacVar previousReceiver = thisReceiver;
        thisReceiver = receiver;
        try {
            // R610: the same self-documenting entry comment the CDT
            // backend emits (DeclarationTranslator.translateFunction), so
            // the two backends' TAC are directly comparable — the
            // backend-neutral TAC differ keys off the instruction list.
            ctx.emitComment("function " + bare + " entry"
                    + " (qualified=" + qualified
                    + ", mangled=" + f.mangledName() + ")");
            if (note != null) {
                ctx.emitLimit(note);
            }
            constructorInitialisers(fn);
            memberInitialisers(fn);
            AstNode body = fn.node("body");
            if (body != null) {
                statement(body);
            }
            // R244: the copies of the by-value object parameters are
            // the callee's own objects; they are destroyed last.
            destroyParameterObjects();
        } catch (Throwable ex) {
            ctx.addFunctionProblem(new TacProgram.FunctionProblem(
                    bare,
                    "TRANSLATION_ERROR",
                    ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage(),
                    "ClangFunction",
                    fn.line(),
                    fn.column()));
            if (ctx.hasCurrentBlock() && !ctx.currentBlock().isTerminated()) {
                emit(new TacInstruction.Return(null));
            }
        } finally {
            currentClass = previousClass;
            thisObject = previousThis;
            thisReceiver = previousReceiver;
            ctx.popLocation();
            ctx.exitFunction();
        }
        // The closures written inside this function are lowered now, as
        // functions of their own: inlining them would let the closure's
        // `return` terminate the enclosing function.
        translatePendingLambdas();
    }

    /**
     * R237: does the function have a receiver - the {@code this} the
     * caller passes?
     *
     * <p>An instance member function has one; a free function does not.
     * A static member function does not either: it is called on the
     * class, not on an object, so it has no {@code this}.</p>
     *
     * <p>R238: a constructor has one too.  Its {@code this} is the object
     * the {@code new} expression allocates, and R238 makes that
     * allocation a real constructor call - so there is a caller to pass
     * it.</p>
     *
     * @param fn     the function being lowered
     * @param parent the class the function belongs to, empty when it
     *               belongs to none
     */
    private boolean hasReceiver(AstNode fn, String parent) {
        if (parent == null || parent.isEmpty()) {
            return false;
        }
        if ("static".equals(fn.str("storage", ""))) {
            return false;
        }
        return fn.flag("isMethod") || fn.flag("isCtor");
    }

    /**
     * R241: the constructors a constructor calls before its own body.
     *
     * <p>C++ builds a derived object in three steps: the base
     * subobjects first, then the members, then the body.  The TAC had
     * only the last two - the base constructor was <em>never called</em>,
     * so the base subobject was never built and the base constructor's
     * body was unreachable code.  A method of the base class could
     * therefore read a member that nothing ever wrote.</p>
     *
     * <p>The base constructor runs on the same object: the base subobject
     * is at the front of it, so the receiver of the call is the
     * constructor's own {@code this}.</p>
     *
     * <p>The sidecar tells the two kinds of initialiser apart: a base
     * class initialiser is a call the constructor makes, a member
     * initialiser is a value the member is given.</p>
     */
    private void constructorInitialisers(AstNode fn) {
        if (!objectsInMemory()) {
            return;
        }
        for (AstNode init : fn.nodes("ctorInits")) {
            String cls = init.str("class", "");
            if (cls.isEmpty()) {
                continue;
            }
            List<TacOperand> args = new ArrayList<>();
            for (AstNode a : init.nodes("args")) {
                TacOperand v = expression(a);
                if (v != null) {
                    args.add(v);
                }
            }
            TacOperand.TacVar dst = ctx.freshVersion("call", new TacType.Void());
            ctx.emitComment("base constructor " + cls + " runs on this");
            emit(new TacInstruction.Call(dst,
                    new TacOperand.TacConst(cls, new TacType.Void()),
                    args, thisReceiver));
        }
    }

    /**
     * The member initialiser list of a constructor.
     *
     * <p>R236: the TAC did not model the content of an object, so an
     * initialiser was lowered as an assignment to a local named after the
     * field - the value was visible, but it never reached the object.</p>
     *
     * <p>R238: an object has memory, so an initialiser is a write into
     * the object the constructor is building.  That is also where C++
     * puts it: the member is initialised before the constructor's body
     * runs.</p>
     */
    private void memberInitialisers(AstNode fn) {
        for (AstNode init : fn.nodes("inits")) {
            String field = init.str("field", "?");
            TacType type = types.toTac(init.type("type"));
            if (objectsInMemory()) {
                TacOperand address = fieldAddress(thisObject(), field, type);
                if (address != null) {
                    TacOperand value = memberInitValue(init, address, type);
                    if (value != null) {
                        ctx.store(address, value);
                    }
                }
                continue;
            }
            TacOperand value = expression(init.node("value"));
            if (value == null) {
                value = new TacOperand.TacConst(0L, type);
            }
            TacOperand.TacVar v = ctx.declareVariable(field, type);
            ctx.recordVariableLocation(v, locationOf(init));
            emit(new TacInstruction.Assign(v, value));
        }
    }

    /**
     * R242: the value a member initialiser gives the member.
     *
     * <p>A member of class type is constructed <em>in the member</em> -
     * the constructor runs on the member's own address, not on a
     * temporary somewhere else, and it is the constructor that fills
     * the member in.  A constructor returns nothing, so there is no
     * value to store afterwards: storing the constructor's (meaningless)
     * result would overwrite what the constructor just wrote.</p>
     *
     * @param init    the member initialiser
     * @param address the address of the member inside the object
     * @param type    the member's type
     * @return the value to store, or {@code null} when the member's
     *         constructor has already filled it in
     */
    private TacOperand memberInitValue(AstNode init, TacOperand address,
                                       TacType type) {
        AstNode value = init.node("value");
        if (value != null && "Call".equals(value.kind()) && value.flag("ctor")) {
            call(value, address);
            return null;
        }
        TacOperand v = expression(value);
        if (v == null) {
            v = new TacOperand.TacConst(0L, type);
        }
        return v;
    }

    /**
     * Lower the closures that were written inside the function that has
     * just been finished.
     *
     * <p>A closure becomes a function whose parameters are the captured
     * variables followed by the closure's own parameters.  The call site
     * passes the captured values ahead of the call arguments, so the
     * captured data flow stays visible.</p>
     */
    private void translatePendingLambdas() {
        if (pendingLambdas.isEmpty()) {
            return;
        }
        List<AstNode> lambdas = new ArrayList<>(pendingLambdas);
        pendingLambdas.clear();
        for (AstNode lambda : lambdas) {
            lambdaFunction(lambda);
        }
    }

    /** Lower one closure as a function of its own. */
    private void lambdaFunction(AstNode lambda) {
        String id = lambda.str("id", "lambda");
        List<TacOperand.TacVar> params = new ArrayList<>();
        for (AstNode capture : lambda.nodes("captures")) {
            String name = capture.str("name", "?");
            TacType type = types.toTac(capture.type("type"));
            params.add(new TacOperand.TacVar(name, 0, type));
            ctx.recordDeclaredType(name, type);
        }
        for (AstNode p : lambda.nodes("params")) {
            String name = p.str("name", "?");
            if (name.isEmpty()) {
                name = "?";
            }
            TacType type = types.toTac(p.type());
            params.add(new TacOperand.TacVar(name, 0, type));
            ctx.recordDeclaredType(name, type);
        }
        TacType ret = types.toTac(lambda.type("retType"));
        TacFunction f = new TacFunction(id, id, ret, params);
        ctx.addFunction(f);
        ctx.recordFunctionLocation(id, locationOf(lambda));
        ctx.enterFunction(f);
        // R244: a closure owns none of the objects of the function it
        // was written in - it only captures them.
        objectScopes.clear();
        parameterObjects.clear();
        try {
            AstNode body = lambda.node("body");
            if (body != null) {
                statement(body);
            }
        } catch (Throwable ex) {
            ctx.addFunctionProblem(new TacProgram.FunctionProblem(
                    id,
                    "TRANSLATION_ERROR",
                    ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage(),
                    "ClangLambda",
                    lambda.line(),
                    lambda.column()));
            if (ctx.hasCurrentBlock() && !ctx.currentBlock().isTerminated()) {
                emit(new TacInstruction.Return(null));
            }
        } finally {
            ctx.exitFunction();
        }
    }

    private void globalVariable(AstNode v) {
        String name = v.str("name", "");
        if (name.isEmpty()) {
            return;
        }
        TacType type = types.toTac(v.type());
        ctx.recordDeclaredType(name, type);
        TacOperand.TacVar global = new TacOperand.TacVar(name, 0, type);
        ctx.addGlobal(global);
        ctx.recordGlobalLocation(name, locationOf(v));
        // The initializer of a file-scope variable is a constant
        // expression; there is no enclosing function block to emit it
        // into, so it is recorded as the global's value instead.
        AstNode init = v.node("init");
        if (init != null) {
            ctx.emitComment("global var: " + name + " " + type
                    + " linkage=" + (v.str("storage", "external")));
        }
    }

    private void namespace(AstNode ns) {
        String name = ns.str("name", "");
        if (name.isEmpty()) {
            for (AstNode child : ns.nodes("children")) {
                declaration(child);
            }
            return;
        }
        ctx.pushNamespace(name);
        try {
            for (AstNode child : ns.nodes("children")) {
                declaration(child);
            }
        } finally {
            ctx.popNamespace(name);
        }
    }

    private void record(AstNode r) {
        // The layout itself is carried by the type mapper (harvested from
        // the sidecar's record table); nothing else to do here.
        String name = r.str("name", "");
        if (!name.isEmpty() && r.flag("isDefinition")) {
            ctx.addDiagnostic("clang: record " + name + " declared");
        }
        // The methods of a record are children of the record cursor, so
        // they never reach the top level on their own.
        for (AstNode m : r.nodes("methods")) {
            function(m);
        }
        // R246: a nested class is a child of the enclosing class, so it
        // never reached the top level either - and neither did its
        // methods, which is where the code is.
        for (AstNode nested : r.nodes("nested")) {
            record(nested);
        }
    }

    private void enumeration(AstNode e) {
        String name = e.str("name", "");
        if (name.isEmpty()) {
            return;
        }
        List<String> names = new ArrayList<>();
        List<Long> values = new ArrayList<>();
        for (AstNode c : e.nodes("enumerators")) {
            names.add(c.str("name", "?"));
            values.add((long) c.i("value", 0));
        }
        ctx.recordEnumDecl(new io.github.maijunsec.fathom.tac.ir.EnumDeclInfo(
                name, names, values, false));
    }

    private void typedef(AstNode t) {
        String name = t.str("name", "");
        if (name.isEmpty()) {
            return;
        }
        ctx.recordDeclaredType(name, types.toTac(t.type()));
    }

    private void template(AstNode t) {
        // A template contributes its instantiations; the sidecar already
        // resolved the instantiations it could see, so the children are
        // ordinary declarations.
        for (AstNode child : t.nodes("children")) {
            declaration(child);
        }
        AstNode fn = t.node("fn");
        if (fn == null) {
            return;
        }
        // libclang exposes the *pattern* of a template but never its
        // instantiations, so the pattern body is what can be analysed.
        // That limit is reported rather than silently accepted.
        String name = t.str("name", "?");
        ctx.addDiagnostic("clang: template '" + name
                + "' — only the pattern body is analysed; libclang does"
                + " not expose the instantiations of a template");
        function(fn, "clang: template '" + name + "' — only the pattern"
                + " body is analysed; libclang does not expose the"
                + " instantiations of a template");
    }

    // ==================================================================
    //  statements
    // ==================================================================

    private void statement(AstNode s) {
        if (s == null) {
            return;
        }
        SourceLocation previous = current;
        current = locationOf(s);
        // R609: the shared helpers (gep / load / store / alloca) record
        // their location from this stack, so the instructions they emit
        // point at the statement that caused them.
        ctx.pushLocation(current);
        try {
            statementInner(s);
        } finally {
            ctx.popLocation();
            current = previous;
        }
    }

    private void statementInner(AstNode s) {
        switch (s.kind()) {
            case "Compound": {
                ctx.enterScope();
                // R244: the objects this block declares are destroyed
                // when the block ends.
                objectScopes.add(new ArrayList<>());
                try {
                    for (AstNode child : s.nodes("children")) {
                        statement(child);
                        if (!ctx.hasCurrentBlock()) {
                            break;
                        }
                    }
                    destroyScopeObjects();
                } finally {
                    objectScopes.remove(objectScopes.size() - 1);
                    ctx.exitScope();
                }
                return;
            }
            case "DeclStmt": {
                for (AstNode d : s.nodes("decls")) {
                    localDeclaration(d);
                }
                return;
            }
            case "ExprStmt": {
                expression(s.node("expr"));
                emit(new TacInstruction.Nop());
                return;
            }
            case "NullStmt":
                emit(new TacInstruction.Nop());
                return;
            case "If":
                ifStatement(s);
                return;
            case "While":
                whileStatement(s);
                return;
            case "Do":
                doStatement(s);
                return;
            case "For":
                forStatement(s);
                return;
            case "RangeFor":
                rangeForStatement(s);
                return;
            case "Switch":
                switchStatement(s);
                return;
            case "Try":
                // R235: the try body and the catch handlers are TAC code.
                tryStatement(s);
                return;
            case "Throw":
                // R235: a throw is an unwind edge, not a lost statement.
                throwExpression(s);
                return;
            case "Case":
            case "Default":
                // Handled by the enclosing switch.
                return;
            case "Return": {
                AstNode e = s.node("expr");
                TacOperand v = e == null ? null : expression(e);
                // R244: a return leaves every scope, so every object
                // that is still alive is destroyed.
                destroyAllObjects();
                emit(new TacInstruction.Return(v));
                // R610: seal the block behind the return, exactly like
                // the CDT backend's `StatementTranslator.translateReturn`
                // does.  The sealed block is where the function's
                // implicit end-of-function return lands, so without the
                // seal the Clang backend emits one instruction less per
                // function than the CDT backend and the two IRs differ.
                ctx.sealCurrentBlock(ctx.newLabel("after_return"));
                return;
            }
            case "Break":
                if (ctx.currentBreakLabel() != null) {
                    emit(new TacInstruction.Goto(ctx.currentBreakLabel()));
                    // R610: the CDT backend seals the block behind a
                    // break as well (`after_break`).
                    ctx.sealCurrentBlock(ctx.newLabel("after_break"));
                }
                return;
            case "Continue":
                if (ctx.currentContinueLabel() != null) {
                    emit(new TacInstruction.Goto(ctx.currentContinueLabel()));
                    // R610: the CDT backend seals the block behind a
                    // continue as well (`after_continue`).
                    ctx.sealCurrentBlock(ctx.newLabel("after_continue"));
                }
                return;
            case "Goto": {
                // R611: the label is named exactly like the CDT backend
                // names it (the bare source label), so the two backends'
                // TAC are directly comparable.  The CDT backend also
                // seals the block behind a goto (`after_goto`), which
                // keeps the goto the last instruction of its block and
                // gives the unreachable code that follows its own block.
                emit(new TacInstruction.Goto(s.str("label", "?")));
                ctx.sealCurrentBlock(ctx.newLabel("after_goto"));
                return;
            }
            case "Label": {
                String label = s.str("label", "?");
                // The fall-through into the label: when the current
                // block is still open, the CDT backend emits the edge
                // before it opens the label's block.
                if (ctx.hasCurrentBlock() && !ctx.currentBlock().isTerminated()) {
                    emit(new TacInstruction.Goto(label));
                }
                ctx.sealCurrentBlock(label);
                statement(s.node("body"));
                return;
            }
            case "UnknownStmt":
                // R618: name the Clang cursor kind that fell through, so
                // the coverage matrix says *which* construct was lost.
                ctx.emitDegradation("unhandled statement: ckind="
                        + s.str("ckind", "?")
                        + (s.has("note") ? " note=" + s.str("note", "") : ""));
                return;
            default:
                ctx.emitDegradation("unhandled statement kind " + s.kind());
        }
    }

    private void localDeclaration(AstNode d) {
        if (d == null) {
            return;
        }
        if (!"Var".equals(d.kind())) {
            declaration(d);
            return;
        }
        String name = d.str("name", "");
        if (name.isEmpty()) {
            return;
        }
        TacType type = types.toTac(d.type());
        if (d.flag("isArray")) {
            int len = 0;
            String sizeText = d.str("arraySize", null);
            if (sizeText != null) {
                len = (int) parseInt(sizeText);
            }
            type = new TacType.Array(elementOf(type), Math.max(0L, len));
        }
        ctx.recordDeclaredType(name, type);
        if (objectsInMemory() && isObjectType(type)) {
            // R238: an object occupies memory.  The variable names its
            // address, so every read and every write of it goes through
            // that memory - which is what makes two names for the same
            // object mean the same thing.
            TacOperand.TacVar slot = ctx.alloca(type, name, 0);
            objectAddrs.put(name, slot);
            // R244: the object belongs to the scope it is declared in,
            // and is destroyed when that scope ends.
            recordLocalObject(slot);
            ctx.recordVariableLocation(slot, locationOf(d));
            AstNode init = d.node("init");
            if (init != null) {
                if ("Call".equals(init.kind()) && init.flag("ctor")) {
                    // R238: the initialiser of an object declaration is
                    // the constructor, and the constructor runs on the
                    // object that was just allocated.
                    call(init, slot);
                } else if ("InitList".equals(init.kind())) {
                    // R245: an aggregate initialiser writes the members
                    // into the object - one write per member, each at the
                    // member's own place.
                    initialiseObject(slot, init, type);
                } else {
                    TacOperand value = expression(init);
                    ctx.store(slot, value);
                }
            }
            return;
        }
        TacOperand.TacVar v = ctx.declareVariable(name, type);
        ctx.recordVariableLocation(v, locationOf(d));
        AstNode init = d.node("init");
        if (init != null) {
            if ("InitList".equals(init.kind())) {
                initializerList(v, init, type);
            } else if (type instanceof TacType.Reference ref
                    && bindsToNamedObject(init)) {
                // R282: a C++ reference BINDS to an object; it does not copy
                // the object's value.  Lowered as a copy, the binding took
                // the value the object had at the moment of the binding -
                // which is nothing, for a binding made before the taint
                // arrives - and the taint never reached the reference.
                //
                // The binding holds the ADDRESS of the object it names, and
                // every read of the name loads through it (see
                // reference()).
                TacOperand addr = addressOf(
                        init, new TacType.Pointer(ref.referent()));
                emit(new TacInstruction.Assign(v, addr));
                ctx.recordReferenceBinding(name);
            } else {
                TacOperand value = expression(init);
                emit(new TacInstruction.Assign(v, value));
                if ("Lambda".equals(init.kind())) {
                    // The variable holds the closure, so a call through
                    // it can be resolved to the closure's function.
                    String id = init.str("id", null);
                    if (id != null) {
                        lambdaByVariable.put(name, id);
                    }
                }
            }
        }
    }

    /**
     * R282: does this initialiser designate a NAMED object?
     *
     * <p>A reference binds to an object.  A temporary - the result of a
     * constructor call, say - is not one: it lives only until the end of
     * the full expression, and the address of one does not designate a
     * named object.  A binding to a temporary therefore keeps the copy,
     * and the class of the temporary stays readable off the constructor
     * call that made it (R263).</p>
     *
     * @param init the initialiser of the declaration
     * @return whether the initialiser names an object
     */
    private static boolean bindsToNamedObject(AstNode init) {
        if (init == null) {
            return false;
        }
        if ("Ref".equals(init.kind())) {
            return true;
        }
        if ("Member".equals(init.kind()) || "Index".equals(init.kind())) {
            AstNode base = init.node("base");
            return base != null && "Ref".equals(base.kind());
        }
        return false;
    }

    /**
     * Field-by-field initialisation of an aggregate.
     */
    private void initializerList(TacOperand.TacVar target, AstNode list, TacType type) {
        TacType aggregate = ClangTypeMapper.aggregateOf(type);
        List<AstNode> inits = list.nodes("inits");
        List<String> fieldNames;
        List<TacType> fieldTypes;
        // R235: a union is an aggregate like a struct.  A brace-init list
        // of a union initialises its *first* member, so only that member is
        // written.
        boolean isUnion = aggregate instanceof TacType.Union;
        if (aggregate instanceof TacType.Struct s) {
            fieldNames = s.fieldNames();
            fieldTypes = s.fields();
        } else if (aggregate instanceof TacType.Union u) {
            fieldNames = u.memberNames();
            fieldTypes = u.alternatives();
        } else {
            fieldNames = null;
            fieldTypes = null;
        }
        if (fieldNames != null) {
            for (int i = 0; i < inits.size(); i++) {
                AstNode in = inits.get(i);
                String field;
                AstNode valueNode;
                if ("Designated".equals(in.kind())) {
                    // `{.x = 4}` names the field it initialises.  The CDT
                    // backend lowers a designated initialiser into a field
                    // store; the same shape is used here so the value
                    // reaches the field it belongs to.
                    AstNode designator = in.node("designator");
                    field = designator == null ? null : designator.str("name", null);
                    valueNode = in.node("value");
                    if (field == null) {
                        ctx.emitDegradation("designated initialiser without a field name");
                        continue;
                    }
                    int ord = types.fieldOrdinalOf(aggregate, field);
                    if (ord < 0) {
                        ctx.emitDegradation("designated initialiser names an unknown field: " + field);
                        continue;
                    }
                    TacType fieldType = memberType(aggregate, field, fieldNames, fieldTypes, ord);
                    TacOperand value = valueNode == null
                            ? new TacOperand.TacConst(0L, TacType.UNKNOWN)
                            : expression(valueNode);
                    TacOperand.TacVar rebuilt = ctx.freshVersion(
                            "init_" + field, aggregate);
                    emit(new TacInstruction.InsertValue(
                            rebuilt, target, value, List.of(ord)));
                    target = rebuilt;
                    continue;
                }
                if (isUnion && i > 0) {
                    // Only the first member of a union is initialised.
                    ctx.emitComment("union initialiser: only the first member is initialised");
                    break;
                }
                if (i >= fieldNames.size()) {
                    ctx.emitDegradation("initializer list has more elements than the struct has fields");
                    break;
                }
                field = fieldNames.get(i);
                TacType fieldType = i < fieldTypes.size() ? fieldTypes.get(i) : TacType.UNKNOWN;
                TacOperand value;
                if ("InitList".equals(in.kind())) {
                    TacOperand.TacVar nested = ctx.freshVersion(
                            "init_" + field, fieldType);
                    initializerList(nested, in, fieldType);
                    value = nested;
                } else {
                    value = expression(in);
                }
                int ordinal = types.fieldOrdinalOf(aggregate, field);
                TacOperand.TacVar rebuilt = ctx.freshVersion(
                        "init_" + field, aggregate);
                emit(new TacInstruction.InsertValue(rebuilt, target, value, List.of(ordinal)));
                target = rebuilt;
            }
            emit(new TacInstruction.Assign(target, target));
            return;
        }
        TacType array = arrayOf(type);
        if (array != null) {
            // A brace-init list of an array is an element-wise store.
            // The CDT backend lowers it the same way (an ArrayStore per
            // clause); without it the whole initialiser was dropped and
            // the array stayed empty.
            TacType elementType = array instanceof TacType.Array a
                    ? a.element() : TacType.UNKNOWN;
            for (int i = 0; i < inits.size(); i++) {
                AstNode in = inits.get(i);
                TacOperand value;
                if ("InitList".equals(in.kind())) {
                    // R245: an element that is itself an aggregate is
                    // built member by member.  Before this it was stored
                    // as a zero, so the element kept no value at all.
                    if (ClangTypeMapper.aggregateOf(elementType) != null) {
                        TacOperand.TacVar element = ctx.freshVersion(
                                "init_element", elementType);
                        initializerList(element, in, elementType);
                        value = element;
                    } else {
                        value = new TacOperand.TacConst(0L, TacType.UNKNOWN);
                    }
                } else if ("Designated".equals(in.kind())) {
                    AstNode valueNode = in.node("value");
                    value = valueNode == null
                            ? new TacOperand.TacConst(0L, TacType.UNKNOWN)
                            : expression(valueNode);
                } else {
                    value = expression(in);
                }
                TacOperand index = new TacOperand.TacConst((long) i,
                        new TacType.Primitive(TacType.PrimitiveKind.INT, 0));
                emit(new TacInstruction.ArrayStore(target, index, value));
            }
            return;
        }
        ctx.emitDegradation("initializer list for a non-aggregate type");
    }

    /**
     * R245: write an aggregate initialiser into the object it initialises.
     *
     * <p>An object lives in memory (R238), so an initialiser is a write into
     * the object - one write per member, each at the member's own place.
     * Before R245 the whole object was stored with a single value (the last
     * element of the list), so every member of the object ended up with the
     * value of one unrelated field, and the members the list did not reach
     * were never written at all.</p>
     *
     * <p>A designated initialiser names the member it writes, so the write
     * goes to that member and not to the member that happens to sit at the
     * same position in the list.</p>
     *
     * @param object the address of the object the initialiser fills
     * @param list   the initialiser list
     * @param type   the type of the object
     */
    private void initialiseObject(TacOperand object, AstNode list, TacType type) {
        TacType aggregate = ClangTypeMapper.aggregateOf(type);
        if (aggregate == null) {
            // Not an aggregate: the list is a value of some other type.
            TacOperand value = expression(list);
            if (value != null) {
                ctx.store(object, value);
            }
            return;
        }
        List<String> fieldNames;
        List<TacType> fieldTypes;
        // R235: a union is an aggregate like a struct.  A brace-init list
        // of a union initialises its *first* member, so only that member is
        // written.
        boolean isUnion = aggregate instanceof TacType.Union;
        if (aggregate instanceof TacType.Struct s) {
            fieldNames = s.fieldNames();
            fieldTypes = s.fields();
        } else if (aggregate instanceof TacType.Union u) {
            fieldNames = u.memberNames();
            fieldTypes = u.alternatives();
        } else {
            fieldNames = List.of();
            fieldTypes = List.of();
        }
        List<AstNode> inits = list.nodes("inits");
        for (int i = 0; i < inits.size(); i++) {
            AstNode in = inits.get(i);
            String field;
            AstNode valueNode = in;
            if ("Designated".equals(in.kind())) {
                AstNode designator = in.node("designator");
                field = designator == null ? null : designator.str("name", null);
                valueNode = in.node("value");
                if (field == null) {
                    ctx.emitDegradation("designated initialiser without a field name");
                    continue;
                }
            } else {
                if (isUnion && i > 0) {
                    ctx.emitComment("union initialiser: only the first member is initialised");
                    break;
                }
                if (i >= fieldNames.size()) {
                    ctx.emitDegradation("initializer list has more elements than the struct has fields");
                    break;
                }
                field = fieldNames.get(i);
            }
            int ordinal = types.fieldOrdinalOf(aggregate, field);
            if (ordinal < 0) {
                ctx.emitDegradation("initializer names an unknown field: " + field);
                continue;
            }
            TacType fieldType = memberType(aggregate, field, fieldNames, fieldTypes, ordinal);
            TacOperand address = fieldAddress(object, field, fieldType);
            if (address == null) {
                continue;
            }
            if (valueNode != null && "InitList".equals(valueNode.kind())) {
                // A member of aggregate type is filled member by member, in
                // the member's own place.
                initialiseObject(address, valueNode, fieldType);
                continue;
            }
            if (valueNode != null && "Call".equals(valueNode.kind())
                    && valueNode.flag("ctor")) {
                // A member of class type is constructed in the member: the
                // constructor runs on the member's own address.
                call(valueNode, address);
                continue;
            }
            TacOperand value = valueNode == null
                    ? new TacOperand.TacConst(0L, fieldType)
                    : expression(valueNode);
            if (value != null) {
                ctx.store(address, value);
            }
        }
    }

    /** Peel a type down to the array it describes, or {@code null}. */
    private static TacType arrayOf(TacType t) {
        TacType cur = t;
        for (int depth = 0; depth < 16 && cur != null; depth++) {
            if (cur instanceof TacType.Array) {
                return cur;
            }
            if (cur instanceof TacType.Qualified q) { cur = q.inner(); continue; }
            if (cur instanceof TacType.Atomic a) { cur = a.base(); continue; }
            if (cur instanceof TacType.Pointer p) { cur = p.pointee(); continue; }
            if (cur instanceof TacType.Reference r) { cur = r.referent(); continue; }
            return null;
        }
        return null;
    }

    /**
     * R251: a brace-init list that is not a field-wise aggregate
     * initialisation is an array of its elements.
     *
     * <p>{@code std::initializer_list<int>{1, 2, 3}} holds an array of three
     * integers - the list does not describe the members of the class, it
     * <em>is</em> the value that is passed.  Read as a field-wise
     * initialisation the elements past the first were dropped one by one,
     * and the list of an {@code initializer_list} - one member - lost every
     * element it had, so nothing inside it was analysed.</p>
     */
    private TacOperand initListAsArray(List<AstNode> inits) {
        List<TacOperand> values = new ArrayList<>();
        for (AstNode in : inits) {
            AstNode valueNode = "Designated".equals(in.kind())
                    ? in.node("value") : in;
            TacOperand v = valueNode == null
                    ? new TacOperand.TacConst(0L, TacType.UNKNOWN)
                    : expression(valueNode);
            values.add(v == null
                    ? new TacOperand.TacConst(0L, TacType.UNKNOWN) : v);
        }
        TacType element = TacType.UNKNOWN;
        if (!values.isEmpty() && values.get(0).type() != null) {
            element = values.get(0).type();
        }
        TacOperand.TacVar array = ctx.freshVersion("init_list",
                new TacType.Array(element, values.size()));
        for (int i = 0; i < values.size(); i++) {
            TacOperand index = new TacOperand.TacConst((long) i,
                    new TacType.Primitive(TacType.PrimitiveKind.INT, 0));
            emit(new TacInstruction.ArrayStore(array, index, values.get(i)));
        }
        return array;
    }

    private void ifStatement(AstNode s) {
        // R234: an `if` may carry an init statement (C++17 / C23).  It
        // runs before the condition, in the block the `if` itself opens.
        statement(s.node("init"));
        TacOperand cond = expression(s.node("cond"));
        if (cond == null) {
            cond = new TacOperand.TacConst(1L, TacType.UNKNOWN);
        }
        String thenLabel = ctx.newLabel("if_then");
        String elseLabel = s.node("els") != null ? ctx.newLabel("if_else") : null;
        String mergeLabel = ctx.newLabel("if_merge");

        if (elseLabel != null) {
            emit(new TacInstruction.Branch(cond, thenLabel, elseLabel));
        } else {
            emit(new TacInstruction.Branch(cond, thenLabel, mergeLabel));
        }
        ctx.sealCurrentBlock(thenLabel);
        statement(s.node("then"));
        if (ctx.hasCurrentBlock()) {
            emit(new TacInstruction.Goto(mergeLabel));
        }
        if (elseLabel != null) {
            ctx.sealCurrentBlock(elseLabel);
            statement(s.node("els"));
            if (ctx.hasCurrentBlock()) {
                emit(new TacInstruction.Goto(mergeLabel));
            }
        }
        ctx.sealCurrentBlock(mergeLabel);
    }

    private void whileStatement(AstNode s) {
        String testLabel = ctx.newLabel("while_test");
        String bodyLabel = ctx.newLabel("while_body");
        String exitLabel = ctx.newLabel("while_exit");
        ctx.pushLoop(exitLabel, testLabel);
        String preTestLabel = ctx.currentBlock() == null
                ? null : ctx.currentBlock().label();
        emit(new TacInstruction.Goto(testLabel));
        ctx.sealCurrentBlock(testLabel);
        // R610: the R140 LoopPhi at the while-loop's test block, exactly
        // like the CDT backend's `StatementTranslator.translateWhile`.
        // The induction var is the condition's leftmost identifier; the
        // look-up happens BEFORE the condition is translated so the var's
        // pre-loop SSA version is used.
        if (preTestLabel != null && s.node("cond") != null) {
            String varName = leftmostRefName(s.node("cond"));
            if (varName != null) {
                TacOperand.TacVar indVar = ctx.currentDef(varName);
                if (indVar != null) {
                    emitLoopPhi(indVar, testLabel, preTestLabel, bodyLabel);
                }
            }
        }
        TacOperand cond = expression(s.node("cond"));
        if (cond == null) {
            cond = new TacOperand.TacConst(1L, TacType.UNKNOWN);
        }
        emit(new TacInstruction.Branch(cond, bodyLabel, exitLabel));
        ctx.sealCurrentBlock(bodyLabel);
        statement(s.node("body"));
        if (ctx.hasCurrentBlock()) {
            emit(new TacInstruction.Goto(testLabel));
        }
        ctx.sealCurrentBlock(exitLabel);
        ctx.popLoop();
        // R609: a while-loop has no init / step slots, so the entry is
        // non-canonical and only the structural labels are populated.
        ctx.recordLoop(new LoopInfo(testLabel, bodyLabel, testLabel, exitLabel,
                null, null, null, null, null, false));
    }

    private void doStatement(AstNode s) {
        String bodyLabel = ctx.newLabel("do_body");
        String testLabel = ctx.newLabel("do_test");
        String exitLabel = ctx.newLabel("do_exit");
        ctx.pushLoop(exitLabel, testLabel);
        emit(new TacInstruction.Goto(bodyLabel));
        ctx.sealCurrentBlock(bodyLabel);
        statement(s.node("body"));
        if (ctx.hasCurrentBlock()) {
            emit(new TacInstruction.Goto(testLabel));
        }
        ctx.sealCurrentBlock(testLabel);
        // R610: the R140 LoopPhi at the do-while's test block.  The
        // test block has exactly one predecessor (the body's back edge),
        // so both the pre-label and the back-label are the body block.
        // The look-up happens AFTER the body is translated, so the var's
        // version is the one the first condition check sees.
        if (s.node("cond") != null) {
            String varName = leftmostRefName(s.node("cond"));
            if (varName != null) {
                TacOperand.TacVar indVar = ctx.currentDef(varName);
                if (indVar != null) {
                    emitLoopPhi(indVar, testLabel, bodyLabel, bodyLabel);
                }
            }
        }
        TacOperand cond = expression(s.node("cond"));
        if (cond == null) {
            cond = new TacOperand.TacConst(1L, TacType.UNKNOWN);
        }
        emit(new TacInstruction.Branch(cond, bodyLabel, exitLabel));
        ctx.sealCurrentBlock(exitLabel);
        ctx.popLoop();
        // R609: a do-while's step target is its test block, the same
        // shape as the while-loop's.
        ctx.recordLoop(new LoopInfo(testLabel, bodyLabel, testLabel, exitLabel,
                null, null, null, null, null, false));
    }

    /**
     * R610: emit the {@link TacInstruction.LoopPhi} of the R135 / R140
     * structural marker, exactly like the CDT backend's
     * {@code StatementTranslator.emitLoopPhi}.  The Phi is the no-op
     * form: both incoming edges carry the induction variable's current
     * SSA version.  It is structurally meaningful (the target IS the
     * induction variable and the header label IS the loop's test block)
     * without rewriting the SSA, and the R136 / R137 consumers use it
     * to recognise the loop's re-entry point.
     */
    private void emitLoopPhi(TacOperand.TacVar indVar,
                             String testLabel,
                             String preLabel,
                             String backLabel) {
        List<TacInstruction.Phi.Incoming> inc = new ArrayList<>();
        inc.add(new TacInstruction.Phi.Incoming(preLabel, indVar));
        inc.add(new TacInstruction.Phi.Incoming(backLabel, indVar));
        emit(new TacInstruction.LoopPhi(indVar, testLabel, inc));
    }

    /**
     * R610: the name of the leftmost identifier of an expression — the
     * candidate induction variable of a loop.  The walk is depth-first
     * and left-to-right, mirroring the CDT backend's
     * {@code StatementTranslator.leftmostIdExpression}: for {@code i < 10}
     * it yields {@code i}, for {@code a.b.c < 10} it yields {@code a},
     * for {@code 1 < i} it yields {@code i}, and for {@code (i + 1) < 10}
     * it yields {@code i}.
     */
    private String leftmostRefName(AstNode e) {
        if (e == null) {
            return null;
        }
        switch (e.kind()) {
            case "Ref": {
                String n = e.str("name", "");
                return n.isEmpty() ? null : n;
            }
            case "Bin": {
                String l = leftmostRefName(e.node("lhs"));
                return l != null ? l : leftmostRefName(e.node("rhs"));
            }
            case "Un":
                return leftmostRefName(e.node("operand"));
            case "Cond": {
                String c = leftmostRefName(e.node("cond"));
                if (c != null) return c;
                String t = leftmostRefName(e.node("then"));
                return t != null ? t : leftmostRefName(e.node("els"));
            }
            case "Call":
                return leftmostRefName(e.node("callee"));
            case "Member":
            case "Index":
                return leftmostRefName(e.node("base"));
            case "Cast":
                return leftmostRefName(e.node("sub"));
            default:
                return null;
        }
    }

    private void forStatement(AstNode s) {
        String testLabel = ctx.newLabel("for_test");
        String bodyLabel = ctx.newLabel("for_body");
        String stepLabel = ctx.newLabel("for_step");
        String exitLabel = ctx.newLabel("for_exit");
        ctx.pushLoop(exitLabel, stepLabel);

        AstNode init = s.node("init");
        if (init != null) {
            if ("DeclStmt".equals(init.kind())) {
                statement(init);
            } else {
                expression(init);
                emit(new TacInstruction.Nop());
            }
        }

        String preTestLabel = ctx.currentBlock() == null
                ? null : ctx.currentBlock().label();
        emit(new TacInstruction.Goto(testLabel));
        ctx.sealCurrentBlock(testLabel);

        // R610: the R135 LoopPhi at the for-loop's test block, exactly
        // like the CDT backend's `StatementTranslator.translateFor`.  A
        // canonical for-loop's induction variable comes from the
        // detected induction triple; a non-canonical one (no step, or a
        // step that is not a simple advance) falls back to the
        // condition's leftmost identifier, whose back edge is the body
        // block.
        //
        // The induction triple is detected ONCE, here, and reused for the
        // LoopInfo below.  The CDT backend detects it twice (once for the
        // LoopPhi and once for the LoopInfo), which re-translates the
        // initialiser / bound / step a second time; for the common
        // shapes that re-translation emits nothing (a literal, a plain
        // identifier), but for an initialiser that is a call it would
        // emit the call twice.  Detecting it once keeps the two backends
        // in agreement without the duplicate.
        LoopInduction induction = detectCanonicalFor(s);
        if (preTestLabel != null) {
            TacOperand.TacVar indVar = null;
            String backLabel = null;
            if (induction != null) {
                indVar = induction.var;
                backLabel = stepLabel;
            } else {
                String varName = leftmostRefName(s.node("cond"));
                if (varName != null) {
                    TacOperand def = ctx.currentDef(varName);
                    if (def instanceof TacOperand.TacVar v) {
                        indVar = v;
                        backLabel = bodyLabel;
                    }
                }
            }
            if (indVar != null) {
                emitLoopPhi(indVar, testLabel, preTestLabel, backLabel);
            }
        }
        TacOperand cond = expression(s.node("cond"));
        if (cond == null) {
            cond = new TacOperand.TacConst(1L, TacType.UNKNOWN);
        }
        emit(new TacInstruction.Branch(cond, bodyLabel, exitLabel));
        ctx.sealCurrentBlock(bodyLabel);
        statement(s.node("body"));
        if (ctx.hasCurrentBlock()) {
            emit(new TacInstruction.Goto(stepLabel));
        }
        ctx.sealCurrentBlock(stepLabel);
        AstNode inc = s.node("inc");
        if (inc != null) {
            expression(inc);
            emit(new TacInstruction.Nop());
        }
        emit(new TacInstruction.Goto(testLabel));
        ctx.sealCurrentBlock(exitLabel);
        ctx.popLoop();

        // R609: record the loop's structural side-table entry, mirroring
        // the CDT backend (StatementTranslator.translateFor).  The
        // side-table is what the loop-bound rule consumes; without it the
        // rule never fires on this backend, because the rule is a pure
        // consumer of the induction triple and the four labels.
        if (induction != null) {
            ctx.recordLoop(new LoopInfo(testLabel, bodyLabel, stepLabel, exitLabel,
                    induction.var, induction.init, induction.bound, induction.step,
                    induction.op, true));
        } else {
            ctx.recordLoop(new LoopInfo(testLabel, bodyLabel, stepLabel, exitLabel,
                    null, null, null, null, null, false));
        }
        // R610: the R132-loop comment, so an IR dump can be grepped for
        // the loop structure without consulting the side-table.  It goes
        // into the exit block (the current block at this point) and names
        // the header label, exactly like the CDT backend.
        ctx.emitComment("R132-loop: header=" + testLabel
                + " body=" + bodyLabel
                + " step=" + stepLabel
                + " exit=" + exitLabel
                + (induction != null
                    ? " induction=" + induction.var
                      + " init=" + induction.init
                      + " bound=" + induction.bound
                      + " op=" + induction.op
                      + " step=" + induction.step
                    : ""));
    }

    /**
     * The induction triple of a canonical {@code for (T i = init; i OP
     * bound; i += step)} loop, or {@code null} when the loop does not
     * have that shape.
     *
     * <p>The detection mirrors the CDT backend's
     * {@code StatementTranslator.detectCanonicalFor}: the condition has
     * to be a sign comparison of a variable against an expression, the
     * initialiser has to define that same variable, and the step has to
     * advance it.  A loop that does not fit stays non-canonical, which
     * tells the consumer to treat the loop as unanalysed rather than to
     * assert a range that is not there.</p>
     */
    private LoopInduction detectCanonicalFor(AstNode s) {
        AstNode cond = s.node("cond");
        if (cond == null || !"Bin".equals(cond.kind())) {
            return null;
        }
        BinaryOperator cmp = binaryOperator(cond.str("op", ""));
        if (cmp != BinaryOperator.LT && cmp != BinaryOperator.LE
                && cmp != BinaryOperator.GT && cmp != BinaryOperator.GE) {
            return null;
        }
        AstNode lhs = cond.node("lhs");
        if (lhs == null || !"Ref".equals(lhs.kind())) {
            return null;
        }
        String varName = lhs.str("name", "");
        if (varName.isEmpty()) {
            return null;
        }
        TacOperand initExpr = null;
        AstNode init = s.node("init");
        if (init != null && "DeclStmt".equals(init.kind())) {
            List<AstNode> decls = init.nodes("decls");
            if (decls.size() != 1) {
                return null;
            }
            AstNode d = decls.get(0);
            if (!varName.equals(d.str("name", ""))) {
                return null;
            }
            AstNode value = d.node("init");
            if (value == null) {
                return null;
            }
            initExpr = expression(value);
        } else if (init != null) {
            // `for (i = 0; ...)` — the initialiser is an assignment.
            AstNode e = "ExprStmt".equals(init.kind()) ? init.node("expr") : init;
            if (e == null || !"Bin".equals(e.kind()) || !"=".equals(e.str("op", ""))) {
                return null;
            }
            AstNode lhsInit = e.node("lhs");
            if (lhsInit == null || !"Ref".equals(lhsInit.kind())
                    || !varName.equals(lhsInit.str("name", ""))) {
                return null;
            }
            initExpr = expression(e.node("rhs"));
        }
        if (initExpr == null) {
            return null;
        }
        TacOperand boundExpr = expression(cond.node("rhs"));
        if (boundExpr == null) {
            return null;
        }
        TacOperand stepExpr = null;
        AstNode inc = s.node("inc");
        if (inc == null) {
            return null;
        }
        if ("Un".equals(inc.kind())) {
            String uop = inc.str("op", "");
            if (!"++".equals(uop) && !"--".equals(uop)) {
                return null;
            }
            AstNode operand = inc.node("operand");
            if (operand == null || !"Ref".equals(operand.kind())
                    || !varName.equals(operand.str("name", ""))) {
                return null;
            }
            stepExpr = new TacOperand.TacConst("++".equals(uop) ? 1L : -1L,
                    TacType.UNKNOWN);
        } else if ("CompoundAssign".equals(inc.kind())) {
            String iop = inc.str("op", "");
            if (!"+=".equals(iop) && !"-=".equals(iop)) {
                return null;
            }
            AstNode lhsInc = inc.node("lhs");
            if (lhsInc == null || !"Ref".equals(lhsInc.kind())
                    || !varName.equals(lhsInc.str("name", ""))) {
                return null;
            }
            stepExpr = expression(inc.node("rhs"));
        } else {
            return null;
        }
        if (stepExpr == null) {
            return null;
        }
        return new LoopInduction(new TacOperand.TacVar(varName, 0, null),
                initExpr, boundExpr, stepExpr, cmp);
    }

    /** The induction triple of a canonical for-loop. */
    private record LoopInduction(TacOperand.TacVar var,
                                 TacOperand init,
                                 TacOperand bound,
                                 TacOperand step,
                                 BinaryOperator op) { }

    private void rangeForStatement(AstNode s) {
        String testLabel = ctx.newLabel("range_test");
        String bodyLabel = ctx.newLabel("range_body");
        String exitLabel = ctx.newLabel("range_exit");
        ctx.pushLoop(exitLabel, testLabel);
        AstNode var = s.node("var");
        if (var != null) {
            localDeclaration(var);
        }
        emit(new TacInstruction.Goto(testLabel));
        ctx.sealCurrentBlock(testLabel);
        // The range expression is translated for its side effects; it is
        // not the loop condition.
        expression(s.node("range"));
        // R234: the loop ends when the range is exhausted.  That cannot
        // be decided without the iterator protocol, and the range object
        // itself is never null — using it as the condition made the exit
        // unreachable, so the loop looked infinite.  An undefined value
        // is the honest answer: the loop may end, and it may not.
        TacOperand.TacVar cond = ctx.freshVersion("range_cond", TacType.UNKNOWN);
        emit(new TacInstruction.Branch(cond, bodyLabel, exitLabel));
        ctx.sealCurrentBlock(bodyLabel);
        statement(s.node("body"));
        if (ctx.hasCurrentBlock()) {
            emit(new TacInstruction.Goto(testLabel));
        }
        ctx.sealCurrentBlock(exitLabel);
        ctx.popLoop();
    }

    /**
     * R610: lower a {@code switch} statement the way the CDT backend
     * does ({@code StatementTranslator.translateSwitch}).
     *
     * <p>The previous Clang implementation walked the switch body
     * straight-line and ignored the cases entirely: the dispatch was
     * missing, the case bodies were not separated into blocks, and every
     * case's code was emitted as if it were the only one.  A Juliet
     * "flow variant" file selects its bad / good variant through exactly
     * such a switch, so the Clang backend analysed <em>all</em> the
     * variants as one straight-line path &mdash; which both duplicates
     * the code (every array access appears twice) and loses the
     * dispatch.</p>
     *
     * <p>The shape now matches the CDT backend: a {@code switch_dispatch}
     * block holding the {@link TacInstruction.Switch}, one
     * {@code case_body} block per case, a {@code default_body} block for
     * the default, and a {@code break} that leaves to {@code switch_exit}.</p>
     */
    private void switchStatement(AstNode s) {
        // R234: a `switch` may carry an init statement (C++17 / C23).
        statement(s.node("init"));
        TacOperand cond = expression(s.node("cond"));
        if (cond == null) {
            cond = new TacOperand.TacConst(0L, TacType.UNKNOWN);
        }
        String exitLabel = ctx.newLabel("switch_exit");
        // A `break` inside the switch leaves to the switch's exit; a
        // `continue` inside it belongs to the enclosing loop.  R234: the
        // switch therefore pushes only the break target — pushing it as
        // a loop made `continue` jump out of the switch.
        ctx.pushSwitch(exitLabel);

        AstNode body = s.node("body");
        List<AstNode> children = new ArrayList<>();
        if (body != null) {
            if ("Compound".equals(body.kind())) {
                children.addAll(body.nodes("children"));
            } else {
                children.add(body);
            }
        }

        String defaultLabel = exitLabel;
        List<String> caseLabels = new ArrayList<>();
        List<Long> caseValues = new ArrayList<>();
        for (AstNode ch : children) {
            if ("Case".equals(ch.kind())) {
                caseLabels.add(ctx.newLabel("case_body"));
                caseValues.add(caseValue(ch));
            } else if ("Default".equals(ch.kind())) {
                defaultLabel = ctx.newLabel("default_body");
            }
        }

        if (!caseLabels.isEmpty()) {
            List<TacInstruction.Case> cases = new ArrayList<>();
            for (int i = 0; i < caseLabels.size(); i++) {
                cases.add(new TacInstruction.Case(caseValues.get(i), caseLabels.get(i)));
            }
            String dispatchLabel = ctx.newLabel("switch_dispatch");
            if (ctx.hasCurrentBlock()) {
                emit(new TacInstruction.Goto(dispatchLabel));
            }
            ctx.sealCurrentBlock(dispatchLabel);
            emit(new TacInstruction.Switch(cond, defaultLabel, cases));
        } else if (!defaultLabel.equals(exitLabel)) {
            String dispatchLabel = ctx.newLabel("switch_dispatch");
            if (ctx.hasCurrentBlock()) {
                emit(new TacInstruction.Goto(dispatchLabel));
            }
            ctx.sealCurrentBlock(dispatchLabel);
            emit(new TacInstruction.Goto(defaultLabel));
        }

        int caseIdx = 0;
        for (AstNode ch : children) {
            if ("Case".equals(ch.kind())) {
                ctx.sealCurrentBlock(caseLabels.get(caseIdx));
                caseIdx++;
                AstNode caseBody = ch.node("body");
                if (caseBody != null) {
                    statement(caseBody);
                }
            } else if ("Default".equals(ch.kind())) {
                ctx.sealCurrentBlock(defaultLabel);
                AstNode defaultBody = ch.node("body");
                if (defaultBody != null) {
                    statement(defaultBody);
                }
            } else {
                // A statement between two cases belongs to the case that
                // precedes it (e.g. the `break;` that ends a case).
                statement(ch);
            }
        }
        if (ctx.hasCurrentBlock()) {
            emit(new TacInstruction.Goto(exitLabel));
        }
        ctx.popSwitch();
        ctx.sealCurrentBlock(exitLabel);
    }

    /**
     * R610: the integer value of a {@code case} label, read without
     * emitting an instruction (a case label is a constant, so lowering
     * it as an expression would only add a dead instruction).
     */
    private long caseValue(AstNode caseNode) {
        AstNode v = caseNode.node("value");
        if (v == null) {
            return 0L;
        }
        if ("IntLit".equals(v.kind())) {
            try {
                return parseInt(v.str("value", "0"));
            } catch (RuntimeException ignored) {
                // fall through to the generic path
            }
        }
        TacOperand op = expression(v);
        if (op instanceof TacOperand.TacConst c) {
            // R234: a character constant is a `Character`, not a
            // `Number`.  It used to fall through to 0, so `case 'a'`
            // dispatched to the same arm as `case 0`.
            if (c.value() instanceof Number n) return n.longValue();
            if (c.value() instanceof Character ch) return ch;
        }
        return 0L;
    }

    // ==================================================================
    //  exceptions
    // ==================================================================

    /**
     * R235: lower a C++ try statement.
     *
     * <p>The try body and every catch handler become TAC code.  Before
     * R235 the sidecar replaced the whole statement with an empty
     * compound, so the try body and the handlers vanished from the TAC
     * without a trace &mdash; and without a marker, so the coverage gate
     * could not see the loss either.</p>
     *
     * <p>The catch dispatch is a landing pad: the exception object lands
     * there, and the pad's clauses name the handler each caught type goes
     * to.  A {@code throw} inside the try body is an unwind edge to that
     * pad.</p>
     */
    private void tryStatement(AstNode s) {
        String landingLabel = ctx.newLabel("catch_dispatch");
        String afterLabel = ctx.newLabel("after_try");

        // The try body.  Its normal exit skips the catch dispatch, and a
        // throw inside it is an unwind edge to the pad.
        ctx.pushUnwind(landingLabel);
        try {
            statement(s.node("body"));
        } finally {
            ctx.popUnwind();
        }
        if (ctx.hasCurrentBlock()) {
            emit(new TacInstruction.Goto(afterLabel));
        }

        // The catch dispatch.
        List<AstNode> catches = s.nodes("catches");
        List<String> handlerLabels = new ArrayList<>();
        List<TacInstruction.CatchClause> clauses = new ArrayList<>();
        for (AstNode c : catches) {
            String handlerLabel = ctx.newLabel("catch_handler");
            handlerLabels.add(handlerLabel);
            TacType excType = c.type() == null ? TacType.UNKNOWN : types.toTac(c.type());
            clauses.add(new TacInstruction.CatchClause(excType, handlerLabel));
        }
        ctx.sealCurrentBlock(landingLabel);
        TacOperand.TacVar exc = ctx.freshVersion("exc", TacType.UNKNOWN);
        emit(new TacInstruction.LandingPad(exc, landingLabel, clauses));

        // The handlers.  A handler binds the exception object to the
        // name its clause declares (`catch (int e)` binds `e`).  A throw
        // inside a handler is not caught by the same try, so the handler
        // does not push the pad.
        for (int i = 0; i < catches.size(); i++) {
            AstNode c = catches.get(i);
            ctx.sealCurrentBlock(handlerLabels.get(i));
            String var = c.str("var", "");
            if (!var.isEmpty()) {
                TacType varType = c.type() == null ? TacType.UNKNOWN : types.toTac(c.type());
                ctx.recordDeclaredType(var, varType);
                TacOperand.TacVar bound = ctx.declareVariable(var, varType);
                emit(new TacInstruction.Assign(bound, exc));
            }
            statement(c.node("body"));
            if (ctx.hasCurrentBlock()) {
                emit(new TacInstruction.Goto(afterLabel));
            }
        }
        ctx.sealCurrentBlock(afterLabel);
    }

    /**
     * R235: lower a C++ {@code throw}.
     *
     * <p>The operand is evaluated &mdash; its side effects and its taint
     * matter &mdash; and the exception leaves the function on an unwind
     * edge that lands on the enclosing try's landing pad.  A throw
     * outside any try cannot be caught here, so it resumes the
     * unwinding.</p>
     */
    private void throwExpression(AstNode e) {
        AstNode operandNode = e.node("expr");
        TacOperand value = operandNode == null ? null : expression(operandNode);
        String unwind = ctx.currentUnwindLabel();
        if (unwind == null) {
            ctx.emitComment("throw outside a try: the exception leaves the function");
            emit(new TacInstruction.Resume());
            // The resume is a terminator: the block ends with it.
            ctx.sealCurrentBlock(ctx.newLabel("after_resume"));
            return;
        }
        List<TacOperand> args = value == null ? List.of() : List.of(value);
        TacOperand callee = new TacOperand.TacConst("__cxa_throw", TacType.UNKNOWN);
        String normal = ctx.newLabel("after_throw");
        emit(new TacInstruction.Invoke(null, callee, args, normal, unwind));
        // The invoke is a terminator: the block ends with it, and the
        // code after the throw lands in the block it names.
        ctx.sealCurrentBlock(normal);
    }

    // ==================================================================
    //  expressions
    // ==================================================================

    private TacOperand expression(AstNode e) {
        if (e == null) {
            return null;
        }
        SourceLocation previous = current;
        current = locationOf(e);
        // R609: the expression's own location wins over the enclosing
        // statement's, exactly like the CDT path, where the expression
        // node is pushed on top of the statement node.
        ctx.pushLocation(current);
        try {
            return expressionInner(e);
        } finally {
            ctx.popLocation();
            current = previous;
        }
    }

    private TacOperand expressionInner(AstNode e) {
        switch (e.kind()) {
            case "IntLit": {
                TacType t = types.toTac(e.type());
                return new TacOperand.TacConst(parseInt(e.str("value", "0")), t);
            }
            case "FloatLit": {
                TacType t = types.toTac(e.type());
                return new TacOperand.TacConst(parseDouble(e.str("value", "0")), t);
            }
            case "StrLit": {
                TacType t = types.toTac(e.type());
                return new TacOperand.TacConst(stripQuotes(e.str("value", "\"\"")), t);
            }
            case "CharLit": {
                TacType t = types.toTac(e.type());
                return new TacOperand.TacConst(parseChar(e.str("value", "0")), t);
            }
            case "BoolLit": {
                TacType t = types.toTac(e.type());
                return new TacOperand.TacConst(
                        "true".equals(e.str("value", "false")), t);
            }
            case "Ref":
                return reference(e);
            case "Member":
                return memberAccess(e);
            case "Call":
                return call(e);
            case "Throw":
                // R235: a throw in an expression position (`x = (throw 1)`)
                // is still an unwind edge; the expression has no value.
                throwExpression(e);
                return new TacOperand.TacConst(0L, TacType.UNKNOWN);
            case "Bin": {
                String op = e.str("op", "");
                if ("=".equals(op)) {
                    return assignment(e);
                }
                return binary(e, op);
            }
            case "CompoundAssign":
                return compoundAssign(e);
            case "Un":
                return unary(e);
            case "Cond":
                return conditional(e);
            case "Index":
                return arrayAccess(e);
            case "Cast":
                return cast(e);
            case "StmtExpr": {
                // R249: a GNU statement expression (`({ ... })`).  The
                // statements of the block are lowered first - they may
                // declare the variables its value reads - and the value
                // of the expression is the value of the last expression
                // statement of the block.
                if (e.flag("control")) {
                    // The block branches.  A branch in the middle of an
                    // expression has no place in the TAC: the rest of
                    // the expression would only be evaluated on the path
                    // that reaches the join.
                    ctx.emitDegradation("statement expression with control flow: "
                            + "the block is not lowered");
                    return new TacOperand.TacConst(0L, types.toTac(e.type()));
                }
                ctx.enterScope();
                try {
                    for (AstNode st : e.nodes("stmts")) {
                        statement(st);
                    }
                    TacOperand value = expression(e.node("value"));
                    return value != null ? value
                            : new TacOperand.TacConst(0L, types.toTac(e.type()));
                } finally {
                    ctx.exitScope();
                }
            }
            case "SizeOf": {
                TacType t = types.toTac(e.type());
                // The value is the size of the *operand* type, not of
                // the result type (which is size_t).
                return new TacOperand.TacConst((long) e.i("value", 0), t);
            }
            case "PackSize": {
                // R256: the number of arguments in a parameter pack belongs
                // to the instantiation, not to the template pattern that is
                // analysed here, so the value is not computable: it is an
                // opaque value - the same shape the CDT backend gives it.
                ctx.emitLimit("sizeof of a parameter pack lowered to an "
                        + "opaque value");
                return new TacOperand.TacConst(0L, types.toTac(e.type()));
            }
            case "TypeId": {
                // R256: `typeid(x)` is the type information of the type of
                // `x`.  The TAC has no object for it, so it is a constant
                // that names it - the same shape the CDT backend gives it.
                //
                // The operand is read only when the type of the operand is
                // polymorphic; C++ leaves it unevaluated otherwise, so
                // there is nothing to read.
                AstNode operand = e.node("operand");
                if (operand != null) {
                    expression(operand);
                }
                return new TacOperand.TacConst("typeid(...)",
                        types.toTac(e.type()));
            }
            case "This":
                // R236: `this` is the object of the enclosing class, not
                // the string "this".  It is a value of the class's own
                // type, so a member of it is read and written as a
                // member of a real object.
                return thisObject();
            case "New": {
                // R236: the type of a `new` expression is the type it
                // allocates.  An implicit conversion to a base class
                // pointer (`Base *p = new Derived()`) changes the type
                // the pointer is *used* at, not the type that is
                // allocated, so the source type is kept by the sidecar
                // and used here.
                TacType t = types.toTac(e.type("srcType") != null ? e.type("srcType") : e.type());
                TacOperand.TacVar dst = ctx.freshVersion("new", t);
                String typeName = t instanceof TacType.Pointer p
                        ? String.valueOf(p.pointee()) : String.valueOf(t);
                // R238: the constructor the expression names.  The
                // sidecar puts the constructor invocation among the
                // expression's arguments, because that is where clang
                // puts it too.
                AstNode ctorCall = null;
                for (AstNode a : e.nodes("args")) {
                    if ("Call".equals(a.kind()) && a.flag("ctor")) {
                        ctorCall = a;
                        break;
                    }
                }
                if (ctorCall != null && objectsInMemory()) {
                    // R238: the object is allocated first, and the
                    // constructor runs on it - so the constructor's `this`
                    // is the object the caller holds, and the
                    // constructor's body is reachable code.
                    emit(new TacInstruction.Alloc(dst, typeName, List.of()));
                    call(ctorCall, dst);
                    return dst;
                }
                List<TacOperand> ctorArgs = new ArrayList<>();
                for (AstNode a : e.nodes("args")) {
                    TacOperand v = expression(a);
                    if (v != null) {
                        ctorArgs.add(v);
                    }
                }
                emit(new TacInstruction.Alloc(dst, typeName, ctorArgs));
                return dst;
            }
            case "Delete": {
                AstNode operand = e.node("operand");
                TacOperand v = operand == null ? null : expression(operand);
                if (v != null) {
                    // R243: `delete p` runs the destructor before the
                    // memory goes away.  Without the call the
                    // destructor's body was unreachable code - and the
                    // destructor is where the cleanup usually is.
                    String dtor = destructorNameOf(v.type());
                    if (dtor != null) {
                        TacOperand.TacVar dst = ctx.freshVersion("call",
                                new TacType.Void());
                        ctx.emitComment("destructor " + dtor
                                + " runs on the object");
                        emit(new TacInstruction.Call(dst,
                                new TacOperand.TacConst(dtor, new TacType.Void()),
                                List.of(), v));
                    }
                    emit(new TacInstruction.Free(v));
                }
                return v;
            }
            case "TypeRef":
                return new TacOperand.TacConst(e.str("name", "?"), types.toTac(e.type()));
            case "Lambda": {
                // A closure is not inlined: inlining it would let the
                // closure's `return` terminate the enclosing function and
                // destroy its control-flow graph.  The body is lowered
                // later as a function of its own.
                String id = "lambda$" + (++lambdaCounter);
                e.json().addProperty("id", id);
                pendingLambdas.add(e);
                lambdasById.put(id, e);
                return new TacOperand.TacConst(id, TacType.UNKNOWN);
            }
            case "CompoundLit": {
                // A compound literal — `(struct P){1, 2, 3}` — is an
                // anonymous object with an initialiser.  It is lowered
                // as a fresh aggregate that is initialised in place.
                TacType t = types.toTac(e.type());
                TacOperand.TacVar dst = ctx.freshVersion("compound", t);
                AstNode init = e.node("init");
                if (init != null && "InitList".equals(init.kind())) {
                    initializerList(dst, init, t);
                } else if (init != null) {
                    TacOperand v = expression(init);
                    emit(new TacInstruction.Assign(dst, v));
                }
                return dst;
            }
            case "Designated": {
                // A designated initialiser only makes sense inside an
                // initialiser list; reaching it here means the list was
                // not recognised, so the value is kept and the designator
                // is reported.
                ctx.emitDegradation("designated initialiser outside an initializer list");
                AstNode valueNode = e.node("value");
                return valueNode == null
                        ? new TacOperand.TacConst(0L, TacType.UNKNOWN)
                        : expression(valueNode);
            }
            case "InitList": {
                // R618: an initialiser list used as an *expression* — the
                // argument of `f({1, 2, 3})`, or `std::initializer_list<int>{…}`
                // — was dropped whole, so none of its elements reached the
                // TAC and nothing inside it was analysed.  An aggregate is
                // lowered like a compound literal; for a non-aggregate
                // type the elements are evaluated into temporaries so that
                // they still take part in the data flow.
                TacType t = types.toTac(e.type());
                List<AstNode> inits = e.nodes("inits");
                TacType aggregate = ClangTypeMapper.aggregateOf(t);
                if (aggregate instanceof TacType.Struct s
                        && inits.size() > s.fieldNames().size()) {
                    // R251: a brace-init list with more elements than the
                    // aggregate has fields cannot be a field-wise
                    // initialisation of it.  It is the value itself:
                    // `std::initializer_list<int>{1, 2, 3}` holds an array.
                    // Read as a field-wise initialisation the elements
                    // past the first were dropped one by one, and the
                    // list of an `initializer_list` — one member — lost
                    // every element it had.
                    return initListAsArray(inits);
                }
                TacOperand.TacVar dst = ctx.freshVersion("init_list", t);
                if (aggregate != null || arrayOf(t) != null) {
                    initializerList(dst, e, t);
                    return dst;
                }
                TacOperand last = new TacOperand.TacConst(0L, TacType.UNKNOWN);
                int i = 0;
                for (AstNode in : inits) {
                    AstNode valueNode = "Designated".equals(in.kind())
                            ? in.node("value") : in;
                    TacOperand v = valueNode == null
                            ? new TacOperand.TacConst(0L, TacType.UNKNOWN)
                            : expression(valueNode);
                    TacOperand.TacVar tmp = ctx.freshVersion("init_list_" + (i++), t);
                    emit(new TacInstruction.Assign(tmp, v));
                    last = tmp;
                }
                emit(new TacInstruction.Assign(dst, last));
                return dst;
            }
            case "Fold": {
                // R251: a fold expression — `(args + ... + 0)` — accumulates
                // over a parameter pack.  How many elements it runs over
                // belongs to the instantiation, not to the pattern that is
                // analysed here, so the value is not computable: the
                // operands are translated and the fold itself is an opaque
                // value.  Before this the fold reached libclang as an
                // unexposed wrapper, was read as a binary operator, and
                // the operator it got was the *opening parenthesis* of
                // the fold — so the whole expression was lost.
                String operator = e.str("op", "?");
                ctx.emitLimit("fold expression with operator '" + operator
                        + "' over a parameter pack lowered to an opaque value");
                for (AstNode operand : e.nodes("operands")) {
                    expression(operand);
                }
                TacType t = types.toTac(e.type());
                return new TacOperand.TacConst(0L,
                        t == null ? TacType.UNKNOWN : t);
            }
            case "Implicit":
                // R618: a value the *compiler* inserted - the default
                // argument of a call - reaches libclang as an unexposed
                // expression without children.  Its value is not exposed,
                // but the construct itself was understood, so this is an
                // unknown value and not a lost construct.
                ctx.emitLimit("compiler-inserted value lowered to an opaque constant");
                return new TacOperand.TacConst(0L, TacType.UNKNOWN);
            case "Requires":
                // R618: a requires-expression states a constraint.  The
                // compiler checked it before the translation unit
                // compiled, and the TAC has no notion of constraints.
                ctx.emitLimit("requires-expression lowered to the constant true");
                return new TacOperand.TacConst(1L, TacType.UNKNOWN);
            case "Unknown":
                // R618: name the Clang cursor kind that fell through, so
                // the coverage matrix says *which* construct was lost
                // instead of only that something was.
                ctx.emitDegradation("unhandled expression: ckind="
                        + e.str("ckind", "?")
                        + (e.has("text") ? " text=" + e.str("text", "") : "")
                        + (e.has("note") ? " note=" + e.str("note", "") : ""));
                return new TacOperand.TacConst(0L, TacType.UNKNOWN);
            default:
                ctx.emitDegradation("unhandled expression kind " + e.kind());
                return new TacOperand.TacConst(0L, TacType.UNKNOWN);
        }
    }

    private TacOperand reference(AstNode e) {
        String name = e.str("name", "?");
        TacType type = ctx.declaredType(name);
        if (type == null) {
            type = types.toTac(e.type());
        }
        // R238: a variable that names an object is the object's address;
        // reading it reads what the object holds.
        TacOperand objectAddr = objectAddress(name);
        if (objectAddr != null) {
            return ctx.load(objectAddr, type);
        }
        String refKind = e.str("refKind", "var");
        if ("thisField".equals(refKind)) {
            // R236: a field of the enclosing class, read through
            // `this`.  It is a member of the object the method belongs
            // to, so it is read as a member of that object - with the
            // field's own ordinal - instead of as a constant.
            return readThisField(name, type);
        }
        if ("method".equals(refKind) || "staticMethod".equals(refKind)) {
            // R236: a method of the enclosing class, or of a base class
            // it inherits, or a static member function.  The reference
            // names the method, so the call reaches the method's own
            // body.  Before R236 the sidecar reported every such
            // reference as a field, and a call of an inherited method
            // became "read field 0 and call it" - a call of a constant.
            String owner = e.str("owner", "");
            ctx.emitComment("method " + name
                    + (owner.isEmpty() ? "" : " of " + owner)
                    + ("staticMethod".equals(refKind)
                            ? ": a static member function"
                            : ": called on the object of the enclosing class"));
            return new TacOperand.TacConst(name, type);
        }
        if ("field".equals(refKind)) {
            // A field named by a plain identifier.  It is not a local of
            // the function, so the read has no value of its own.
            String owner = e.str("owner", "");
            ctx.emitComment("field " + name
                    + (owner.isEmpty() ? "" : " of " + owner)
                    + ": read outside the class");
            TacOperand.TacVar dst = ctx.freshVersion("field", type);
            emit(new TacInstruction.Assign(dst, new TacOperand.TacConst(0L, type)));
            return dst;
        }
        if ("staticField".equals(refKind)) {
            // R236: a static data member is a global of its class, not
            // a local of the function that mentions it.
            String owner = e.str("owner", "");
            ctx.emitComment("static member " + name
                    + (owner.isEmpty() ? "" : " of " + owner)
                    + ": read as a global");
            return ctx.currentVersion(name, type);
        }
        // R282: a reference BINDING names an OBJECT, so reading it loads
        // through the binding rather than reading the binding's own
        // value.  The binding holds the object's address (see the
        // declaration path), and a load through that address sees what
        // the object holds NOW - which is what makes a value the object
        // receives after the binding visible through the reference.
        //
        // A reference PARAMETER is not a binding: the parameter already
        // holds the caller's value, so reading it is the parameter's own
        // value and no load belongs there.
        if (type instanceof TacType.Reference ref
                && ctx.isReferenceBinding(name)) {
            return ctx.load(ctx.currentVersion(name, type), ref.referent());
        }
        return ctx.currentVersion(name, type);
    }

    /**
     * R238: the object the method being lowered belongs to.
     *
     * <p>R237: a member function's object is its <em>receiver</em> - the
     * one the caller passes.  R238: the receiver is the <em>address</em>
     * of that object.  So a member of it is read and written through
     * memory, and a write is visible to everyone who holds the same
     * object - which is what an object is.</p>
     */
    private TacOperand thisObject() {
        if (thisReceiver != null) {
            return thisReceiver;
        }
        if (thisObject != null) {
            return thisObject;
        }
        // A function that has no receiver but mentions `this` anyway
        // gets an object of its own.
        TacType objectType = types.recordTypeOf(currentClass);
        if (objectType == null) {
            objectType = TacType.UNKNOWN;
        }
        TacOperand.TacVar obj = ctx.alloca(objectType, "this", 0);
        ctx.emitComment("this: the object of the method");
        thisObject = obj;
        return obj;
    }

    /**
     * R284: the type of the member an initialiser names.
     *
     * <p>Every member of a union is at ordinal {@code 0} - the members
     * share one storage slot - so the member's type cannot be taken from
     * the ordinal.  It is taken from the member's name instead.</p>
     */
    private static TacType memberType(TacType aggregate, String field,
                                      List<String> fieldNames, List<TacType> fieldTypes,
                                      int ordinal) {
        if (aggregate instanceof TacType.Union) {
            int idx = fieldNames.indexOf(field);
            return (idx >= 0 && idx < fieldTypes.size()) ? fieldTypes.get(idx) : TacType.UNKNOWN;
        }
        return (ordinal >= 0 && ordinal < fieldTypes.size())
                ? fieldTypes.get(ordinal) : TacType.UNKNOWN;
    }

    /**
     * R238: the address of a member of an object.
     *
     * <p>The member sits at its ordinal inside the object, so the address
     * is the object's address moved to that ordinal.  The ordinal is the
     * same one the aggregate model used, so a field keeps its identity
     * across the two shapes.</p>
     *
     * @param object    the address of the object the member belongs to
     * @param field     the member's name
     * @param fieldType the member's type
     */
    private TacOperand fieldAddress(TacOperand object, String field,
                                     TacType fieldType) {
        if (object == null) {
            return null;
        }
        TacType objectType = object.type() == null ? TacType.UNKNOWN : object.type();
        TacType aggregate = ClangTypeMapper.aggregateOf(objectType);
        int ordinal;
        if (aggregate instanceof TacType.Union) {
            // R238: the members of a union share one address - that is
            // what a union is.  The aggregate model had to give them
            // separate slots, because a value has no addresses to share.
            ordinal = 0;
            ctx.emitComment("field " + field + ": a member of a union, at offset 0");
        } else {
            ordinal = types.fieldOrdinalOf(aggregate, field);
            if (ordinal < 0 || io.github.maijunsec.fathom.tac.ir.FieldOrdinals.isSynthetic(ordinal)) {
                // R238: the position of the member is unknown.  A
                // synthetic ordinal is not an offset - it is a million
                // elements into the object - so the member is read at
                // offset 0.  That aliases member 0, but it never points
                // outside the object.
                ordinal = 0;
                ctx.emitLimit("field " + field
                        + ": position unknown, using offset 0");
            } else {
                ctx.emitComment("field " + field + ": ordinal " + ordinal);
            }
        }
        TacType pointerType = new TacType.Pointer(
                fieldType == null ? TacType.UNKNOWN : fieldType);
        return ctx.gep(object,
                List.of(new TacOperand.TacConst((long) ordinal, TacType.UNKNOWN)),
                pointerType);
    }

    /**
     * R238: read a member of the object the method belongs to.
     *
     * @param name the member's name
     * @param type the member's type
     */
    private TacOperand readThisField(String name, TacType type) {
        TacOperand object = thisObject();
        ctx.emitComment("field " + name + " of "
                + (currentClass.isEmpty() ? "<unknown>" : currentClass)
                + ": read through this");
        TacOperand address = fieldAddress(object, name, type);
        if (address == null) {
            TacOperand.TacVar dst = ctx.freshVersion("field", type);
            emit(new TacInstruction.Assign(dst, new TacOperand.TacConst(0L, type)));
            return dst;
        }
        if (type instanceof TacType.Array) {
            // R238: an array member decays to a pointer, so the
            // expression is the address of the array.
            return address;
        }
        return ctx.load(address, type);
    }

    /**
     * R238: write a member of the object the method belongs to.
     *
     * <p>The write goes into the object's own memory, so it is visible
     * through every other name of the same object.</p>
     */
    private boolean writeThisField(String name, TacOperand value) {
        TacOperand object = thisObject();
        TacType fieldType = value == null || value.type() == null
                ? TacType.UNKNOWN : value.type();
        ctx.emitComment("field " + name + " of "
                + (currentClass.isEmpty() ? "<unknown>" : currentClass)
                + ": written through this");
        TacOperand address = fieldAddress(object, name, fieldType);
        if (address == null) {
            return false;
        }
        ctx.store(address, value);
        return true;
    }

    /**
     * R238: the address of the member a member expression names.
     *
     * <p>Both spellings reach the same place: in C++ an object <em>is</em>
     * an address, so {@code obj.field} and {@code p-&gt;field} differ only
     * in whether the base is the object or a pointer to it.</p>
     */
    private TacOperand memberAddress(AstNode e) {
        AstNode baseNode = e.node("base");
        if (baseNode == null) {
            return null;
        }
        String field = e.str("name", "?");
        TacType fieldType = types.toTac(e.type());
        TacOperand base = memberBase(baseNode);
        if (base == null) {
            return null;
        }
        return fieldAddress(base, field, fieldType);
    }

    /**
     * R238: the address a member is reached through.
     *
     * <p>An object variable is its own address.  A member of an object is
     * reached through the object's address.  Anything else - a pointer, a
     * temporary, the result of a call - is a value, and a value that is
     * used as an object needs a slot to live at.</p>
     */
    private TacOperand memberBase(AstNode baseNode) {
        if ("Member".equals(baseNode.kind())) {
            return memberAddress(baseNode);
        }
        if ("Ref".equals(baseNode.kind())) {
            TacOperand addr = objectAddress(baseNode.str("name", ""));
            if (addr != null) {
                return addr;
            }
            if ("thisField".equals(baseNode.str("refKind", ""))) {
                // R238: a field of the enclosing class is the base of a
                // member access, so the access goes through the *address*
                // of the field.  Reading the field instead would copy it
                // - and a write into the copy would never reach the
                // object, which is how a nested member lost its writes.
                return fieldAddress(thisObject(), baseNode.str("name", ""),
                        types.toTac(baseNode.type()));
            }
        }
        TacOperand value = expression(baseNode);
        if (value == null) {
            return null;
        }
        if (value.type() instanceof TacType.Pointer) {
            return value;
        }
        TacType valueType = value.type() == null ? TacType.UNKNOWN : value.type();
        TacOperand.TacVar slot = ctx.alloca(valueType, "object", 0);
        ctx.store(slot, value);
        return slot;
    }

    private TacOperand memberAccess(AstNode e) {
        if (!objectsInMemory()) {
            return memberAccessAsValue(e);
        }
        String field = e.str("name", "?");
        TacType type = types.toTac(e.type());
        TacOperand address = memberAddress(e);
        if (address == null) {
            TacOperand.TacVar dst = ctx.freshVersion("field", type);
            emit(new TacInstruction.Assign(dst, new TacOperand.TacConst(0L, type)));
            return dst;
        }
        if (type instanceof TacType.Array) {
            // R238: an array member decays to a pointer, so the
            // expression is the address of the array - which is what
            // makes it usable as the buffer of a call.
            return address;
        }
        return ctx.load(address, type);
    }

    /**
     * R238: a member of a <em>value</em> - the shape C uses, where a
     * struct is a plain aggregate and copying it copies the bytes.
     */
    private TacOperand memberAccessAsValue(AstNode e) {
        AstNode baseNode = e.node("base");
        TacOperand owner = baseNode == null ? null : expression(baseNode);
        String field = e.str("name", "?");
        TacType type = types.toTac(e.type());

        TacOperand aggregate = owner;
        TacType ownerType = owner == null ? TacType.UNKNOWN : owner.type();
        if (e.flag("arrow")) {
            TacType pointee = (ownerType instanceof TacType.Pointer p)
                    ? p.pointee() : TacType.UNKNOWN;
            if (owner != null) {
                aggregate = ctx.load(owner, pointee);
            }
            ownerType = pointee;
        }
        int index = types.fieldOrdinalOf(
                ClangTypeMapper.aggregateOf(ownerType), field);
        if (index < 0) {
            index = 0;
            ctx.emitLimit("field " + field + ": ordinal unresolved, using 0");
        } else if (io.github.maijunsec.fathom.tac.ir.FieldOrdinals.isSynthetic(index)) {
            ctx.emitLimit("field " + field + ": ordinal unresolved, using synthetic "
                    + index);
        } else {
            ctx.emitComment("field " + field + ": ordinal " + index);
        }
        TacOperand.TacVar dst = ctx.freshVersion("field", type);
        if (aggregate == null) {
            emit(new TacInstruction.Assign(dst, new TacOperand.TacConst(0L, type)));
        } else {
            emit(new TacInstruction.ExtractValue(dst, aggregate, List.of(index), field));
        }
        return dst;
    }

    private TacOperand call(AstNode e) {
        return call(e, null);
    }

    /**
     * R238: lower a call, with the receiver the caller supplies.
     *
     * <p>A constructor call reached through a {@code new} expression is
     * made on the object that expression allocates, and the allocation
     * happens first - so the receiver cannot be known when the call is
     * reached the ordinary way.  The {@code new} lowering passes it in.</p>
     *
     * @param e              the call
     * @param forcedReceiver the receiver to use, or {@code null} to work
     *                       it out from the call itself
     */
    private TacOperand call(AstNode e, TacOperand forcedReceiver) {
        AstNode calleeNode = e.node("callee");
        TacOperand fn;
        // R237: the object a member call is made on.
        TacOperand receiver = forcedReceiver;
        List<TacOperand> args = new ArrayList<>();
        for (AstNode a : e.nodes("args")) {
            TacOperand v = argumentValue(a);
            if (v != null) {
                args.add(v);
            }
        }
        TacType ret = types.toTac(e.type());

        if (e.flag("operatorCall")) {
            // A closure call: the object is the closure itself and the
            // callee is the implicit `operator()`.
            AstNode objNode = e.node("obj");
            String lambdaId = lambdaIdOf(objNode);
            if (lambdaId != null) {
                // The captured values are passed ahead of the arguments.
                List<TacOperand> all = new ArrayList<>(capturedValues(lambdaId));
                all.addAll(args);
                args = all;
                fn = new TacOperand.TacConst(lambdaId, ret);
            } else {
                TacOperand obj = objNode == null ? null : expression(objNode);
                if (obj != null) {
                    args.add(0, obj);
                }
                fn = new TacOperand.TacConst("operator()", ret);
            }
        } else if (e.flag("ctor")) {
            // A constructor call has no callee: the class name is the
            // callee, which is what the sink registry matches against.
            fn = new TacOperand.TacConst(e.str("ctorName", "?"), ret);
        } else if (calleeNode != null && "Member".equals(calleeNode.kind())) {
            // A C++ member call: the method name is the IR callee so the
            // sink-family registry can recognise `ifstream::open`.  The
            // receiver is not one of the arguments — the argument
            // positions have to stay the ones the sink families expect —
            // so it travels in the call's own receiver channel (R237).
            AstNode baseNode = calleeNode.node("base");
            // R238: the receiver is the object the call is made on, and
            // an object is its address.
            TacOperand base = baseNode == null ? null
                    : (objectsInMemory() ? memberBase(baseNode) : expression(baseNode));
            receiver = receiverOf(base, calleeNode.flag("arrow"));
            String method = calleeNode.str("name", "?");
            String owner = calleeNode.str("owner", "");
            if (calleeNode.flag("isVirtual")) {
                // R236: a virtual method is dispatched on the object's
                // dynamic type, so the call reaches whichever override
                // the object has.  The TAC names the method statically,
                // and the overriding implementation is not part of the
                // call.
                ctx.emitLimit("virtual call " + method
                        + (owner.isEmpty() ? "" : " of " + owner)
                        + ": dispatched on the dynamic type, which the TAC"
                        + " does not resolve");
            }
            fn = new TacOperand.TacConst(method, types.toTac(calleeNode.type()));
        } else {
            if (calleeNode != null && "Ref".equals(calleeNode.kind())
                    && "method".equals(calleeNode.str("refKind", "var"))) {
                // R237: a method of the enclosing class, or of a base
                // class it inherits, called on the object the method
                // itself belongs to.
                receiver = thisObject();
            }
            fn = calleeNode == null
                    ? new TacOperand.TacConst("?", TacType.UNKNOWN)
                    : expression(calleeNode);
        }
        TacOperand.TacVar dst = ctx.freshVersion("call", ret);
        emit(new TacInstruction.Call(dst, fn, args, receiver));
        return dst;
    }

    /**
     * R238: the value an argument contributes to a call.
     *
     * <p>An object is passed by address.  A by-value parameter copies it
     * on the callee's side, so the callee still works on the same object
     * the caller named - and a reference parameter works on it directly,
     * which is what C++ says.</p>
     */
    private TacOperand argumentValue(AstNode a) {
        if (objectsInMemory()) {
            TacType objectType = objectTypeOf(types.toTac(a.type()));
            if (objectType != null) {
                return objectAddressOf(a, objectType);
            }
        }
        return expression(a);
    }

    /**
     * R237: the object a member call is made on.
     *
     * <p>For {@code obj.m()} it is the value of {@code obj}; for
     * {@code p->m()} it is the object the pointer points at.</p>
     *
     * <p>R238: in C++ an object <em>is</em> an address, so both spellings
     * end at the same place - the object itself, or the pointer that
     * points at it.</p>
     */
    private TacOperand receiverOf(TacOperand base, boolean arrow) {
        if (base == null) {
            return null;
        }
        if (!arrow || objectsInMemory()) {
            return base;
        }
        TacType baseType = base.type();
        TacType pointee = baseType instanceof TacType.Pointer p
                ? p.pointee() : TacType.UNKNOWN;
        return ctx.load(base, pointee);
    }

    /**
     * The id of the closure a call object refers to, or {@code null} when
     * the object is not a closure the translator knows about.
     */
    private String lambdaIdOf(AstNode objNode) {
        AstNode n = objNode;
        if (n != null && "Cast".equals(n.kind())) {
            n = n.node("sub");
        }
        if (n == null || !"Ref".equals(n.kind())) {
            return null;
        }
        return lambdaByVariable.get(n.str("name", ""));
    }

    /** The values of the captured variables, in the closure's order. */
    private List<TacOperand> capturedValues(String lambdaId) {
        List<TacOperand> out = new ArrayList<>();
        AstNode lambda = lambdasById.get(lambdaId);
        if (lambda == null) {
            return out;
        }
        for (AstNode capture : lambda.nodes("captures")) {
            String name = capture.str("name", "?");
            TacType type = ctx.declaredType(name);
            if (type == null) {
                type = types.toTac(capture.type("type"));
            }
            out.add(ctx.currentVersion(name, type));
        }
        return out;
    }

    private TacOperand binary(AstNode e, String op) {
        BinaryOperator tacOp = binaryOperator(op);
        TacType type = types.toTac(e.type());
        TacOperand lhs = expression(e.node("lhs"));
        if (lhs == null) {
            lhs = new TacOperand.TacConst(0L, TacType.UNKNOWN);
        }
        // R234: `&&` and `||` do not evaluate their right operand when
        // the left one already decides the result.  Lowering them as a
        // straight-line binary operation loses that, and the loss is
        // what makes the whole "the pointer is guarded by p != NULL"
        // family report false positives: the dereference in the right
        // operand becomes unconditionally reachable.
        //
        // The right operand is translated lazily, inside the block the
        // branch can reach, so it is not even *built* on the path where
        // the language says it must not be evaluated.
        if (tacOp == BinaryOperator.LOGICAL_AND || tacOp == BinaryOperator.LOGICAL_OR) {
            return ctx.shortCircuit(
                    tacOp == BinaryOperator.LOGICAL_AND ? "&&" : "||",
                    lhs,
                    () -> {
                        TacOperand r = expression(e.node("rhs"));
                        return r == null
                                ? new TacOperand.TacConst(0L, TacType.UNKNOWN) : r;
                    });
        }
        TacOperand rhs = expression(e.node("rhs"));
        if (rhs == null) {
            rhs = new TacOperand.TacConst(0L, TacType.UNKNOWN);
        }
        // R610: constant-fold an arithmetic operation on two numeric
        // constants, exactly like the CDT backend's R108 const-fold
        // (ExpressionTranslator.translateBinary).  Without the fold the
        // Clang backend emits `bin_0 = 100 - 1` and then indexes an
        // array with `bin_0`, so every downstream consumer (the OOB
        // checkers, the loop-bound rule) sees an opaque runtime value
        // where the CDT backend sees the literal `99`.  The two
        // backends then disagree about the very same source file —
        // the CDT side proves the index is in range, the Clang side
        // cannot and reports a false positive.
        //
        // Only the arithmetic operators are folded: a folded
        // comparison would carry no signedness information, which is
        // exactly what the comparison existed to express.  This
        // mirrors the CDT side operator for operator.
        if (lhs instanceof TacOperand.TacConst lc
                && rhs instanceof TacOperand.TacConst rc
                && lc.value() instanceof Number ln
                && rc.value() instanceof Number rn
                && isArithmeticBinop(tacOp)) {
            Long folded = foldArithmetic(tacOp, ln.longValue(), rn.longValue());
            if (folded != null) {
                return new TacOperand.TacConst(folded, type);
            }
        }
        // R610: the temporary is named `binop`, not `bin`, because the
        // downstream checkers recognise a pointer-arithmetic temporary
        // by its *name prefix* — see TaintChecker's
        // `startsWith("binop")` base-expansion and FreeNonHeapChecker's
        // `startsWith("binop")` test.  A Clang-side `bin_*` temporary
        // silently fails both tests, so the taint flow out of a
        // pointer expression is lost.  The CDT backend names the same
        // temporary `binop`, and the two backends must agree.
        TacOperand.TacVar dst = ctx.freshVersion("binop", type);
        emit(new TacInstruction.BinaryOp(dst, tacOp, lhs, rhs));
        return dst;
    }

    /**
     * R610: the operators the CDT backend constant-folds
     * ({@code ExpressionTranslator.isArithmeticBinop}).
     */
    private static boolean isArithmeticBinop(BinaryOperator op) {
        return op == BinaryOperator.PLUS
                || op == BinaryOperator.MINUS
                || op == BinaryOperator.MULT
                || op == BinaryOperator.DIV
                || op == BinaryOperator.MOD
                || op == BinaryOperator.SHL
                || op == BinaryOperator.SHR
                || op == BinaryOperator.BITAND
                || op == BinaryOperator.BITOR
                || op == BinaryOperator.BITXOR;
    }

    /**
     * R610: the fold itself, mirroring the CDT backend's
     * {@code ExpressionTranslator.foldArithmetic}.  Returns {@code null}
     * when the operation must not be folded (division by zero), in which
     * case the caller keeps the runtime instruction.
     */
    private static Long foldArithmetic(BinaryOperator op, long l, long r) {
        switch (op) {
            case PLUS:   return l + r;
            case MINUS:  return l - r;
            case MULT:   return l * r;
            case DIV:    return r == 0 ? null : l / r;
            case MOD:    return r == 0 ? null : l % r;
            case SHL:    return l << r;
            case SHR:    return l >> r;
            case BITAND: return l & r;
            case BITOR:  return l | r;
            case BITXOR: return l ^ r;
            default:     return null;
        }
    }

    private TacOperand compoundAssign(AstNode e) {
        String op = e.str("op", "+=");
        BinaryOperator compound = binaryOperator(op);
        BinaryOperator plain = compound == null
                ? BinaryOperator.PLUS : compound.compoundToPlain();
        // R610: the same comment the CDT backend emits for a compound
        // assignment, so the two IRs read the same.
        ctx.emitComment("compound assignment " + compound + " lowered via " + plain);
        AstNode lhsNode = e.node("lhs");
        TacOperand rhs = expression(e.node("rhs"));
        TacType type = types.toTac(e.type());
        if (rhs == null) {
            rhs = new TacOperand.TacConst(0L, TacType.UNKNOWN);
        }
        if (lhsNode == null || !"Ref".equals(lhsNode.kind())) {
            // R234: a compound assignment to an lvalue that is not a
            // plain variable — `buf[i] += 3`, `obj.field += 1`, `*p += 2`.
            //
            // It has to read the old value, combine it with the right
            // operand, and write the result back.  The old lowering did
            // none of that: it returned the right operand, so the value
            // the left operand had was gone and the write never
            // happened at all.
            TacOperand current = readFromLValue(lhsNode, type);
            if (current == null) {
                ctx.emitDegradation("compound assignment to a target with no address");
                return rhs;
            }
            TacOperand.TacVar combined = ctx.freshVersion("compound", type);
            emit(new TacInstruction.BinaryOp(combined, plain, current, rhs));
            if (!writeToLValue(lhsNode, combined)) {
                ctx.emitDegradation("compound assignment: the result was not written back");
            }
            return combined;
        }
        String name = lhsNode.str("name", "?");
        TacOperand cur = ctx.currentVersion(name, type);
        TacOperand.TacVar tmp = ctx.freshVersion("compound", type);
        emit(new TacInstruction.BinaryOp(tmp, plain, cur, rhs));
        TacOperand.TacVar dst = ctx.freshVersion(name, type);
        emit(new TacInstruction.Assign(dst, tmp));
        return dst;
    }

    private TacOperand unary(AstNode e) {
        String op = e.str("op", "");
        TacType type = types.toTac(e.type());
        AstNode operandNode = e.node("operand");

        // R618: a unary operator the compiler synthesised has no spelling
        // of its own.  The sidecar recognises the implicit dereference of
        // a range-based for loop (`*__begin`) and keeps it a dereference,
        // because it is a real memory read.  Every other synthesised
        // unary operator - the conversion of an imaginary literal to a
        // complex type - is only a conversion, and the TAC cannot express
        // it, so the operand's value is kept.
        if (e.flag("synth") && op.isEmpty()) {
            TacOperand operand = operandNode == null
                    ? null : expression(operandNode);
            ctx.emitLimit("synthesised unary operator lowered to its operand");
            return operand == null
                    ? new TacOperand.TacConst(0L, TacType.UNKNOWN) : operand;
        }

        // `++` / `--` are lowered the same way the CDT backend lowers
        // them: the operand is bumped into a fresh SSA version of the
        // *variable*, so the next read of the variable observes the
        // update.  A plain UnaryOp into a temporary would leave the
        // variable's version untouched and freeze the induction
        // variable of every loop.
        if ("++".equals(op) || "--".equals(op)) {
            boolean post = !e.flag("prefix");
            if (operandNode == null || !"Ref".equals(operandNode.kind())) {
                ctx.emitDegradation("inc/dec on a non-variable operand");
                TacOperand fallback = operandNode == null
                        ? null : expression(operandNode);
                return fallback == null
                        ? new TacOperand.TacConst(0L, type) : fallback;
            }
            String name = operandNode.str("name", "?");
            TacOperand cur = ctx.currentVersion(name, type);
            BinaryOperator binop = "++".equals(op)
                    ? BinaryOperator.PLUS : BinaryOperator.MINUS;
            TacOperand.TacVar tmp = ctx.freshVersion("incdec", type);
            emit(new TacInstruction.BinaryOp(tmp, binop, cur,
                    new TacOperand.TacConst(1L, type)));
            TacOperand.TacVar dst = ctx.freshVersion(name, type);
            emit(new TacInstruction.Assign(dst, tmp));
            if (post) {
                TacOperand.TacVar postValue = ctx.freshVersion("incdec_post", type);
                emit(new TacInstruction.Assign(postValue, cur));
                return postValue;
            }
            return dst;
        }

        UnaryOperator tacOp = unaryOperator(op, e.flag("prefix"));
        TacOperand operand = expression(operandNode);
        if (operand == null) {
            operand = new TacOperand.TacConst(0L, TacType.UNKNOWN);
        }
        if (tacOp == null) {
            ctx.emitDegradation("unknown unary operator " + op);
            return operand;
        }
        // A dereference is a memory read: it must become a Load, like
        // in the CDT backend, or every memory checker (null deref,
        // uninitialised read, OOB) would never see the access.
        if (tacOp == UnaryOperator.DEREF) {
            TacOperand.TacVar dst = ctx.freshVersion("deref", type);
            emit(new TacInstruction.Load(dst, operand));
            return dst;
        }
        // The address of a named object designates that object; the
        // CDT backend models it as an AddressOf constant so the
        // downstream analyses can tell `&data` from a string literal.
        if (tacOp == UnaryOperator.ADDR) {
            return addressOf(operandNode, type);
        }
        // R610: constant-fold a sign / bit-not of a numeric constant,
        // mirroring the CDT backend's R108 unary const-fold
        // (ExpressionTranslator.translateUnary).  The CDT side folds
        // `-9223372036854775807` and the wrapping `-1` of the
        // `LLONG_MIN` macro expansion into a single literal; without
        // the fold the Clang side emits a runtime UnaryOp that the
        // integer-overflow checkers then annotate as an overflow sink
        // and report.
        if (operand instanceof TacOperand.TacConst tc
                && tc.value() instanceof Number n
                && (tacOp == UnaryOperator.PLUS
                    || tacOp == UnaryOperator.MINUS
                    || tacOp == UnaryOperator.BITNOT)) {
            long x = n.longValue();
            long folded;
            switch (tacOp) {
                case PLUS:   folded = x; break;
                case MINUS:  folded = -x; break;
                case BITNOT: folded = ~x; break;
                default:     folded = x; break; // unreachable
            }
            return new TacOperand.TacConst(folded, type);
        }
        // R610: named `unop` to match the CDT backend's unary temporary.
        TacOperand.TacVar dst = ctx.freshVersion("unop", type);
        emit(new TacInstruction.UnaryOp(dst, tacOp, operand));
        return dst;
    }

    /**
     * The address of an lvalue, mirroring the CDT backend's
     * {@code translateAddrOf}: a named object becomes an
     * {@link TacOperand.AddressOf} constant, anything else keeps the
     * legacy {@code "&?"} shape.
     */
    private TacOperand addressOf(AstNode operandNode, TacType ptrType) {
        if (operandNode == null) {
            return new TacOperand.TacConst("&?", ptrType);
        }
        if ("Ref".equals(operandNode.kind())) {
            // R238: the address of an object is the object's own address.
            TacOperand addr = objectAddress(operandNode.str("name", ""));
            if (addr != null) {
                return addr;
            }
            return new TacOperand.TacConst(
                    new TacOperand.AddressOf(operandNode.str("name", ""), ""), ptrType);
        }
        if ("Member".equals(operandNode.kind())) {
            AstNode base = operandNode.node("base");
            if (base != null && "Ref".equals(base.kind())) {
                return new TacOperand.TacConst(
                        new TacOperand.AddressOf(base.str("name", ""),
                                "." + operandNode.str("name", "?")), ptrType);
            }
            return new TacOperand.TacConst("&?", ptrType);
        }
        if ("Index".equals(operandNode.kind())) {
            AstNode base = operandNode.node("base");
            if (base != null && "Ref".equals(base.kind())) {
                AstNode index = operandNode.node("index");
                String suffix = index == null ? "[]" : "[" + index.str("value", "") + "]";
                return new TacOperand.TacConst(
                        new TacOperand.AddressOf(base.str("name", ""), suffix), ptrType);
            }
            return new TacOperand.TacConst("&?", ptrType);
        }
        return new TacOperand.TacConst("&?", ptrType);
    }

    private TacOperand conditional(AstNode e) {
        TacOperand cond = expression(e.node("cond"));
        if (cond == null) {
            cond = new TacOperand.TacConst(0L, TacType.UNKNOWN);
        }
        // R610: the ternary's temporary and its block labels are named
        // exactly like the CDT backend's (`ternary` / `ternary_then` /
        // `ternary_else` / `ternary_merge`), so the two backends produce
        // the same block labels and the same SSA names.
        String thenLabel = ctx.newLabel("ternary_then");
        String elseLabel = ctx.newLabel("ternary_else");
        String mergeLabel = ctx.newLabel("ternary_merge");
        emit(new TacInstruction.Branch(cond, thenLabel, elseLabel));
        ctx.sealCurrentBlock(thenLabel);
        TacOperand thenValue = expression(e.node("then"));
        if (ctx.hasCurrentBlock()) {
            emit(new TacInstruction.Goto(mergeLabel));
        }
        ctx.sealCurrentBlock(elseLabel);
        TacOperand elseValue = expression(e.node("els"));
        if (ctx.hasCurrentBlock()) {
            emit(new TacInstruction.Goto(mergeLabel));
        }
        ctx.sealCurrentBlock(mergeLabel);
        TacType type = types.toTac(e.type());
        TacOperand.TacVar dst = ctx.freshVersion("ternary", type);
        List<TacInstruction.Phi.Incoming> incoming = new ArrayList<>();
        incoming.add(new TacInstruction.Phi.Incoming(
                thenLabel, thenValue == null ? new TacOperand.TacConst(0L, type) : thenValue));
        incoming.add(new TacInstruction.Phi.Incoming(
                elseLabel, elseValue == null ? new TacOperand.TacConst(0L, type) : elseValue));
        emit(new TacInstruction.Phi(dst, incoming));
        return dst;
    }

    private TacOperand arrayAccess(AstNode e) {
        TacOperand base = expression(e.node("base"));
        TacOperand index = expression(e.node("index"));
        TacType type = types.toTac(e.type());
        if (base == null || index == null) {
            return new TacOperand.TacConst(0L, type);
        }
        TacOperand.TacVar elemPtr = ctx.gep(base, List.of(index), TacType.UNKNOWN);
        return ctx.load(elemPtr, type);
    }

    private TacOperand cast(AstNode e) {
        TacType type = types.toTac(e.type());
        String kind = e.str("cast", "implicit");
        TacOperand v = expression(e.node("sub"));
        if (v == null) {
            v = new TacOperand.TacConst(0L, type);
        }
        // The decay of a function or an array to a pointer is not a value
        // conversion: the CDT backend models it by keeping the original
        // operand, and emitting a Cast here would hide the callee's name
        // behind a temporary (which would break every sink-family
        // matcher that looks the callee up by name).
        if ("fn2ptr".equals(kind) || "arr2ptr".equals(kind)) {
            return v;
        }
        TacOperand.TacVar dst = ctx.freshVersion("cast", type);
        emit(new TacInstruction.Cast(dst, type, v));
        return dst;
    }

    /**
     * An assignment.  Clang models {@code a = b} as a binary operator
     * with the {@code =} spelling, so the assignment is recognised here
     * rather than by a dedicated node kind.
     */
    private TacOperand assignment(AstNode e) {
        AstNode lhsNode = e.node("lhs");
        TacOperand rhs = expression(e.node("rhs"));
        TacType type = types.toTac(e.type());
        if (rhs == null) {
            rhs = new TacOperand.TacConst(0L, TacType.UNKNOWN);
        }
        if (lhsNode == null) {
            TacOperand.TacVar tmp = ctx.freshVersion("assign", type);
            emit(new TacInstruction.Assign(tmp, rhs));
            return tmp;
        }
        if ("Ref".equals(lhsNode.kind())) {
            if ("thisField".equals(lhsNode.str("refKind", "var"))) {
                // R236: a member of the object the method belongs to.
                // The write goes into the object, so it is recorded -
                // before R236 the assignment fell through to the
                // generic `assign_0 = rhs` and the member was never
                // written.
                writeThisField(lhsNode.str("name", "?"), rhs);
                return rhs;
            }
            String name = lhsNode.str("name", "?");
            TacOperand objectAddr = objectAddress(name);
            if (objectAddr != null) {
                // R238: assigning to an object writes the whole object
                // into its memory.
                ctx.store(objectAddr, rhs);
                return rhs;
            }
            // R282: writing through a reference BINDING writes the object
            // it names, not the binding.  The binding holds that object's
            // address, so the write goes through the address - and the
            // binding keeps its version, so the reads that follow still
            // load through the same address.
            //
            // A reference PARAMETER is not a binding: it holds the
            // caller's value, not an address, so writing to it stays the
            // plain assignment it was before.
            TacType declared = ctx.declaredType(name);
            if (declared instanceof TacType.Reference
                    && ctx.isReferenceBinding(name)) {
                ctx.store(ctx.currentVersion(name, declared), rhs);
                return rhs;
            }
            TacOperand.TacVar dst = ctx.freshVersion(name, type);
            emit(new TacInstruction.Assign(dst, rhs));
            return dst;
        }
        if (writeToLValue(lhsNode, rhs)) {
            return rhs;
        }
        TacOperand.TacVar tmp = ctx.freshVersion("assign", type);
        emit(new TacInstruction.Assign(tmp, rhs));
        return tmp;
    }

    /**
     * R234: write a value into an lvalue that is not a plain variable.
     *
     * <p>Three shapes: a member of an object (or of the object a
     * pointer points at), an element of an array, and the object a
     * pointer points at.  Returns {@code false} when the lvalue is
     * none of them, so the caller can fall back to a plain
     * assignment.</p>
     *
     * <p>The compound assignment writes through the same helper: it has
     * to put the <em>result</em> back where the plain assignment would
     * have put the right operand.</p>
     */
    private boolean writeToLValue(AstNode lhsNode, TacOperand value) {
        if (lhsNode == null) return false;
        if ("Ref".equals(lhsNode.kind()) && "thisField".equals(lhsNode.str("refKind", "var"))) {
            // R236: a member of the object the method belongs to.
            return writeThisField(lhsNode.str("name", "?"), value);
        }
        if ("Member".equals(lhsNode.kind())) {
            if (objectsInMemory()) {
                // R238: the member is written into the object's memory.
                TacOperand address = memberAddress(lhsNode);
                if (address == null) {
                    return false;
                }
                ctx.store(address, value);
                return true;
            }
            AstNode baseNode = lhsNode.node("base");
            TacOperand owner = baseNode == null ? null : expression(baseNode);
            String field = lhsNode.str("name", "?");
            TacType ownerType = owner == null ? TacType.UNKNOWN : owner.type();
            boolean throughPointer = lhsNode.flag("arrow");
            TacOperand aggregate = owner;
            if (throughPointer && owner != null) {
                TacType pointee = (ownerType instanceof TacType.Pointer p)
                        ? p.pointee() : TacType.UNKNOWN;
                aggregate = ctx.load(owner, pointee);
                ownerType = pointee;
            }
            int index = types.fieldOrdinalOf(
                    ClangTypeMapper.aggregateOf(ownerType), field);
            if (index < 0) {
                index = 0;
            }
            TacType aggType = aggregate == null || aggregate.type() == null
                    ? TacType.UNKNOWN : aggregate.type();
            TacOperand.TacVar rebuilt = ctx.freshVersion("field_assign_" + field, aggType);
            emit(new TacInstruction.InsertValue(rebuilt, aggregate, value, List.of(index)));
            if (throughPointer && owner != null) {
                ctx.store(owner, rebuilt);
            } else if (baseNode != null && "Ref".equals(baseNode.kind())) {
                TacOperand.TacVar base = ctx.freshVersion(baseNode.str("name", "?"), aggType);
                emit(new TacInstruction.Assign(base, rebuilt));
            }
            return true;
        }
        if ("Index".equals(lhsNode.kind())) {
            TacOperand base = expression(lhsNode.node("base"));
            TacOperand index = expression(lhsNode.node("index"));
            if (base != null && index != null) {
                TacOperand.TacVar elemPtr = ctx.gep(base, List.of(index), TacType.UNKNOWN);
                ctx.store(elemPtr, value);
            }
            return true;
        }
        if ("Un".equals(lhsNode.kind()) && "*".equals(lhsNode.str("op", ""))) {
            // R617: `*p = v` writes *through* the pointer p, so the store
            // target is p itself.  The CDT backend lowers it the same way
            // (`*(p_0) = v_0`); without this case the write was dropped
            // entirely — the assignment fell through to the generic
            // `assign_0 = rhs`, and the memory the caller pointed at was
            // never updated.
            TacOperand addr = expression(lhsNode.node("operand"));
            if (addr != null) {
                ctx.store(addr, value);
            }
            return true;
        }
        return false;
    }

    /**
     * R234: read the current value of an lvalue that is not a plain
     * variable, so that a compound assignment has something to add to.
     *
     * <p>Returns {@code null} when the lvalue has no readable
     * address.</p>
     */
    private TacOperand readFromLValue(AstNode lhsNode, TacType type) {
        if (lhsNode == null) return null;
        if ("Ref".equals(lhsNode.kind()) && "thisField".equals(lhsNode.str("refKind", "var"))) {
            // R236: a member of the object the method belongs to.
            return readThisField(lhsNode.str("name", "?"), type);
        }
        if ("Un".equals(lhsNode.kind()) && "*".equals(lhsNode.str("op", ""))) {
            TacOperand addr = expression(lhsNode.node("operand"));
            return addr == null ? null : ctx.load(addr, type);
        }
        if ("Index".equals(lhsNode.kind())) {
            TacOperand base = expression(lhsNode.node("base"));
            TacOperand index = expression(lhsNode.node("index"));
            if (base == null || index == null) return null;
            TacOperand.TacVar elemPtr = ctx.gep(base, List.of(index), TacType.UNKNOWN);
            return ctx.load(elemPtr, type);
        }
        if ("Member".equals(lhsNode.kind())) {
            if (objectsInMemory()) {
                // R238: the member is read out of the object's memory.
                TacOperand address = memberAddress(lhsNode);
                if (address == null) {
                    return null;
                }
                if (type instanceof TacType.Array) {
                    // An array member decays to a pointer.
                    return address;
                }
                return ctx.load(address, type);
            }
            AstNode baseNode = lhsNode.node("base");
            TacOperand owner = baseNode == null ? null : expression(baseNode);
            String field = lhsNode.str("name", "?");
            TacType ownerType = owner == null ? TacType.UNKNOWN : owner.type();
            boolean throughPointer = lhsNode.flag("arrow");
            TacOperand aggregate = owner;
            if (throughPointer && owner != null) {
                TacType pointee = (ownerType instanceof TacType.Pointer p)
                        ? p.pointee() : TacType.UNKNOWN;
                aggregate = ctx.load(owner, pointee);
                ownerType = pointee;
            }
            if (aggregate == null) return null;
            int index = types.fieldOrdinalOf(
                    ClangTypeMapper.aggregateOf(ownerType), field);
            if (index < 0) {
                index = 0;
            }
            TacOperand.TacVar cur = ctx.freshVersion("field", type);
            emit(new TacInstruction.ExtractValue(cur, aggregate, List.of(index), field));
            return cur;
        }
        return null;
    }

    // ==================================================================
    //  helpers
    // ==================================================================

    private static TacType elementOf(TacType t) {
        if (t instanceof TacType.Array a) {
            return a.element();
        }
        return TacType.UNKNOWN;
    }

    static BinaryOperator binaryOperator(String op) {
        if (op == null) {
            return null;
        }
        switch (op) {
            case "+": return BinaryOperator.PLUS;
            case "-": return BinaryOperator.MINUS;
            case "*": return BinaryOperator.MULT;
            case "/": return BinaryOperator.DIV;
            case "%": return BinaryOperator.MOD;
            case "<<": return BinaryOperator.SHL;
            case ">>": return BinaryOperator.SHR;
            case "&": return BinaryOperator.BITAND;
            case "|": return BinaryOperator.BITOR;
            case "^": return BinaryOperator.BITXOR;
            case "&&": return BinaryOperator.LOGICAL_AND;
            case "||": return BinaryOperator.LOGICAL_OR;
            case "==": return BinaryOperator.EQ;
            case "!=": return BinaryOperator.NE;
            case "<": return BinaryOperator.LT;
            case "<=": return BinaryOperator.LE;
            case ">": return BinaryOperator.GT;
            case ">=": return BinaryOperator.GE;
            // R618: the C++20 three-way comparison.  The TAC has no
            // comparison-category type, so it is lowered as the `<` it
            // generalises: the two operands are compared, which is what
            // the downstream checkers need.  The result is a boolean
            // rather than a `std::strong_ordering`, which is the one
            // thing this lowering cannot express.
            case "<=>": return BinaryOperator.LT;
            case "=": return BinaryOperator.ASSIGN;
            case "+=": return BinaryOperator.PLUS_ASSIGN;
            case "-=": return BinaryOperator.MINUS_ASSIGN;
            case "*=": return BinaryOperator.MULT_ASSIGN;
            case "/=": return BinaryOperator.DIV_ASSIGN;
            case "%=": return BinaryOperator.MOD_ASSIGN;
            case "<<=": return BinaryOperator.SHL_ASSIGN;
            case ">>=": return BinaryOperator.SHR_ASSIGN;
            case "&=": return BinaryOperator.AND_ASSIGN;
            case "|=": return BinaryOperator.OR_ASSIGN;
            case "^=": return BinaryOperator.XOR_ASSIGN;
            case ",": return BinaryOperator.COMMA;
            default: return null;
        }
    }

    static UnaryOperator unaryOperator(String op, boolean prefix) {
        if (op == null) {
            return null;
        }
        switch (op) {
            case "+": return UnaryOperator.PLUS;
            case "-": return UnaryOperator.MINUS;
            case "!": return UnaryOperator.NOT;
            case "~": return UnaryOperator.BITNOT;
            case "*": return UnaryOperator.DEREF;
            case "&": return UnaryOperator.ADDR;
            case "++": return prefix ? UnaryOperator.PRE_INC : UnaryOperator.POST_INC;
            case "--": return prefix ? UnaryOperator.PRE_DEC : UnaryOperator.POST_DEC;
            default: return null;
        }
    }

    static long parseInt(String text) {
        if (text == null) {
            return 0L;
        }
        String s = text.trim();
        boolean negative = false;
        if (s.startsWith("-")) {
            negative = true;
            s = s.substring(1);
        } else if (s.startsWith("+")) {
            s = s.substring(1);
        }
        String lower = s.toLowerCase(java.util.Locale.ROOT);
        long value;
        try {
            if (lower.startsWith("0x")) {
                value = Long.parseUnsignedLong(lower.substring(2), 16);
            } else if (lower.startsWith("0b")) {
                value = Long.parseUnsignedLong(lower.substring(2), 2);
            } else if (lower.length() > 1 && lower.startsWith("0")) {
                value = Long.parseUnsignedLong(lower.substring(1), 8);
            } else {
                value = Long.parseLong(lower);
            }
        } catch (NumberFormatException ex) {
            value = 0L;
        }
        return negative ? -value : value;
    }

    static double parseDouble(String text) {
        if (text == null) {
            return 0.0;
        }
        try {
            return Double.parseDouble(text.trim());
        } catch (NumberFormatException ex) {
            return 0.0;
        }
    }

    static String stripQuotes(String text) {
        if (text == null) {
            return "";
        }
        if (text.length() >= 2 && text.charAt(0) == '"'
                && text.charAt(text.length() - 1) == '"') {
            return text.substring(1, text.length() - 1);
        }
        return text;
    }

    static Character parseChar(String text) {
        if (text == null || text.isEmpty()) {
            return '\0';
        }
        String s = text;
        if (s.length() >= 2 && s.charAt(0) == '\'' && s.charAt(s.length() - 1) == '\'') {
            s = s.substring(1, s.length() - 1);
        }
        if (s.isEmpty()) {
            return '\0';
        }
        if (s.charAt(0) == '\\' && s.length() >= 2) {
            switch (s.charAt(1)) {
                case 'n': return '\n';
                case 't': return '\t';
                case 'r': return '\r';
                case '0': return '\0';
                case '\\': return '\\';
                case '\'': return '\'';
                case '"': return '"';
                default: return s.charAt(1);
            }
        }
        return s.charAt(0);
    }
}
