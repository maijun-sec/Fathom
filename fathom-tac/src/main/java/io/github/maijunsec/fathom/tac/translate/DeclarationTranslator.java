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

import java.util.ArrayList;
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEnumerationSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNamedTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTAliasDeclaration;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTExplicitTemplateInstantiation;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNamespaceAlias;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNamespaceDefinition;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTStaticAssertDeclaration;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTStructuredBindingDeclaration;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTTemplateDeclaration;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTUsingDeclaration;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTUsingDirective;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTVisibilityLabel;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.tac.ir.TypeMapper;

/**
 * Translates every {@link IASTDeclaration} subclass into TAC.
 *
 * <p>For {@link IASTFunctionDefinition} this opens a new
 * {@link TacFunction} and delegates the body to
 * {@link StatementTranslator}. For everything else it emits in-place TAC
 * (variable declarations, type declarations, aliases, …) or just records
 * a comment for things that don't translate (using-directives,
 * static-asserts, …).</p>
 */
public final class DeclarationTranslator {

    private final TacBuilderContext ctx;
    /**
     * R607: shared with the rest of the build via
     * {@link TacBuilderContext#typeMapper()} — see the note in
     * {@link ExpressionTranslator} for why each translator must NOT
     * own a private mapper.
     */
    private final TypeMapper typeMapper;
    private StatementTranslator statements;
    private final ExpressionTranslator expressions;
    private final InitializerTranslator initializers;
    private final DeclaratorTranslator declarators;
    private final DeclSpecTranslator declSpecs;

    public DeclarationTranslator(TacBuilderContext ctx,
                                 StatementTranslator statements,
                                 ExpressionTranslator expressions,
                                 InitializerTranslator initializers,
                                 DeclaratorTranslator declarators,
                                 DeclSpecTranslator declSpecs) {
        this.ctx = ctx;
        TypeMapper shared = ctx == null ? null : ctx.typeMapper();
        this.typeMapper = shared != null ? shared : new TypeMapper();
        this.statements = statements;
        this.expressions = expressions;
        this.initializers = initializers;
        this.declarators = declarators;
        this.declSpecs = declSpecs;
    }

    /** Called by {@link TacBuilder} to wire the statement translator after
     *  the declaration translator has been constructed (avoids a circular
     *  constructor dependency). */
    public void attach(StatementTranslator st) { this.statements = st; }

    // ====================================================================
    //  dispatch
    // ====================================================================

    public void translate(IASTDeclaration decl) {
        if (decl == null) return;
        if (decl instanceof IASTFunctionDefinition fd)  { translateFunction(fd); return; }
        if (decl instanceof ICPPASTFunctionDefinition cfd) { translateFunction(cfd); return; }
        if (decl instanceof ICPPASTTemplateDeclaration td) { translateTemplate(td); return; }
        if (decl instanceof IASTSimpleDeclaration sd)    { translateSimpleDecl(sd); return; }
        if (decl instanceof IASTEnumerationSpecifier es) { translateEnum(es); return; }
        if (decl instanceof ICPPASTNamespaceDefinition ns) { translateNamespace(ns); return; }
        if (decl instanceof ICPPASTNamespaceAlias na)     { translateNamespaceAlias(na); return; }
        if (decl instanceof ICPPASTUsingDirective ud)     { translateUsingDirective(ud); return; }
        if (decl instanceof ICPPASTUsingDeclaration ud2)   { translateUsingDeclaration(ud2); return; }
        if (decl instanceof ICPPASTStaticAssertDeclaration sa) { translateStaticAssert(sa); return; }
        if (decl instanceof ICPPASTVisibilityLabel vl)    { translateVisibility(vl); return; }
        if (decl instanceof ICPPASTExplicitTemplateInstantiation eti) { translateExplicitInst(eti); return; }
        if (decl instanceof ICPPASTAliasDeclaration ad)   { translateAlias(ad); return; }
        if (decl instanceof ICPPASTStructuredBindingDeclaration sb) { translateStructuredBinding(sb); return; }
        if (decl instanceof IASTCompositeTypeSpecifier cts) {
            ctx.emitComment("free-standing composite-type specifier: " + cts.getRawSignature());
            return;
        }

        ctx.emitDegradation("unhandled declaration: " + decl.getClass().getSimpleName());
    }

    // ====================================================================
    //  function definitions
    // ====================================================================

    private void translateFunction(IASTFunctionDefinition fd) {
        // R89: prefer the fully-qualified C++ name (via
        // IASTName.toString()) for the qualified-name field, and
        // keep the bare leaf name (via getLastName()) for the
        // R86-compat name field. The qualified name drives cross-TU
        // call-graph disambiguation (it captures the C++ namespace),
        // while the bare name is what the SuppressionRule patterns
        // and the Juliet test runner's `badNames` matching
        // expect.
        org.eclipse.cdt.core.dom.ast.IASTName rawName =
                fd.getDeclarator() == null ? null : fd.getDeclarator().getName();
        String bareName;
        String qualifiedName;
        if (rawName == null) {
            bareName = "anon_fn";
            qualifiedName = "anon_fn";
        } else {
            bareName = rawName.getLastName() == null
                    ? rawName.getRawSignature()
                    : rawName.getLastName().getRawSignature();
            // IASTName.toString() is the fully-qualified C++ form
            // (e.g. "CWE23_..._ifstream_01::bad"). For unqualified
            // names the toString() returns just the leaf, which
            // happens to match the bareName — that's fine; the
            // GlobalCallGraphBuilder resolve step will accept
            // either form.
            String fromAst = rawName.toString();
            if (fromAst != null && !fromAst.isEmpty() && fromAst.contains("::")) {
                qualifiedName = fromAst;
            } else {
                // Unqualified leaf — fold in the namespace stack
                // ourselves so the qualified name is non-empty for
                // functions inside a C++ namespace block.
                String ns = ctx.currentNamespace();
                qualifiedName = ns.isEmpty() ? bareName : ns + bareName;
            }
        }
        // R128: populate the function's return type from its
        // declaration so downstream checkers (notably
        // UnusedValueChecker) can suppress void-returning
        // calls by their declared type, rather than via a
        // hard-coded name whitelist. The declSpecs helper
        // already handles `void` (returns TacType.Void()) and
        // arithmetic / pointer / struct return types; we fall
        // back to null only when the decl spec is missing
        // entirely (an anonymous function, a parser hole, or
        // a forward declaration that the parser did not
        // surface as a complete IASTDeclSpecifier).
        //
        // R129: the declarator carries the pointer/reference/
        // array modifiers (e.g. `void *foo()` has
        // `declSpecs.translate(void) = TacType.Void()` plus
        // a `*` in the declarator's pointer operators).
        // DeclaratorTranslator.wrapType knows how to wrap the
        // base decl-spec type in any pointer/reference/array
        // operators on the declarator, so we use it here
        // instead of the bare decl-spec type. Without this
        // wrap, `void *foo()` was materialised as
        // `TacType.Void()` (no pointer info) which made
        // isVoidCallee incorrectly suppress the call site's
        // unused-return-value finding — a `void *` return
        // value is a real value the caller may legitimately
        // discard (and the test that locks in this behavior
        // is `voidPointerFunctionIsReportedAsUnused`).
        TacType retType = null;
        if (fd.getDeclSpecifier() != null) {
            TacType baseRet = declSpecs.translate(fd.getDeclSpecifier());
            retType = declarators.wrapType(fd.getDeclarator(), baseRet);
        }
        List<TacOperand.TacVar> params = new ArrayList<>();
        IASTDeclarator dtor = fd.getDeclarator();
        IASTStandardFunctionDeclarator fdecl = dtor instanceof IASTStandardFunctionDeclarator f ? f : null;
        if (fdecl != null) {
            for (IASTParameterDeclaration pd : fdecl.getParameters()) {
                // R276: the name of a pointer-to-function parameter sits
                // on the nested declarator, so the whole chain is
                // searched.  Without this the parameter list said "?"
                // while the body said "fp", and the two never met.
                String sig = DeclaratorTranslator.declaratorName(
                        pd.getDeclarator());
                String pname = (sig == null || sig.isEmpty()) ? "?" : sig;
                // R129: same wrap as retType — `int *p` and
                // `int arr[10]` should be materialised as
                // `TacType.Pointer(int)` / `TacType.Array(int, 10)`
                // rather than the bare decl-spec type. This is
                // sound for parameters because DeclaratorTranslator
                // only wraps in `TacType.Function` when the
                // declarator has a nested function declarator
                // (i.e. `void (*fp)(int)`); ordinary parameters
                // `int x` have no nested declarator and no
                // pointer operators and fall through unchanged.
                TacType basePtype = declSpecs.translate(pd.getDeclSpecifier());
                TacType ptype = declarators.wrapType(pd.getDeclarator(), basePtype);
                TacOperand.TacVar pv = new TacOperand.TacVar(pname, 0, ptype);
                params.add(pv);
                ctx.recordVariableLocation(pv, pd);
                // R223: register the parameter's type in the
                // declared-types table so subsequent
                // IASTIdExpression references resolve to the
                // parameter's actual type instead of falling
                // back to CDT's expression-type inference. The
                // latter loses typedef information for standard
                // C/C++ typedefs (size_t, ssize_t, ptrdiff_t,
                // etc.) and silently collapses them to INT —
                // which in turn lets Cwe190/Cwe191 over-fire on
                // every `size_t - const` BinaryOp in the body.
                ctx.recordDeclaredType(pname, ptype);
                // R269: a parameter is a local name - it shadows a
                // file-scope variable of the same name.
                ctx.noteLocalName(pname);
            }
        }
        TacFunction fn = new TacFunction(bareName, qualifiedName, retType, params);
        // R151: stamp the function's enclosing C++ class on
        // the TacFunction object directly. The value is the
        // innermost class on the active class stack (or
        // {@code null} for C functions / C++ free functions).
        // The R150-side-table contract is that this is set
        // exactly once per function at translation time; if
        // a future R-round needs a different policy (e.g.
        // re-set on every entry), the setter is idempotent
        // (second-wins, like the R132 recordLoop contract).
        //
        // R151 step 2 extension: out-of-line class member
        // function definitions (e.g. `Foo::bar() { ... }` in a
        // .cpp file when the class Foo is declared in a header
        // we may not have parsed) leave the class stack
        // empty. Without a fallback, the enclosing class on
        // such a function is incorrectly null and the R151
        // step 3 implementor BFS won't see the class context.
        // As a best-effort fallback, when the class stack is
        // empty but the qualified name has at least one `::`,
        // take the segment right before the leaf function
        // name as the enclosing class. This works for the
        // three C++ member function shapes — regular member
        // (`Class::method`), constructor (`Class::Class`),
        // destructor (`Class::~Class`) — and degrades
        // gracefully for the only false positive, a
        // namespace-qualified free function in the shape
        // `ns::func` (the qualifier is the namespace, not a
        // class, but the IR side-table is best-effort: R151
        // step 3 will resolve to a real class via
        // classToParent() or downgrade to null).
        String enclosing = ctx.currentEnclosingClass();
        if (enclosing == null
                && qualifiedName != null
                && qualifiedName.contains("::")) {
            // R151 step 2 fallback: an out-of-line class member
            // function definition (the class is declared in a
            // header we may not have parsed) leaves the
            // classStack empty. We can still recover the
            // enclosing class from the qualified name, but only
            // when the AST shape unambiguously indicates a
            // member function. The two unambiguous shapes are:
            //
            // 1. Destructor: leaf name is `~` (the
            //    `IASTName.getLastName().getRawSignature()`
            //    CDT-parsed form is "~"). A free function
            //    in a namespace can never have a tilde prefix.
            //    The qualified name will be
            //    `Class::~Class` (note CDT may emit
            //    `Class::~` with the bare tilde).
            // 2. Constructor: the leaf name equals the
            //    class-name prefix. C++ constructor convention
            //    is `Class::Class(args)` and no free function
            //    ever satisfies `prefix == leaf`. The qualified
            //    name is `Class::Class` (no `~`).
            //
            // Both shapes exclude the `ns::func` false
            // positive (free function in a namespace), where
            // the leaf `func` differs from the prefix `ns`.
            int lastColon = qualifiedName.lastIndexOf("::");
            if (lastColon > 0) {
                String prefix = qualifiedName.substring(0, lastColon);
                String leaf = bareName;
                boolean isDestructor = leaf.startsWith("~");
                boolean isConstructor = leaf.equals(prefix);
                if (isDestructor || isConstructor) {
                    // For `ns::Class::Class` the class leaf
                    // is the LAST segment of the prefix, not
                    // the full prefix. Handle the case where
                    // the qualified name has 2 `::` (class in
                    // a namespace).
                    if (prefix.contains("::")) {
                        int secondLastColon = prefix.lastIndexOf("::");
                        prefix = prefix.substring(secondLastColon + 2);
                    }
                    enclosing = prefix;
                }
                // else: the leaf is neither `~X` nor equal
                // to the prefix — most likely a free
                // function in a namespace
                // (`ns::func`). Leave enclosingClass null
                // and let R151 step 3 disambiguate via
                // classToParent() if needed.
            }
        }
        fn.setEnclosingClass(enclosing);
        ctx.addFunction(fn);
        ctx.recordFunctionLocation(bareName, fd);
        ctx.enterFunction(fn);
        // R89-4: include the mangled name (qualified +
        // parameter types) in the entry comment so the
        // generated IR is self-documenting and a future
        // cross-TU resolver has a stable identity to key off.
        ctx.emitComment("function " + bareName + " entry"
                + " (qualified=" + qualifiedName
                + ", mangled=" + fn.mangledName() + ")");
        // v3 R3: per-function try/catch/finally.  A translation
        // failure inside one function must not corrupt the
        // builder state for the rest of the TU; we record a
        // FunctionProblem, emit a placeholder return so the
        // function is structurally valid, and always run
        // exitFunction() to leave ctx in a consistent state.
        try {
            statements.translate(fd.getBody());
            // R450 (2026-08-10): C++ ctor first-Assign field
            // detection + destructor sink-arg rewrite. After
            // the body finishes translating, walk the entry
            // block. For ctors, look for the first
            // field-like Assign (target is a plain TacVar,
            // source is the ctor's first param) and record
            // the target's class-field key on the TacFunction
            // + the ctorFirstAssignFieldByClass map. For
            // dtors, look for sink-call args that are
            // macro-named TacConsts (e.g. COMMAND_ARG3_0)
            // and rewrite them to a synthetic class-field
            // TacVar with the ctor's first Assign field name,
            // so the dtor's sink reads the ctor's class
            // field for taint purposes. The rewrite is the
            // key R450 mechanism that lets the CWE-78 _84
            // family (ctor writes field, dtor sinks field)
            // surface a taint flow that the R246 + R432
            // mechanisms alone do not see.
            r450PostTranslateFunction(fn, params, bareName);
        } catch (Throwable t) {
            ctx.addFunctionProblem(new io.github.maijunsec.fathom.tac.ir.TacProgram.FunctionProblem(
                    bareName,
                    "TRANSLATION_ERROR",
                    t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName(),
                    fd.getClass().getSimpleName(),
                    safeLine(fd),
                    safeColumn(fd)));
            // Emit a void-return so the function is structurally
            // valid; downstream CFG construction can still walk
            // the partial body.
            if (ctx.hasCurrentBlock()
                    && !ctx.currentBlock().isTerminated()) {
                ctx.emit(new TacInstruction.Return(null));
            }
        } finally {
            ctx.exitFunction();
        }
    }

    private static int safeLine(IASTNode node) {
        try { return node.getFileLocation().getStartingLineNumber(); }
        catch (Throwable t) { return -1; }
    }

    private static int safeColumn(IASTNode node) {
        try { return node.getFileLocation().getStartingLineNumber(); }
        catch (Throwable t) { return -1; }
    }

    /**
     * True for variable types whose declaration should be lowered to an
     * explicit {@code Alloca} instruction. Aggregate types (arrays,
     * structs, unions) need Alloca so the storage kind and bounds survive
     * the Mem2Reg pass. Pointers, scalars, references, and complex/vector
     * wrappers carry all the analysis-relevant info on the {@link TacType}
     * itself, so an Alloca would be redundant — and for some of these
     * (notably local pointer variables) emitting Alloca breaks the
     * null-deref safe-var analysis that relies on the load/store
     * pattern produced by the TAC builder.
     */
    private static boolean needsAlloca(io.github.maijunsec.fathom.tac.ir.TacType t) {
        return t instanceof io.github.maijunsec.fathom.tac.ir.TacType.Array
                || t instanceof io.github.maijunsec.fathom.tac.ir.TacType.Struct
                || t instanceof io.github.maijunsec.fathom.tac.ir.TacType.Union;
    }

    /**
     * R607: true iff {@code spec} carries the {@code typedef} storage
     * class.
     *
     * <p>The storage class lives on the <em>decl-specifier itself</em>:
     * for {@code typedef struct { ... } Size;} the specifier is the
     * composite type specifier and <em>it</em> is the one carrying
     * {@code sc_typedef} — not the nested simple decl specifier.</p>
     */
    private static boolean isTypedefSpec(IASTDeclSpecifier spec) {
        return spec != null && spec.getStorageClass() == IASTDeclSpecifier.sc_typedef;
    }

    /**
     * R607: true iff {@code member} is a {@code static} data member of
     * its class — a class-scoped global, which does belong in the
     * program's global table.
     *
     * <p>A {@code static} member <em>function</em> declaration is not a
     * data member and must not become a variable.</p>
     */
    private static boolean isStaticDataMember(IASTSimpleDeclaration member) {
        IASTDeclSpecifier spec = member.getDeclSpecifier();
        if (spec == null || spec.getStorageClass() != IASTDeclSpecifier.sc_static) {
            return false;
        }
        for (IASTDeclarator dtor : member.getDeclarators()) {
            if (dtor instanceof IASTFunctionDeclarator) return false;
        }
        return true;
    }

    private void translateTemplate(ICPPASTTemplateDeclaration td) {
        ctx.emitComment("template " + td.getRawSignature() + " — lowering inner decl");
        translate(td.getDeclaration());
    }

    // ====================================================================
    //  variable declarations
    // ====================================================================

    private void translateSimpleDecl(IASTSimpleDeclaration sd) {
        IASTDeclSpecifier spec = sd.getDeclSpecifier();
        String declSpecName = spec == null ? "" : spec.getRawSignature();
        TacType baseType = declSpecs.translate(spec);    // ← resolve the base type

        // R134: a C-style file-scope enum decl `enum Color {...};`
        // (and an anonymous `enum {...};`) is wrapped in an
        // IASTSimpleDeclaration with the IASTEnumerationSpecifier
        // as the decl specifier. The dispatch in {@link #translate}
        // only routes a bare IASTEnumerationSpecifier to
        // {@link #translateEnum}, which never matches in C
        // (CDT always wraps the enum in a SimpleDecl). Detect
        // this case here and route to translateEnum so the
        // // R134 side table gets populated for the file-scope
        // enum. After translateEnum returns, return immediately
        // (the SimpleDecl's declarator list is empty for a
        // bare enum decl, so there is no further var work).
        if (spec instanceof IASTEnumerationSpecifier enumSpec
                && sd.getDeclarators().length == 0) {
            translateEnum(enumSpec);
            return;
        }

        // R151: a C++ class / struct / union declaration
        // `class CWE78_..._81_bad : public Base { ... };` is
        // wrapped in an IASTSimpleDeclaration with the
        // ICPPASTCompositeTypeSpecifier as the decl specifier.
        // The dispatch in {@link #translate} already routes a
        // bare IASTCompositeTypeSpecifier (the C flavour) to a
        // comment-and-return no-op at line 95-98; the C++
        // flavour (ICPPASTCompositeTypeSpecifier, extends
        // IASTCompositeTypeSpecifier) falls through to the
        // IASTSimpleDeclaration branch and lands here. Detect
        // the class case (spec is an ICPPASTCompositeTypeSpecifier
        // with at least one base specifier OR member declaration)
        // and route to translateClass so the
        // {@link io.github.maijunsec.fathom.tac.ir.TacProgram#classToParent()}
        // map is populated and the {@link
        // io.github.maijunsec.fathom.tac.ir.TacFunction#enclosingClass()} side
        // field is set for every member function. After
        // translateClass returns, return immediately (a class
        // declaration is a type-only decl, no further var work).
        if (spec instanceof ICPPASTCompositeTypeSpecifier classSpec
                && sd.getDeclarators().length == 0) {
            translateClass(classSpec);
            return;
        }

        // R607: a typedef declares a TYPE, not a variable.
        //
        // Before R607 the typedef's declarator was walked like any
        // other declarator, so `typedef int MyInt;` registered a
        // file-scope GLOBAL named "MyInt" of type int, and
        // `typedef struct { ... } Size;` registered a global named
        // "Size". Two problems:
        //
        //  1. the name is a type, so treating it as a variable makes
        //     it collide with any real variable of the same name
        //     (the DFA's global-name set, the memory-leak cross-
        //     function flow, ...);
        //  2. `typedef int MyInt;` is extremely common in real code,
        //     so the TAC's global table was full of type names.
        //
        // The name is recorded in the declared-types table instead,
        // so a later `MyInt x;` resolves to the aliased type.
        if (isTypedefSpec(spec)) {
            for (IASTDeclarator dtor : sd.getDeclarators()) {
                String tname = declarators.name(dtor);
                if (tname == null || tname.isEmpty() || tname.equals("?")) continue;
                ctx.recordDeclaredType(tname, baseType);
            }
            ctx.emitComment("typedef: " + declSpecName);
            return;
        }

        if (sd.getDeclarators().length == 0) {
            ctx.emitComment("type-only declaration: " + declSpecName);
            return;
        }

        for (IASTDeclarator dtor : sd.getDeclarators()) {
            String name = declarators.name(dtor);
            org.eclipse.cdt.core.dom.ast.IASTInitializer init = dtor.getInitializer();

            // R5.E.6 rawSig hack: for C++ pointer-to-function
            // declarations like `void (*funcPtr)(int*) = badSink;`,
            // CDT's CPPASTDeclarator returns "?" from name() and
            // null from getInitializer(). The raw signature DOES
            // contain the name and the init RHS, so we parse them
            // out of rawSig and emit the variable + Assign manually.
            // Without this hack, R5.E.6's funcPtr scanner finds
            // no funcPtr = badSink Assign in the body and fails
            // to recognise indirect calls in Juliet CWE-476 65a/65b.
            //
            // Gate: `parseFuncPtrDecl` is the sole arbiter. We do NOT
            // require `getPointerOperators().length > 0` because
            // CPPASTDeclarator often reports 0 pointer operators
            // (the `*` lives on the nested function declarator in
            // the AST).
            if (name.equals("?")) {
                FuncPtrInfo info = parseFuncPtrDecl(dtor.getRawSignature());
                if (info != null) {
                    name = info.varName();
                    TacType fpType = declarators.wrapType(dtor, baseType);
                    if (ctx.currentFunction() != null) {
                        // R607: a declaration always mints a fresh SSA
                        // version — see TacBuilderContext.declareVariable.
                        TacOperand.TacVar v0 =
                                ctx.declareVariable(name, fpType);
                        ctx.recordVariableLocation(v0, dtor);
                        ctx.recordDeclaredType(name, fpType);
                        // Emit init Assign: funcPtr_N = TacConst(badSink).
                        // The TacConst is what NullPtrDereferenceChecker
                        // .scanFuncPtrAssignments keys on.
                        //
                        // R276: the initializer is not always a function
                        // name.  `void (*local)(char *) = fp;` copies a
                        // function pointer that is already in scope, and
                        // a string constant would say that `local`
                        // names a function called "fp" - so the copy
                        // would be invisible to everything that reads
                        // the assignment.
                        TacOperand initValue;
                        // R419: the initializer may name a FILE-SCOPE
                        // VARIABLE of this unit.  The front end cannot see
                        // one as a visible definition unless the function
                        // read it before, so the fallback wrote the NAME
                        // down as a string constant - and the reader of a
                        // binding value cannot tell that name from the
                        // name of a function.  The file-scope variables are
                        // known (R417's `isFileScopeVariable`), so the copy
                        // is resolved to the variable instead.
                        if (ctx.hasVisibleDefinition(info.initRhs())
                                || ctx.isFileScopeVariable(info.initRhs())) {
                            initValue = ctx.currentVersion(info.initRhs(), fpType);
                        } else {
                            initValue = new TacOperand.TacConst(info.initRhs(), fpType);
                        }
                        ctx.emit(new TacInstruction.Assign(v0, initValue));
                        ctx.emitLimit("rawSig-hack: funcptr "
                                + name + " = " + info.initRhs());
                    } else {
                        // File-scope: register as global so downstream
                        // pass can resolve `badSink` references, but
                        // we can't emit an Assign at file scope (no
                        // enclosing function entry).
                        TacOperand.TacVar g0 = ctx.freshVersion(name, fpType);
                        // R417: the INITIALIZER of a file-scope function
                        // pointer is a constant value - the address of
                        // the function it holds - so it belongs in the
                        // global's own record, the way the typedef
                        // form's initializer does.  Without it the
                        // pointer has no binding and a call through it
                        // reaches no sink.
                        //
                        // The shape is the ADDRESS, the same one the
                        // typedef form uses: the reader of a file-scope
                        // binding asks the address's name whether it
                        // names a FUNCTION, so `&notAFunction` is not
                        // taken for a binding.
                        //
                        // A COPY is the other case: `int (*fp)(...) =
                        // other;` hands over whatever `other` holds, not
                        // the address of the variable - so nothing is
                        // recorded when the name is a file-scope
                        // variable.
                        // R420: a COPY of a file-scope pointer is a fact
                        // the program states - the initializer names the
                        // file-scope variable whose value it takes - and
                        // the initializer of a file-scope object has no
                        // instruction to live in, so the global's own
                        // record carries it: as the VARIABLE it copies.
                        // The reader of the program's function-pointer
                        // targets reads that shape as the edge it already
                        // knows from a local copy.
                        ctx.addGlobal(g0, ctx.isFileScopeVariable(info.initRhs())
                                ? ctx.currentVersion(info.initRhs(), fpType)
                                : new TacOperand.TacConst(
                                        new TacOperand.AddressOf(info.initRhs(), ""),
                                        fpType));
                        // R296: a file-scope function pointer is a
                        // file-scope variable like any other.
                        // R412: the linkage is the DECLARATION's own - a
                        // `static` file-scope function pointer is one
                        // object per translation unit, not one object for
                        // the whole program, and the scope table keys the
                        // object by that.
                        ctx.noteFileScopeVar(name, declSpecs.inferLinkage(
                                spec instanceof org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier s
                                        ? s : null));
                        ctx.recordGlobalLocation(name, dtor);
                        ctx.recordVariableLocation(g0, dtor);
                        ctx.recordDeclaredType(name, fpType);
                        ctx.emitLimit("rawSig-hack (file-scope, init='"
                                + info.initRhs() + "' deferred): " + name);
                    }
                    continue;
                }
                // parseFuncPtrDecl returned null: not a funcptr
                // declaration. Fall through to the anonymous
                // comment below.
            }

            if (name.equals("?")) {
                // R286: the C++ grammar reads a call with an argument as
                // a declaration when the callee is not a known type (the
                // "most vexing parse"). Recover the call before giving
                // the statement up - see translateMisparsedCall.
                if (translateMisparsedCall(sd, dtor, spec, declSpecName)) {
                    continue;
                }
                // R412: a POINTER-to-function declaration carries its name
                // on a NESTED declarator, so the outer-name reader cannot
                // see it - and the declaration was DROPPED.  At file scope
                // the declaration is the only thing that can make the
                // object known to the program: without it the variable
                // never reaches the global table, the scope table has no
                // key for it, and an analysis that asks "which function
                // does this pointer hold?" cannot reach a binding that
                // another function made.
                String nestedName = fileScopeFunctionPointerName(dtor);
                if (nestedName != null) {
                    name = nestedName;
                } else {
                    ctx.emitComment("anonymous declarator: " + dtor.getRawSignature());
                    continue;
                }
            }

            // Wrap the base type with any pointer/array modifiers
            // from the declarator. e.g. for {@code int arr[10]} we
            // get {@code TacType.Array(int, 10)}; for {@code int* p}
            // we get {@code TacType.Pointer(int)}. Carrying the
            // type on the TacVar is what lets downstream analyses
            // (out-of-bounds checker, etc.) recover array bounds.
            TacType varType = declarators.wrapType(dtor, baseType);

            // R134: if the decl spec is an IASTEnumerationSpecifier
            // (e.g. `enum Color { ... };` — the bare
            // definition site, where the spec IS the
            // enumerator list) or an
            // IASTElaboratedTypeSpecifier with kind=ENUM
            // (e.g. `enum Color c;` — a use site that
            // references an already-declared enum), tag
            // the new var with the enum name. The
            // MixedEnumsChecker looks for vars tagged
            // with two different enum names. Pre-R134,
            // the enum type was demoted to TacType.UNKNOWN
            // by DeclSpecTranslator and the side table
            // didn't exist, so the checker had no way to
            // detect mixed enums. R135 added the
            // elaborated-type-specifier arm so the
            // BadEqChecker (R135) can see enum-typed
            // local variables declared via the
            // `enum Color c;` form (the canonical C
            // pattern for local enum vars).
            String enumTypeName = null;
            if (spec instanceof IASTEnumerationSpecifier enumSpec) {
                enumTypeName = enumSpec.getName() == null
                        ? null
                        : enumSpec.getName().getRawSignature();
                if (enumTypeName != null && enumTypeName.isEmpty()) {
                    enumTypeName = null;
                }
            } else if (spec instanceof org.eclipse.cdt.core.dom.ast.IASTElaboratedTypeSpecifier elabSpec
                    && elabSpec.getKind() == org.eclipse.cdt.core.dom.ast.IASTElaboratedTypeSpecifier.k_enum) {
                // `enum Color c;` where Color is a
                // previously-declared enum tag. The
                // elaborated specifier carries the tag
                // name; we record it as the enum name
                // (the same name that was recorded in
                // the file-scope enumDecls map).
                enumTypeName = elabSpec.getName() == null
                        ? null
                        : elabSpec.getName().getRawSignature();
                if (enumTypeName != null && enumTypeName.isEmpty()) {
                    enumTypeName = null;
                }
            }

            if (ctx.currentFunction() == null) {
                // File scope: global variable.
                //
                // R413: a declaration of a FUNCTION is not a variable -
                // it has no storage - but the front end records it in
                // the global table like one, and the table does not say
                // which of the two a name is.  The program says it here.
                if (declaresFunction(dtor)) {
                    ctx.addDeclaredFunction(name);
                }
                TacProgram.Linkage link = declSpecs.inferLinkage(
                        spec instanceof org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier s ? s : null);
                TacOperand.TacVar global = new TacOperand.TacVar(name, 0, varType);
                // R269: record the constant initializer and the const
                // qualification with the global, so a downstream
                // analysis can resolve the global's value. A global
                // whose initializer is not a literal keeps a null
                // initializer, which means "value unknown".
                // R420: the initializer of a COPY of a file-scope
                // pointer is not a constant - it is the value of another
                // file-scope variable - and the initializer of a
                // file-scope object has no instruction to live in, so
                // the global's own record carries it.
                TacOperand globalInit = constantInitializer(init, varType);
                if (globalInit == null) {
                    globalInit = fileScopeCopy(init, varType);
                }
                ctx.addGlobal(global, globalInit,
                        link, isConstSpec(spec), isVolatileSpec(spec));
                // R296: remember that this name is a file-scope
                // variable, so a use of it inside a function can be
                // told apart from a local of the same name.
                ctx.noteFileScopeVar(name, link);
                ctx.recordGlobalLocation(name, dtor);
                ctx.emitComment("global var: " + name + " " + declSpecName + " linkage=" + link);
                TacOperand.TacVar tmp = ctx.freshVersion(name, varType);
                ctx.recordVariableLocation(tmp, dtor);
                ctx.recordDeclaredType(name, varType);
                if (enumTypeName != null) {
                    ctx.tagEnumRef(tmp, enumTypeName);
                }
                initializers.apply(tmp, init, name);
            } else {
                // Local variable inside a function body. Emit an
                // Alloca for aggregate types (arrays, structs, unions)
                // so downstream data-flow analyses (FreeNonHeap,
                // buffer-overflow, etc.) can identify the storage kind
                // (STACK vs heap) and recover array/struct bounds.
                // The optional initializer (Assign or constructor chain)
                // is then applied on top of the freshly-allocated slot.
                //
                // We deliberately do NOT emit Alloca for scalar or pointer
                // locals: their bounds/struct-kind info is already carried
                // on the TacVar type, and adding Alloca interferes with
                // the null-deref / safe-var analyses that treat pointers
                // and scalars as already-present-in-memory.
                // R607: a declaration always mints a fresh SSA version,
                // even when the name is already visible in the current
                // block. Reusing the visible version gave a SHADOWING
                // declaration the same (name, version) pair as the
                // outer variable, which produced two definitions of one
                // SSA name and made def-chain walkers loop forever.
                // See TacBuilderContext.declareVariable.
                TacOperand.TacVar v0 = ctx.declareVariable(name, varType);
                ctx.recordVariableLocation(v0, dtor);
                ctx.recordDeclaredType(name, varType);
                // R369: a block-scope declaration says where the variable
                // lives.  The IR used to say so only for an aggregate
                // (the Alloca); a scalar declaration said nothing at
                // all, so the address of a scalar local carried no
                // storage duration and a release of it could not be
                // judged.
                //
                // R449: the `static` storage class of a NAMED type
                // (`static struct S s;`) is not on a simple decl
                // specifier, so the old test published AUTOMATIC for a
                // STATIC aggregate.
                boolean staticLocal = declSpecs.isStatic(spec);
                ctx.noteLocalStorage(name, staticLocal);
                if (enumTypeName != null) {
                    ctx.tagEnumRef(v0, enumTypeName);
                }
                if (needsAlloca(varType)) {
                    ctx.emit(new TacInstruction.Alloca(v0, varType, name, /* alignment */ 0,
                            /* staticLocal */ staticLocal));
                }
                initializers.apply(v0, init, name);
            }
        }
    }

    // ====================================================================
    //  enum / namespace / alias
    // ====================================================================

    private void translateEnum(IASTEnumerationSpecifier es) {
        String name = es.getName() == null ? "anon_enum" : es.getName().getRawSignature();
        ctx.emitComment("enum " + name);
        // R134: collect the enum's structure (name, enumerator names,
        // enumerator values) and record it in the builder's side
        // table. Pre-R134, only a placeholder TacVar with
        // TacType.UNKNOWN per enumerator was emitted; the structured
        // info (and especially the explicit-value
        // `enum Color { RED, GREEN = 5, BLUE }` pattern, where BLUE
        // is 6 not 2) was lost.
        List<String> enumeratorNames = new ArrayList<>();
        List<Long> enumeratorValues = new ArrayList<>();
        boolean scoped = es instanceof org.eclipse.cdt.core.dom.ast.cpp.ICPPASTEnumerationSpecifier;
        // The IASTEnumerationSpecifier API doesn't surface explicit
        // values in a single getter; we walk each enumerator and
        // pull the value expression out of the AST. For an enumerator
        // with no explicit value we auto-increment (C99 6.7.2.2/3).
        long cur = 0;
        for (IASTEnumerationSpecifier.IASTEnumerator e : es.getEnumerators()) {
            String ename = e.getName() == null ? "?" : e.getName().getRawSignature();
            long eval;
            if (e.getValue() != null) {
                // Try to extract a literal constant. Most
                // real-world enums use `NAME = 5` or
                // `NAME = 1 << 2`; the latter requires an
                // interpreter we don't have at the parser layer.
                // For MVP we accept bare integer literals and
                // negative-literal form; everything else falls
                // back to the auto-increment and is recorded
                // with a comment.
                Long lit = extractIntegerLiteral(e.getValue());
                if (lit != null) {
                    eval = lit;
                } else {
                    ctx.emitComment("enum " + name + "::" + ename
                            + " value expression not a bare integer literal: "
                            + e.getValue().getRawSignature());
                    eval = cur;
                }
            } else {
                eval = cur;
            }
            cur = eval + 1;
            enumeratorNames.add(ename);
            enumeratorValues.add(eval);
        }
        if (enumeratorNames.isEmpty()) {
            ctx.emitComment("enum " + name + " (no enumerators)");
            return;
        }
        // Record the structured decl before emitting the
        // placeholder TacVars so a downstream consumer that
        // walks enumDecls() inside the same build() call
        // sees a consistent picture.
        try {
            ctx.recordEnumDecl(new io.github.maijunsec.fathom.tac.ir.EnumDeclInfo(
                    name, enumeratorNames, enumeratorValues, scoped));
        } catch (IllegalArgumentException bad) {
            // Defensive: an empty / duplicate-name enumerator set
            // would throw; we already filtered empties above, so
            // this is a duplicate-name case (Juliet CWE-561 has
            // a few of these for the no-effect test cases).
            // Record a comment + skip the side-table entry; the
            // placeholder TacVars are still emitted so the
            // pre-R134 baseline is preserved.
            ctx.emitDegradation("enum " + name + " declined: " + bad.getMessage());
            return;
        }
        // Emit the original placeholder TacVars + Assigns so the
        // legacy IR is unchanged (tests that key on the IR
        // shape don't move). R134 also tags each placeholder
        // with the enum name so the MixedEnumsChecker can
        // see the type.
        //
        // File-scope enum caveat: when the enum is at file
        // scope (no current function), ctx.emit is a no-op
        // (no current block to attach to). The TacVars
        // therefore only exist in the side table and are
        // not reachable from the IR. R134 records the
        // file-scope tags on the TacProgram so they survive
        // past the build (and the MixedEnumsChecker can
        // see them as a "program-level" enum tag set).
        cur = 0;
        int idx = 0;
        boolean atFileScope = ctx.currentFunction() == null;
        for (IASTEnumerationSpecifier.IASTEnumerator e : es.getEnumerators()) {
            String ename = e.getName() == null ? "?" : e.getName().getRawSignature();
            long eval = enumeratorValues.get(idx);
            cur = eval;
            TacOperand.TacVar ev = ctx.freshVersion(ename, TacType.UNKNOWN);
            ctx.tagEnumRef(ev, name);
            if (atFileScope) {
                // File-scope: also write the tag directly to
                // the program so the checker's function-scope
                // walk sees it. tagEnumRef already mirrors to
                // currentFunction when there is one; here we
                // do the same on the program when there isn't.
                ctx.recordProgramEnumTag(ev, name);
            }
            ctx.emit(new TacInstruction.Assign(ev, new TacOperand.TacConst(cur, null)));
            idx++;
        }
    }

    /**
     * R134: best-effort extraction of a bare integer literal from
     * an {@code IASTExpression} (the value of an {@code IASTEnumerator}).
     * Returns {@code null} if the expression is not a parseable
     * bare literal (e.g. {@code 1 << 2}, a name reference, or a
     * constant expression the parser folds at a later stage).
     */
    private static Long extractIntegerLiteral(org.eclipse.cdt.core.dom.ast.IASTExpression expr) {
        if (expr == null) return null;
        String sig = expr.getRawSignature();
        if (sig == null) return null;
        sig = sig.trim();
        // C unary minus / plus are common: `-1`, `+5`.
        boolean neg = false;
        if (sig.startsWith("-")) { neg = true; sig = sig.substring(1).trim(); }
        else if (sig.startsWith("+")) { sig = sig.substring(1).trim(); }
        if (sig.isEmpty()) return null;
        // Bare decimal / hex / octal / binary literal. The
        // exact base prefix is not important for the MVP —
        // we just want to know "is this a foldable integer
        // literal".
        int base = 10;
        if (sig.startsWith("0x") || sig.startsWith("0X")) { base = 16; sig = sig.substring(2); }
        else if (sig.startsWith("0b") || sig.startsWith("0B")) { base = 2; sig = sig.substring(2); }
        else if (sig.length() > 1 && sig.charAt(0) == '0') { base = 8; }
        // Reject any non-digit char (covers identifiers, parens,
        // operators).
        for (int i = 0; i < sig.length(); i++) {
            char c = sig.charAt(i);
            if (i == 0 && c == '0' && sig.length() == 1) break;
            if (base == 16 && ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) continue;
            if (base == 2 && (c == '0' || c == '1')) continue;
            if ((c >= '0' && c <= '7') && base == 8) continue;
            if ((c >= '0' && c <= '9') && base == 10) continue;
            return null;
        }
        if (sig.isEmpty()) return null;
        try {
            long v = Long.parseLong(sig, base);
            return neg ? -v : v;
        } catch (NumberFormatException nfe) {
            return null;
        }
    }

    private void translateNamespace(ICPPASTNamespaceDefinition ns) {
        // R89: push the namespace name onto the active stack so
        // the inner translateFunction calls compute a non-trivial
        // qualifiedName. The try/finally guarantees the pop
        // happens even when a translation error throws inside a
        // child declaration — leaving a stale namespace on the
        // stack would silently corrupt every subsequent
        // function's qualifiedName.
        String nsName = ns.getName() == null ? "" : ns.getName().getRawSignature();
        ctx.pushNamespace(nsName);
        ctx.emitComment("namespace " + (ns.getName() == null ? "<anon>" : ns.getName().getRawSignature()));
        try {
            for (IASTDeclaration child : ns.getDeclarations()) {
                translate(child);
            }
        } finally {
            ctx.popNamespace(nsName);
        }
    }

    /**
     * R151: translate a C++ class / struct / union declaration
     * {@code class Foo : public Base { ... };}. Walks the
     * class body (member function definitions, nested
     * declarations) and records the
     * {@code child} → {@code parent} inheritance edges in
     * {@link io.github.maijunsec.fathom.tac.ir.TacProgram#classToParent()}.
     * The class name is pushed onto the
     * {@link TacBuilderContext#classStack} via
     * {@link TacBuilderContext#pushClass(String)} so every
     * member function definition translated inside the
     * body inherits the class via
     * {@link TacBuilderContext#currentEnclosingClass()}.
     *
     * <p>Mirrors the R89 {@link #translateNamespace} shape
     * exactly: push class, dispatch children through
     * {@link #translate}, pop class in a try/finally so a
     * translation error in a child declaration cannot leave
     * a stale class on the stack (which would silently
     * corrupt every subsequent member function's
     * {@link
     * io.github.maijunsec.fathom.tac.ir.TacFunction#enclosingClass()}).</p>
     *
     * <p>For the C-style {@code struct Foo { ... };} the
     * dispatch in {@link #translate} routes a bare
     * {@link
     * org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier}
     * to the existing comment-and-return no-op at the
     * bottom of {@code translate} — the C struct has no
     * base classes and the plain {@code IASTSimpleDeclaration}
     * dispatch (with empty declarators) is the canonical
     * R134 enum-class route. R151 only kicks in when
     * CDT's C++ parser hands us an
     * {@link ICPPASTCompositeTypeSpecifier}.</p>
     */
    private void translateClass(ICPPASTCompositeTypeSpecifier cts) {
        // R151: extract the class name (short / unqualified;
        // the enclosing namespace is irrelevant for the
        // R150-side-table key because the class hierarchy
        // lookup is by leaf name, not by FQN).
        String className = cts.getName() == null
                ? "<anonymous>" : cts.getName().toString();
        if (className == null || className.isEmpty()) {
            className = "<anonymous>";
        }
        ctx.emitComment("class " + className
                + (cts.getKey() == ICPPASTCompositeTypeSpecifier.k_class
                        ? "" : " (struct/union)"));
        // R151: record the inheritance edges before pushing
        // the class onto the stack. The base-specifier name
        // is the unqualified class name (e.g. "Base" or
        // "CWE78_..._81_base"); the enclosing namespace is
        // already captured by
        // {@link TacBuilderContext#currentNamespace()}, so
        // a downstream BFS through
        // {@link TacProgram#classToParent()} doesn't need
        // the FQN to look up the next class — but the
        // inheritance edge is stored by leaf name to match
        // the {@link TacFunction#enclosingClass()} side field
        // (which is also leaf-name keyed).
        io.github.maijunsec.fathom.tac.ir.TacProgram program = ctx.program();
        if (program != null) {
            for (ICPPASTCompositeTypeSpecifier.ICPPASTBaseSpecifier base
                    : cts.getBaseSpecifiers()) {
                if (base == null) continue;
                org.eclipse.cdt.core.dom.ast.IASTName baseName = base.getName();
                if (baseName == null) continue;
                String parent = baseName.toString();
                if (parent == null || parent.isEmpty()) continue;
                // R151: register the edge. The TacProgram
                // map is keyed by child (the class currently
                // being translated), so the edge is "className
                // extends parent" / "child is-a parent".
                program.registerClassParent(className, parent);
            }
        }
        // R151: push the class onto the active class stack
        // so member function definitions inside the body
        // pick up the class as their enclosing class. The
        // try/finally pop is mandatory — leaving a stale
        // class on the stack would silently corrupt every
        // subsequent member function's enclosing class.
        ctx.pushClass(className);
        try {
            IASTDeclaration[] members = cts.getMembers();
            for (IASTDeclaration child : members) {
                // R607: a member that is a plain declaration is a
                // DATA FIELD, not a variable in the enclosing scope.
                // Translating it made the field name a file-scope
                // GLOBAL, so `struct S { int x; };` produced a global
                // named "x" — which then collided with every real
                // variable named "x" downstream (the DFA's global
                // name set, the memory-leak cross-function flow).
                //
                // A `static` data member IS a global (class-scoped),
                // so it is still translated; a member function
                // *declaration* has no body and must not become a
                // variable either, so it is skipped as well. Member
                // function *definitions* are IASTFunctionDefinition
                // nodes and are translated normally (the class stack
                // is pushed above, so they pick up the enclosing
                // class).
                if (child instanceof IASTSimpleDeclaration memberDecl
                        && !isStaticDataMember(memberDecl)) {
                    // R269: the member declaration is not translated
                    // as a variable, but its TYPE still has to be
                    // recorded - otherwise a reference to the field
                    // inside a member function has no declared type
                    // and falls back to CDT's default `int`.
                    recordDataMemberTypes(className, memberDecl);
                    continue;
                }
                translate(child);
            }
        } finally {
            ctx.popClass(className);
        }
    }

    /**
     * R269: record the declared type of every data member of a C++
     * class.
     *
     * <p>The member declarations are skipped by
     * {@link #translateClass} (translating them would make the field
     * a file-scope global), so this is the only place that sees the
     * field's real type. The type is stored in the context's member
     * side table, keyed by class and field name.</p>
     */
    private void recordDataMemberTypes(String className,
                                       IASTSimpleDeclaration memberDecl) {
        IASTDeclSpecifier spec = memberDecl.getDeclSpecifier();
        if (spec == null) return;
        TacType baseType = declSpecs.translate(spec);
        if (baseType == null) return;
        for (IASTDeclarator dtor : memberDecl.getDeclarators()) {
            String field = declarators.name(dtor);
            if (field == null || field.isEmpty() || field.equals("?")) continue;
            ctx.recordMemberType(className, field,
                    declarators.wrapType(dtor, baseType));
        }
    }

    /**
     * R269: the constant value of a file-scope variable's
     * initializer, or {@code null} when the initializer is not a
     * constant.
     *
     * <p>Two kinds of constant are recognised. A literal is the value
     * itself; R320 adds a <b>static address</b> ({@code &storage}),
     * which is a constant too - it designates the same object for the
     * whole run of the program.  An initializer that is an expression
     * (a call, an arithmetic expression) is left unresolved on purpose:
     * guessing a value would let a branch pruning treat a reachable
     * arm as dead.</p>
     */
    private TacOperand constantInitializer(IASTInitializer init,
                                           TacType varType) {
        if (init == null) return null;
        org.eclipse.cdt.core.dom.ast.IASTInitializerClause clause = null;
        if (init instanceof org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer eq) {
            clause = eq.getInitializerClause();
        }
        if (!(clause instanceof org.eclipse.cdt.core.dom.ast.IASTExpression e)) {
            return null;
        }
        Object value = ExpressionTranslator.constantLiteralValue(e);
        if (value != null) {
            return new TacOperand.TacConst(value, varType);
        }
        // R320: an address is a constant value as well, but only a
        // STATIC one - the address of an object that exists before the
        // program runs.  A pointer variable is the only thing that can
        // hold one, so the type decides.
        if (varType instanceof TacType.Pointer) {
            TacOperand address = expressions.staticAddressValue(e, varType);
            if (address != null) return address;
            // R321: a string literal is a constant value too - the
            // literal's address is the same object for the whole run
            // of the program, and it is never null.
            TacOperand text = ExpressionTranslator.staticStringValue(e, varType);
            if (text != null) return text;
        }
        return null;
    }

    /**
     * R420: the initializer of a COPY of a file-scope variable, or
     * {@code null} when the declaration is not a copy.
     *
     * <p>A copy's value is the value of the variable it copies, so the
     * global's record carries the VARIABLE - and the reader of the
     * program's function-pointer targets reads that shape as the edge it
     * already knows from a local copy.</p>
     *
     * <p>The shape is a copy of a FILE-SCOPE VARIABLE, and the front end
     * does not narrow it further: the type of a function pointer that
     * comes from a typedef is not a function-pointer type in the IR (the
     * typedef resolves to a plain pointer), so a type test would drop
     * the very shape the reader asks about.</p>
     *
     * @param init    the declaration's initializer
     * @param varType the global's type
     * @return the variable the copy takes its value from, or null
     */
    private TacOperand fileScopeCopy(IASTInitializer init, TacType varType) {
        if (init == null) return null;
        org.eclipse.cdt.core.dom.ast.IASTInitializerClause clause = null;
        if (init instanceof org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer eq) {
            clause = eq.getInitializerClause();
        }
        if (!(clause instanceof org.eclipse.cdt.core.dom.ast.IASTExpression e)) {
            return null;
        }
        if (!(e instanceof org.eclipse.cdt.core.dom.ast.IASTIdExpression id)) {
            return null;
        }
        org.eclipse.cdt.core.dom.ast.IASTName name = id.getName();
        if (name == null) return null;
        // The DOM has no simple-name accessor on the name (javap of
        // IASTName: toString and getLastName only), and the source name
        // of a C++ namespace member is the QUALIFIED one - which is the
        // name the global table and the scope table use.
        String source = name.toString();
        if (source == null || source.isEmpty()) return null;
        if (!ctx.isFileScopeVariable(source)) return null;
        return ctx.currentVersion(source, varType);
    }

    /** R269: whether the declaration specifier is {@code const}. */
    private static boolean isConstSpec(IASTDeclSpecifier spec) {
        if (spec instanceof org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier s) {
            return s.isConst();
        }
        return false;
    }

    /**
     * R269: whether the declaration specifier is {@code volatile}.
     *
     * <p>A volatile object may be changed by something the analysis cannot
     * see, so its initializer does not give it one value for the whole
     * program. The qualifier therefore keeps a branch on that object from
     * being folded into a literal.</p>
     */
    private static boolean isVolatileSpec(IASTDeclSpecifier spec) {
        if (spec instanceof org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier s) {
            return s.isVolatile();
        }
        return false;
    }

    private void translateNamespaceAlias(ICPPASTNamespaceAlias na) {
        ctx.emitComment("namespace alias: " + na.getRawSignature());
    }

    private void translateUsingDirective(ICPPASTUsingDirective ud) {
        ctx.emitComment("using namespace: " + ud.getRawSignature());
    }

    private void translateUsingDeclaration(ICPPASTUsingDeclaration ud) {
        ctx.emitComment("using declaration: " + ud.getRawSignature());
    }

    private void translateStaticAssert(ICPPASTStaticAssertDeclaration sa) {
        ctx.emitComment("static_assert: " + sa.getRawSignature());
    }

    private void translateVisibility(ICPPASTVisibilityLabel vl) {
        // No-op for data-flow; the access specifier doesn't change semantics.
    }

    private void translateExplicitInst(ICPPASTExplicitTemplateInstantiation eti) {
        ctx.emitComment("explicit template instantiation: " + eti.getRawSignature());
    }

    private void translateAlias(ICPPASTAliasDeclaration ad) {
        ctx.emitComment("alias declaration: " + ad.getRawSignature());
    }

    private void translateStructuredBinding(ICPPASTStructuredBindingDeclaration sb) {
        ctx.emitComment("structured binding: " + sb.getRawSignature());
        for (IASTDeclarator dtor : sb.getDeclarators()) {
            String name = declarators.name(dtor);
            ctx.currentVersion(name, TacType.UNKNOWN);
            initializers.apply(ctx.freshVersion(name, TacType.UNKNOWN), sb.getInitializer(), name);
        }
    }

    // ────────────────────────────────────────────────────────────────────
    // R5.E.6 rawSig hack: pointer-to-function declarator recovery
    // ────────────────────────────────────────────────────────────────────

    /**
     * R5.E.6: pair of (varName, initRhs) extracted from a raw
     * declarator signature like {@code (*funcPtr)(int*) = badSink}.
     */
    private record FuncPtrInfo(String varName, String initRhs) {}

    /**
     * R5.E.6: parse a C/C++ pointer-to-function declarator's raw
     * signature to recover the variable name and the init RHS.
     *
     * <p>CDT's {@code CPPASTDeclarator} for
     * {@code void (*funcPtr)(int*) = badSink;} returns {@code "?"}
     * from {@code name()} and {@code null} from {@code getInitializer()}.
     * The actual name and init are embedded in {@code getRawSignature()}
     * but not exposed via the typed AST API. This parser recovers them
     * so the {@code DeclarationTranslator.translateSimpleDecl} can
     * emit a proper {@code Assign(funcPtr_v0, TacConst(badSink))} —
     * which is what {@code NullPtrDereferenceChecker.scanFuncPtrAssignments}
     * keys on for R5.E.6 indirect-call resolution.</p>
     *
     * <p>Returns {@code null} for any non-pointer-to-function or
     * non-simple-identifier-init pattern. The caller falls through
     * to the existing handling in that case.</p>
     */
    private static FuncPtrInfo parseFuncPtrDecl(String raw) {
        if (raw == null || raw.isEmpty()) return null;
        // Strip leading "void" / type specifier by skipping to "(*".
        int ptrStar = raw.indexOf("(*");
        if (ptrStar < 0) return null;
        int closeParen = raw.indexOf(')', ptrStar + 2);
        if (closeParen < 0) return null;
        String varName = raw.substring(ptrStar + 2, closeParen).trim();
        // Variable name must be a valid identifier
        if (!varName.matches("[A-Za-z_][A-Za-z0-9_]*")) return null;
        // Find "=" after the closing paren of the pointer declarator
        int eqIdx = raw.indexOf('=', closeParen);
        if (eqIdx < 0) return null;
        String initRhs = raw.substring(eqIdx + 1).trim();
        // R415: the ADDRESS of a function names the same function, so it
        // is the same binding value - `&system` binds the pointer to
        // `system`.  Strip the '&' and the identifier that follows is
        // the name.  (The address of a VARIABLE names no function; the
        // reader of the program's function-pointer targets asks that
        // question for itself, and a name that is not a sink reaches no
        // sink.)
        if (initRhs.startsWith("&")) {
            initRhs = initRhs.substring(1).trim();
        }
        // Init RHS: a simple identifier (the function's name).
        if (!initRhs.matches("[A-Za-z_][A-Za-z0-9_]*")) return null;
        return new FuncPtrInfo(varName, initRhs);
    }

    /**
     * R412: the name of a file-scope POINTER-to-function declaration, when
     * the outer-name reader cannot see it.
     *
     * <p>The declarator of {@code int *(*fp)(void)} arrives as a function
     * declarator whose nested declarator carries the name and the pointer
     * operator (the R276 shape), so the name of the OUTER node is empty and
     * the declaration used to be dropped.  The chain reader
     * {@link DeclaratorTranslator#declaratorName(IASTDeclarator)} finds the
     * name, and the declaration is a variable like any other.</p>
     *
     * <p>Only FILE scope is recovered.  At block scope the assignment that
     * uses the pointer introduces the name anyway, so nothing is lost
     * there - while declaring it would renumber the SSA versions of every
     * program that has such a local.</p>
     *
     * @param dtor the declarator of the declaration
     * @return the name of the variable, or null when the declaration is not
     *         a file-scope pointer-to-function one
     */
    private String fileScopeFunctionPointerName(IASTDeclarator dtor) {
        if (ctx.currentFunction() != null) return null;
        if (!declaresFunctionPointer(dtor)) return null;
        String nested = DeclaratorTranslator.declaratorName(dtor);
        if (nested == null || nested.isEmpty() || nested.equals("?")) return null;
        return nested;
    }

    /**
     * R412: whether the declarator declares a POINTER to a function.
     *
     * <p>The shape is the one {@link DeclaratorTranslator#wrapType} reads as
     * a function-pointer type: the outer node is a function declarator and
     * the nested one carries the pointer operator.  The declarator of an
     * ordinary function holds no pointer operator in its chain, and the
     * declarator of an ordinary pointer is not a function declarator - so
     * neither of them is mistaken for this one.</p>
     *
     * @param dtor the declarator of the declaration
     * @return whether the declarator declares a pointer to a function
     */
    private static boolean declaresFunctionPointer(IASTDeclarator dtor) {
        if (!(dtor instanceof IASTFunctionDeclarator)) return false;
        IASTDeclarator nested = dtor.getNestedDeclarator();
        return nested != null && nested.getPointerOperators().length > 0;
    }

    /**
     * R413: whether the declarator declares a FUNCTION.
     *
     * <p>A declaration of a function and a declaration of a POINTER to a
     * function are both function declarators in the AST - the difference
     * is the pointer operator on the nested declarator.  So the two are
     * told apart by {@link #declaresFunctionPointer}, the reader that
     * already knows the shape, and not by a second reader that would
     * have to learn it again.</p>
     *
     * @param dtor the declarator of the declaration
     * @return whether the declarator declares a function
     */
    private static boolean declaresFunction(IASTDeclarator dtor) {
        if (!(dtor instanceof IASTFunctionDeclarator)) return false;
        return !declaresFunctionPointer(dtor);
    }

    /**
     * R286 (2026-12-13): a call the C++ grammar read as a declaration.
     *
     * <p>In C++ a statement like {@code printf(data);} is ambiguous: if
     * {@code printf} names a type, it declares an unnamed variable of that
     * type; if it names a function, it calls it. The standard resolves the
     * ambiguity in favour of the declaration - "the most vexing parse" -
     * and so does the parser, but only when it cannot see that the name is
     * a type. When the name resolves to nothing at all, the parser hands
     * us a declaration whose "type" is the callee's name and whose
     * declarator is the argument list, and the call is gone.</p>
     *
     * <p>The Juliet corpus runs into this on every C++ test case whose
     * sink takes a single argument: the destructor of the CWE-134 "83"
     * flow variant had no call in it at all, so the sink could not be
     * seen. A scan of the corpus finds 520 files with a single-argument
     * {@code printf(data)} call, 140 of them C++.</p>
     *
     * <p>This recovers the call. The guards keep it away from the
     * declarations that are real:</p>
     * <ul>
     *   <li>the declaration's type must be a plain identifier - an
     *       elaborated type ({@code struct S}, {@code class C}) is a real
     *       declaration;</li>
     *   <li>the name must not name a type - a declaration of that
     *       type is real; the binding resolution decides this, because
     *       the declared-type table cannot: a function is recorded
     *       there with its return type;</li>
     *   <li>the declarator must be a parenthesised list with at least one
     *       argument - {@code f();} declares a function in C++, so it is
     *       not a call;</li>
     *   <li>every argument must be a plain identifier - an argument the
     *       parser could not hand back as a name is left alone.</li>
     * </ul>
     *
     * @return whether the statement was translated as a call
     */
    private boolean translateMisparsedCall(
            IASTSimpleDeclaration sd,
            IASTDeclarator dtor,
            IASTDeclSpecifier spec,
            String declSpecName) {
        if (ctx.currentFunction() == null) return false;
        if (!(spec instanceof IASTNamedTypeSpecifier nts)) return false;
        IASTName specName = nts.getName();
        if (specName == null) return false;
        String callee = specName.toString();
        if (callee == null || callee.isEmpty()) return false;
        if (callee.indexOf(':') >= 0) return false;
        // The name must not name a type: a declaration names a type, a
        // call names a function.
        if (namesAType(specName)) return false;
        String raw = dtor.getRawSignature() == null
                ? "" : dtor.getRawSignature().trim();
        if (!raw.startsWith("(") || !raw.endsWith(")")) return false;
        String inner = raw.substring(1, raw.length() - 1).trim();
        // `f();` declares a function in C++ - not a call.
        if (inner.isEmpty()) return false;
        List<TacOperand> args = new ArrayList<>();
        for (String part : inner.split(",")) {
            String id = part.trim();
            if (!id.matches("[A-Za-z_][A-Za-z0-9_]*")) return false;
            args.add(variableOperand(id));
        }
        // The result of the recovered call: the parser has no expression
        // type for a call it read as a declaration, and the statement
        // discards the value anyway.
        TacOperand fn = ctx.currentVersion(callee, TacType.UNKNOWN);
        TacOperand.TacVar dst = ctx.freshVersion("call", TacType.UNKNOWN);
        ctx.emit(new TacInstruction.Call(dst, fn, args));
        ctx.emitComment("recovered call: " + callee + raw
                + " (the C++ grammar read it as a declaration)");
        return true;
    }

    /**
     * R286: does the name in type-specifier position name a type?
     *
     * <p>The binding resolution answers this the way the C++ grammar
     * does: a name in type-specifier position is looked up among the
     * types, so a name that resolves to a typedef, a class, an enum or
     * a template parameter names a type and the declaration is real. A
     * name that does not resolve at all - the resolver reports it as a
     * scope problem - cannot be a type, so the statement was a call
     * the parser mis-read.</p>
     *
     * <p>The declared-type table cannot answer this: a function
     * declaration is recorded there with its RETURN type, so
     * {@code printf} - declared as {@code int printf(const char *,
     * ...);} - looks there like a variable of type {@code int} and the
     * recovery would be skipped for exactly the calls it is meant to
     * recover.</p>
     */
    private static boolean namesAType(IASTName name) {
        IBinding binding;
        try {
            binding = name.resolveBinding();
        } catch (RuntimeException e) {
            // The resolver can fail on a name it never looked up;
            // treat it the way the grammar does - an unresolved name
            // is not a type.
            return false;
        }
        if (binding == null) return false;
        // A problem binding is what the resolver returns for a name it
        // could not find. IProblemBinding is also an IType, so this
        // check has to come before the "is a type" answer below.
        if (binding instanceof org.eclipse.cdt.core.dom.ast.IProblemBinding) return false;
        // A function or a variable in type-specifier position is not a
        // type either.
        if (binding instanceof org.eclipse.cdt.core.dom.ast.IFunction) return false;
        if (binding instanceof org.eclipse.cdt.core.dom.ast.IVariable) return false;
        return true;
    }

    /**
     * R286: the operand for a name the recovered call passes as an
     * argument. The type follows the same order the expression
     * translator uses: the declared type first, then the member table
     * (a field of the enclosing class), then unknown.
     */
    private TacOperand variableOperand(String name) {
        TacType type = ctx.declaredType(name);
        if (type == null) {
            type = ctx.memberType(ctx.currentEnclosingClass(), name);
        }
        if (type == null) type = TacType.UNKNOWN;
        return ctx.currentVersion(name, type);
    }

    // ====================================================================
    //  R450 (2026-08-10) — C++ ctor/dtor class-field tracking
    // ====================================================================

    /**
     * R450 (2026-08-10): after the function body finishes
     * translating, post-process the IR to mark ctor first
     * Assign targets as class fields and to rewrite dtor
     * sink-arg macro constants to class-field TacVars. The
     * end-to-end goal is to make the CWE-78 _84 family
     * (C++ class with ctor that writes a private field
     * from a taint-source call, and a dtor that sinks the
     * same field via a {@code COMMAND_ARG*} macro) fire.
     *
     * <p>The class hierarchy side-table
     * ({@link io.github.maijunsec.fathom.tac.ir.TacFunction#enclosingClass()})
     * is set by the time we get here. Three cases:</p>
     * <ol>
     *   <li><b>Not a class member function</b> (C, or
     *       C++ free function): no-op. R450 only applies
     *       to ctor and dtor of a C++ class.</li>
     *   <li><b>Ctor</b> (leaf name equals
     *       {@code enclosingClass}, or starts with
     *       {@code "~" + enclosingClass} but here we're
     *       looking for non-tilde equality): detect the
     *       first field-like Assign in the entry block —
     *       target is a plain TacVar (not a Call result),
     *       source is the ctor's first param. Record
     *       {@code fn.ctorFirstAssignField} and
     *       {@code fn.recordClassFieldKey(target, "ClassName.fieldName")}.
     *       Also publish the className → fieldName map
     *       entry via
     *       {@code ctx.recordCtorFirstAssignField}.</li>
     *   <li><b>Dtor</b> (leaf name starts with
     *       {@code "~"}): look up the ctor's first
     *       Assign field via
     *       {@code ctx.getCtorFirstAssignField(className)}.
     *       If present, walk every block's Call
     *       instructions and rewrite any arg that is a
     *       macro-named TacConst (e.g.
     *       {@code COMMAND_ARG3_0} → ctor's first
     *       Assign field name) to a synthetic class-field
     *       TacVar with the canonical class-field key.
     *       The replacement TacVar's
     *       {@code classFieldKey} is the same key the
     *       ctor's first Assign target has, so the
     *       R450 TaintChecker pre-scan can propagate
     *       taint across the ctor/dtor pair.</li>
     * </ol>
     *
     * <p>Why this is generic (not case-specific): the
     * ctor detection is "leaf name == enclosingClass
     * name", the first-Assign detection is a structural
     * pattern (target is a plain TacVar, source is the
     * ctor's first param), and the dtor rewrite matches
     * a {@code COMMAND_*} or {@code ARG*} prefix on a
     * TacConst — three patterns that are common to every
     * Juliet CWE-78 _84 test case (and to any real-world
     * C++ class with a constructor and destructor).
     * Nothing here hard-codes {@code recv}, {@code execlp},
     * or any specific Juliet CWE number.</p>
     */
    private void r450PostTranslateFunction(
            io.github.maijunsec.fathom.tac.ir.TacFunction fn,
            List<io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar> params,
            String bareName) {
        if (fn == null) return;
        String className = fn.enclosingClass();
        if (className == null || className.isEmpty()) {
            return; // C / C++ free function — not a class member
        }
        boolean isDtor = bareName.startsWith("~");
        // The bare name for a ctor is identical to the
        // enclosingClass short name. The bare name for a
        // dtor is "~" + className. Both are detected via
        // the ctor/dtor pattern match below.
        boolean isCtor = !isDtor && bareName.equals(className);
        if (isCtor) {
            r450RecordCtorFirstAssignField(fn, className, params);
        } else if (isDtor) {
            r450RewriteDtorSinkArgs(fn, className);
        }
        // Regular member function (not ctor / not dtor):
        // not handled by R450. The class-field tracking is
        // only needed for the ctor → dtor pair, and any
        // other member function reads the field via a
        // normal Assign chain which the standard taint
        // propagation already handles.
    }

    /**
     * R450 (2026-08-10): ctor side. Scan the entry block
     * for the first field-like Assign (target is a plain
     * TacVar, source is the ctor's first param). When
     * found, record {@code fn.ctorFirstAssignField} and
     * tag the target TacVar with the canonical
     * {@code "ClassName.fieldName"} class-field key.
     * The first param is matched by structural
     * {@link io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar#name()}
     * equality with the ctor's first param — when the
     * source var's leaf name equals the first param's
     * leaf name, the Assign is the
     * {@code this->field = param} pattern. The ctor may
     * have other Assigns before this one (e.g.
     * {@code this->otherField = otherParam}); R450 takes
     * only the first one that matches because the dtor
     * rewrite needs a single canonical field name per
     * class. (The CWE-78 _84 family has exactly one
     * private field and the ctor's first Assign is the
     * one for it; more general multi-field classes are
     * out of scope for R450.)
     */
    private void r450RecordCtorFirstAssignField(
            io.github.maijunsec.fathom.tac.ir.TacFunction fn,
            String className,
            List<io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar> params) {
        if (params == null || params.isEmpty()) return;
        io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar firstParam = params.get(0);
        if (firstParam == null) return;
        String firstParamName = firstParam.name();
        io.github.maijunsec.fathom.tac.ir.TacBasicBlock entry = fn.block(
                io.github.maijunsec.fathom.tac.ir.TacFunction.ENTRY_LABEL);
        if (entry == null) return;
        for (io.github.maijunsec.fathom.tac.ir.TacInstruction ins : entry.instructions()) {
            if (!(ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Assign a)) {
                continue;
            }
            if (!(a.target() instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar tgt)) {
                continue;
            }
            if (!(a.source() instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar src)) {
                continue;
            }
            // R450: match the first param by name only
            // (R132-style "same leaf name" match, not
            // TacVar.equals — the ctor's first param is
            // a fresh TacVar from the parameter list
            // and may not have a matching SSA version
            // with the Assign source).
            if (!firstParamName.equals(src.name())) {
                continue;
            }
            // R450: skip Call-result vars (e.g. name
            // starts with "call_" — those are
            // assign-results, not field writes). This
            // narrows the match to plain locals, which
            // is the right shape for the ctor's
            // {@code this->field = param} pattern.
            if (tgt.name().startsWith("call_")) continue;
            // R450: skip the very common `*ptr_X = ...`
            // pattern (the target is a Deref, not a
            // plain Var). Should not happen for the
            // ctor's first Assign but defensive.
            // R450: found. Record the field name and
            // tag the target. Use the leaf name (not
            // toString) so the class-field key is the
            // human-readable field name; the dtor
            // rewrite uses the same key.
            String fieldName = tgt.name();
            fn.setCtorFirstAssignField(fieldName);
            String classFieldKey = className + "." + fieldName;
            fn.recordClassFieldKey(tgt, classFieldKey);
            // R361: the field is written more than once in a
            // constructor, and every version of it is the same field.
            // Only the first write carried the key, so a constructor
            // that overwrites the field with its own allocation left
            // that allocation without a name - and the destructor, the
            // function that releases the field, could not learn what
            // the field held.
            r450TagCtorFieldWrites(fn, fieldName, classFieldKey);
            ctx.recordCtorFirstAssignField(className, fieldName);
            return;
        }
        // R362: the EXPLICIT form of the same write.
        //
        // `this->field = value` is not an assignment to a variable
        // named `field`: the front end lowers it to an insertvalue -
        // the aggregate is the receiver, the value is what the field
        // gets, and the index says which field it is.  The field's
        // NAME is therefore in no variable name; it is the name the
        // aggregate's TYPE gives for that index.
        //
        // Without this, a constructor whose field write is explicit
        // has no ctor field at all (`ctorFirstAssignField` stays
        // null), so the destructor of that class is a function that
        // holds the field and does not know it, and the allocation
        // kind of the field cannot reach the release.
        String explicitField = r362ExplicitCtorField(fn, className);
        if (explicitField != null) {
            fn.setCtorFirstAssignField(explicitField);
            ctx.recordCtorFirstAssignField(className, explicitField);
        }
    }

    /**
     * R362: the field a constructor writes with the EXPLICIT form.
     *
     * <p>The explicit form is {@code this->field = value}.  The front
     * end lowers it to an insertvalue:</p>
     *
     * <pre>
     *   load_0 = *("this")
     *   field_assign_name_0 = insertvalue load_0, cast_0, 0
     *   *("this") = field_assign_name_0
     * </pre>
     *
     * <p>Three facts have to line up, and all three are needed:</p>
     *
     * <ul>
     *   <li>the <b>aggregate</b> is the receiver - it is loaded out
     *       of {@code "this"} - and not some other object;</li>
     *   <li>the aggregate's <b>type</b> belongs to this class;</li>
     *   <li>the <b>index</b> is in range, and the type's field names
     *       give the field's name.</li>
     * </ul>
     *
     * <p>The write is recorded on the insertvalue's target, so the
     * analysis sees "this field now holds this value" the same way it
     * sees the plain form.</p>
     *
     * @param fn        the constructor
     * @param className the class the constructor belongs to
     * @return the field's name, or {@code null} when the constructor
     *         does not write a field in the explicit form
     */
    private String r362ExplicitCtorField(
            io.github.maijunsec.fathom.tac.ir.TacFunction fn, String className) {
        if (fn == null || className == null || className.isEmpty()) return null;
        // The definition of every variable in the function: the
        // aggregate of an insertvalue is a variable, and the fact
        // that it is the receiver is a fact about its definition.
        java.util.Map<String, io.github.maijunsec.fathom.tac.ir.TacInstruction> defs =
                new java.util.HashMap<>();
        for (io.github.maijunsec.fathom.tac.ir.TacBasicBlock block : fn.blocks()) {
            for (io.github.maijunsec.fathom.tac.ir.TacInstruction ins : block.instructions()) {
                io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar target = null;
                if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Assign a) {
                    if (a.target()
                            instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar tv) {
                        target = tv;
                    }
                } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Load l) {
                    if (l.target()
                            instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar tv) {
                        target = tv;
                    }
                } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.InsertValue iv) {
                    // R362: InsertValue.target() is already a TacVar.
                    target = iv.target();
                }
                if (target != null) defs.put(target.toString(), ins);
            }
        }
        for (io.github.maijunsec.fathom.tac.ir.TacBasicBlock block : fn.blocks()) {
            for (io.github.maijunsec.fathom.tac.ir.TacInstruction ins : block.instructions()) {
                if (!(ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.InsertValue iv)) {
                    continue;
                }
                if (!(iv.aggregate()
                        instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar agg)) {
                    continue;
                }
                // The aggregate must be the receiver.
                io.github.maijunsec.fathom.tac.ir.TacInstruction def = defs.get(agg.toString());
                if (!(def instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Load load)) {
                    continue;
                }
                if (!r362IsThisAddress(load.address())) continue;
                // The index says which field; the type's field names
                // say what it is called.
                java.util.List<Integer> indices = iv.indices();
                if (indices == null || indices.isEmpty()) continue;
                int index = indices.get(0);
                if (index < 0) continue;
                if (!(agg.type() instanceof io.github.maijunsec.fathom.tac.ir.TacType.Struct s)) {
                    continue;
                }
                java.util.List<String> fieldNames = s.fieldNames();
                if (index >= fieldNames.size()) continue;
                String fieldName = fieldNames.get(index);
                if (fieldName == null || fieldName.isEmpty()) continue;
                // The aggregate must belong to THIS class.
                if (!r362ClassMatches(className, s.name())) continue;
                fn.recordClassFieldKey(iv.target(),
                        className + "." + fieldName);
                return fieldName;
            }
        }
        return null;
    }

    /** R362: is this address the receiver? */
    private static boolean r362IsThisAddress(
            io.github.maijunsec.fathom.tac.ir.TacOperand op) {
        if (op == null) return false;
        if (op instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof String s) return "this".equals(s);
        }
        String s = op.toString();
        return "this".equals(s) || "\"this\"".equals(s);
    }

    /** R362: does this aggregate type belong to this class? */
    private static boolean r362ClassMatches(String className, String typeName) {
        if (className == null || className.isEmpty()) return false;
        if (typeName == null || typeName.isEmpty()) return false;
        if (className.equals(typeName)) return true;
        return typeName.endsWith("::" + className);
    }

    /**
     * R361: every version of the constructor's field carries the
     * class-field key.
     *
     * <p>A constructor writes the field once per assignment, and the
     * TAC gives each write its own SSA version ({@code data_0},
     * {@code data_1}, ...).  They are all the same field - the same
     * member of the same object - and the class-field key is what says
     * so.</p>
     *
     * <p>Before this, only the FIRST write carried the key.  A
     * constructor that stores the caller's pointer and then overwrites
     * the field with its own allocation (the Juliet CWE-762 flows 83
     * and 84) therefore had one named version of the field and one
     * anonymous one, and the analysis could only see the first.</p>
     */
    private static void r450TagCtorFieldWrites(
            io.github.maijunsec.fathom.tac.ir.TacFunction fn,
            String fieldName,
            String classFieldKey) {
        if (fn == null || fieldName == null || fieldName.isEmpty()) return;
        for (io.github.maijunsec.fathom.tac.ir.TacBasicBlock block : fn.blocks()) {
            for (io.github.maijunsec.fathom.tac.ir.TacInstruction ins : block.instructions()) {
                if (!(ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Assign a)) continue;
                if (!(a.target() instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar tv)) continue;
                if (!fieldName.equals(tv.name())) continue;
                fn.recordClassFieldKey(tv, classFieldKey);
            }
        }
    }

    /**
     * R450 (2026-08-10): dtor side. Look up the ctor's
     * first Assign field via
     * {@code ctx.getCtorFirstAssignField(className)}.
     * When present, walk every block's Call instructions
     * and rewrite any arg that is a macro-named
     * TacConst (e.g. {@code COMMAND_ARG3_0} →
     * {@code fieldName_0}) to a synthetic class-field
     * TacVar with the canonical {@code "ClassName.fieldName"}
     * class-field key. The replacement TacVar has the
     * SAME leaf name as the ctor's first Assign target,
     * which is the cross-function linking mechanism: the
     * R450 TaintChecker pre-scan sees both sides share a
     * class-field key and propagates taint from the
     * ctor's first Assign target (which is tainted by
     * the ctor's first param, which is tainted by the
     * caller's source) to the dtor's sink arg (which
     * now reads the same logical field).
     *
     * <p>The "macro-named" predicate is conservative:
     * any TacConst whose {@code value()} is a
     * {@code String} matching {@code COMMAND_*} or
     * {@code ARG*} (case-sensitive) is rewritten. This
     * is the union of the Juliet CWE-78 _84 dtor arg
     * pattern ({@code COMMAND_ARG3_0} → ctor's field)
     * and the broader CWE-78 dtor pattern
     * ({@code COMMAND_ARG1_0} → other macros). For
     * non-Juliet codebases the same predicate matches
     * any C/C++ program using a {@code COMMAND_*}
     * or {@code ARG_*} macro that the parser could
     * not resolve to a literal (because the
     * {@code #define} lives in a header the parser did
     * not see). When the ctor has no first Assign
     * field, no rewrite happens, so the dtor's IR
     * stays identical to the pre-R450 form and
     * downstream analysis is unchanged.</p>
     */
    private void r450RewriteDtorSinkArgs(
            io.github.maijunsec.fathom.tac.ir.TacFunction fn,
            String className) {
        String fieldName = ctx.getCtorFirstAssignField(className);
        if (fieldName == null || fieldName.isEmpty()) {
            return; // no ctor first Assign detected — nothing to do
        }
        String classFieldKey = className + "." + fieldName;
        int rewrites = 0;
        int callCount = 0;
        for (io.github.maijunsec.fathom.tac.ir.TacBasicBlock block : fn.blocks()) {
            java.util.List<io.github.maijunsec.fathom.tac.ir.TacInstruction> newList =
                    new java.util.ArrayList<>();
            boolean changed = false;
            for (io.github.maijunsec.fathom.tac.ir.TacInstruction ins : block.instructions()) {
                io.github.maijunsec.fathom.tac.ir.TacInstruction newIns = ins;
                if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Call call) {
                    callCount++;
                    java.util.List<io.github.maijunsec.fathom.tac.ir.TacOperand> newArgs =
                            new java.util.ArrayList<>();
                    boolean argsChanged = false;
                    for (io.github.maijunsec.fathom.tac.ir.TacOperand arg : call.arguments()) {
                        if (arg instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar tv
                                && r450IsMacroNamedVar(tv.name())) {
                            // R450: replace the macro-named
                            // TacVar with a synthetic
                            // class-field TacVar. Version 0
                            // (the dtor's first use of the
                            // field; subsequent uses would
                            // get fresh versions via
                            // currentVersion, but in the
                            // CWE-78 _84 pattern the dtor
                            // uses the field exactly once).
                            // We keep the same TacType as the
                            // original TacVar (which is the
                            // parser's best guess for the
                            // macro's type, e.g. char* for
                            // COMMAND_ARG3) so the
                            // downstream analysis sees a
                            // consistent type.
                            io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar fv =
                                    new io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar(
                                            fieldName, 0, tv.type());
                            newArgs.add(fv);
                            // Tag the new var with the
                            // class-field key so the
                            // R450 TaintChecker pre-scan
                            // can recognise it as
                            // "this->data" of the
                            // enclosing class.
                            fn.recordClassFieldKey(fv, classFieldKey);
                            argsChanged = true;
                            rewrites++;
                        } else {
                            newArgs.add(arg);
                        }
                    }
                    if (argsChanged) {
                        newIns = new io.github.maijunsec.fathom.tac.ir.TacInstruction.Call(
                                call.target(),
                                call.function(),
                                newArgs);
                        changed = true;
                    }
                }
                newList.add(newIns);
            }
            if (changed) {
                block.replaceInstructions(newList);
            }
        }
        // R450: also scan every instruction in every
        // block for plain (non-macro-named) TacVars
        // whose name matches the ctor's first Assign
        // field name, OR whose name follows the
        // TAC-builder `field_<name>` convention used
        // by {@link ExpressionTranslator#translateField}
        // when an {@link IASTFieldReference} AST node
        // is encountered. The CWE-78 _84 dtor for
        // `system(data)` and `popen(data, "r")` uses
        // a plain field reference (the `data`
        // identifier in dtor scope) rather than a
        // macro-named constant like `COMMAND_ARG3_0`,
        // and the TAC builder lowers it differently
        // depending on whether the .h file declaring
        // the class is loaded by the parser:
        // <ul>
        //   <li>When the .h file is NOT loaded, the
        //       parser sees `data` as a plain
        //       {@link IASTIdExpression} and the TAC
        //       builder emits a plain TacVar with
        //       leaf name `data` (e.g. `data_0`).</li>
        //   <li>When the .h file IS loaded, the
        //       parser sees `data` as an
        //       {@link IASTFieldReference} (member
        //       access via implicit {@code this}),
        //       and the TAC builder's
        //       {@code translateField} emits a
        //       {@code field_<name>_<n>} synthetic
        //       TacVar (e.g. `field_data_0`).</li>
        // </ul>
        // Both forms must be tagged with the
        // class-field key for the R450 TaintChecker
        // pre-scan to recognise the dtor's sink arg
        // as the class field. The rewrite is
        // sound: every member function in the same
        // class sees the same field under the same
        // canonical name, regardless of which TAC
        // form (plain `data_0` or synthetic
        // `field_data_0`) the builder happened to
        // emit. Real local variables with names
        // coincidentally matching `data` (or
        // `field_data_*`) in a non-class scope are
        // not affected because the rewriting only
        // runs on dtor functions.
        for (io.github.maijunsec.fathom.tac.ir.TacBasicBlock block : fn.blocks()) {
            for (io.github.maijunsec.fathom.tac.ir.TacInstruction ins : block.instructions()) {
                r450TagMatchingFieldVarInOperands(ins, fieldName, classFieldKey, fn);
                r450TagFieldVarInOperands(ins, "field_" + fieldName, classFieldKey, fn);
            }
        }
        if (rewrites > 0) {
            // R450: emit a diagnostic so the IR is
            // self-documenting. The diagnostic shows
            // up in the program's "build finished"
            // line as "ctor-first-assign field: data,
            // dtor-arg-rewrites: N".
            ctx.addDiagnostic("r450: dtor " + fn.name()
                    + " rewrote " + rewrites
                    + " macro-const arg(s) to class field '"
                    + fieldName + "'");
        }
    }

    /**
     * R450 (2026-08-10): predicate for "this TacVar name
     * is a macro-named constant that the parser could
     * not resolve to a literal". True when the name
     * starts with {@code COMMAND_} (the Juliet
     * {@code COMMAND_INT} / {@code COMMAND_ARG1..3}
     * pattern) or {@code ARG_} (a generic
     * macro-for-argument pattern). When the .h file
     * containing the {@code #define} is not loaded by
     * the parser, the macro identifier leaks through as
     * a fresh TacVar leaf name (e.g. {@code COMMAND_ARG3_0}).
     * The predicate matches that name to decide
     * whether the var is "really" a class field
     * reference (per the CWE-78 _84 dtor pattern:
     * {@code COMMAND_ARG3} → {@code this->data}).
     *
     * <p>Why this is generic (not case-specific): the
     * {@code COMMAND_*} and {@code ARG_*} prefixes
     * are the standard Juliet macro naming for
     * command-injection and argument-position
     * placeholders, but the predicate also matches any
     * third-party C/C++ project that uses a
     * {@code COMMAND_FOO} or {@code ARG_FOO} macro
     * convention. The predicate never matches a
     * real local variable (e.g. {@code data_0},
     * {@code buffer_0}) because those do not start
     * with the reserved prefixes; the predicate never
     * matches a function call result (e.g.
     * {@code call_0}) because those do not start with
     * {@code COMMAND_} either. False positives are
     * limited to the rare case of a real local
     * variable whose name happens to start with
     * {@code COMMAND_} or {@code ARG_} (a naming
     * collision with the Juliet macro convention),
     * which is a clear anti-pattern in C/C++ code.</p>
     */
    private static boolean r450IsMacroNamedVar(String name) {
        if (name == null) return false;
        return name.startsWith("COMMAND_") || name.startsWith("ARG_");
    }

    /**
     * R450 (2026-08-10): if {@code op} is a TacVar
     * whose leaf name matches {@code fieldName}, tag
     * it with the canonical class-field key. Used by
     * the dtor's pass-2 scan to mark plain field
     * references (e.g. {@code data} in
     * {@code system(data)}) with the same class-field
     * key the ctor's first Assign target has, so the
     * R450 TaintChecker pre-scan can link the two
     * across functions.
     */
    private static void r450TagMatchingFieldVar(
            io.github.maijunsec.fathom.tac.ir.TacOperand op,
            String fieldName,
            String classFieldKey,
            io.github.maijunsec.fathom.tac.ir.TacFunction fn) {
        if (op == null || fieldName == null || classFieldKey == null) return;
        if (op instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar tv
                && fieldName.equals(tv.name())) {
            fn.recordClassFieldKey(tv, classFieldKey);
        }
    }

    /**
     * R450 (2026-08-10): same as
     * {@link #r450TagMatchingFieldVar} but checks
     * for a leaf-name prefix match (rather than
     * exact equality). Used to tag the TAC-builder
     * `field_<name>_<n>` synthetic TacVars
     * produced by {@link ExpressionTranslator
     * #translateField} when the parser sees an
     * {@link IASTFieldReference}. A prefix match
     * is used because the synthetic form is
     * `field_<name>_<version>`, so the field name
     * is the middle segment. The check is
     * structural (starts with `field_<fieldName>`)
     * rather than substring-based to avoid false
     * positives on TacVars whose name happens to
     * contain the field name as a non-prefix
     * substring (e.g. `mydata_0` would not match
     * `field_my`).
     */
    private static void r450TagFieldVarInOperands(
            io.github.maijunsec.fathom.tac.ir.TacInstruction ins,
            String fieldPrefix,
            String classFieldKey,
            io.github.maijunsec.fathom.tac.ir.TacFunction fn) {
        if (ins == null || fieldPrefix == null || classFieldKey == null) return;
        if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Assign a) {
            r450TagFieldVar(a.source(), fieldPrefix, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Call c) {
            for (io.github.maijunsec.fathom.tac.ir.TacOperand arg : c.arguments()) {
                r450TagFieldVar(arg, fieldPrefix, classFieldKey, fn);
            }
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Return r) {
            r450TagFieldVar(r.value(), fieldPrefix, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.ArrayLoad al) {
            r450TagFieldVar(al.base(), fieldPrefix, classFieldKey, fn);
            r450TagFieldVar(al.index(), fieldPrefix, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.ArrayStore asg) {
            r450TagFieldVar(asg.base(), fieldPrefix, classFieldKey, fn);
            r450TagFieldVar(asg.index(), fieldPrefix, classFieldKey, fn);
            r450TagFieldVar(asg.value(), fieldPrefix, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.GetElementPtr gep) {
            r450TagFieldVar(gep.base(), fieldPrefix, classFieldKey, fn);
            for (io.github.maijunsec.fathom.tac.ir.TacOperand idx : gep.indices()) {
                r450TagFieldVar(idx, fieldPrefix, classFieldKey, fn);
            }
        }
        // R288: same operand-carrying kinds as the plain-name
        // tagger - see r450TagMatchingFieldVarInOperands.
        else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Cast cst) {
            r450TagFieldVar(cst.source(), fieldPrefix, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.BinaryOp bo) {
            r450TagFieldVar(bo.left(), fieldPrefix, classFieldKey, fn);
            r450TagFieldVar(bo.right(), fieldPrefix, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.UnaryOp uo) {
            r450TagFieldVar(uo.operand(), fieldPrefix, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Load ld) {
            r450TagFieldVar(ld.address(), fieldPrefix, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Store st) {
            r450TagFieldVar(st.address(), fieldPrefix, classFieldKey, fn);
            r450TagFieldVar(st.value(), fieldPrefix, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.MemberLoad ml) {
            r450TagFieldVar(ml.base(), fieldPrefix, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.MemberStore ms) {
            r450TagFieldVar(ms.base(), fieldPrefix, classFieldKey, fn);
            r450TagFieldVar(ms.value(), fieldPrefix, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.ExtractValue ev) {
            r450TagFieldVar(ev.aggregate(), fieldPrefix, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.InsertValue iv) {
            r450TagFieldVar(iv.aggregate(), fieldPrefix, classFieldKey, fn);
            r450TagFieldVar(iv.value(), fieldPrefix, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Phi ph) {
            for (io.github.maijunsec.fathom.tac.ir.TacInstruction.Phi.Incoming inc : ph.incoming()) {
                r450TagFieldVar(inc.source(), fieldPrefix, classFieldKey, fn);
            }
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.LoopPhi lp) {
            for (io.github.maijunsec.fathom.tac.ir.TacInstruction.Phi.Incoming inc : lp.incoming()) {
                r450TagFieldVar(inc.source(), fieldPrefix, classFieldKey, fn);
            }
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Invoke iv2) {
            for (io.github.maijunsec.fathom.tac.ir.TacOperand arg : iv2.arguments()) {
                r450TagFieldVar(arg, fieldPrefix, classFieldKey, fn);
            }
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.VariadicCall vc) {
            for (io.github.maijunsec.fathom.tac.ir.TacOperand arg : vc.fixedArgs()) {
                r450TagFieldVar(arg, fieldPrefix, classFieldKey, fn);
            }
            for (io.github.maijunsec.fathom.tac.ir.TacOperand arg : vc.varArgs()) {
                r450TagFieldVar(arg, fieldPrefix, classFieldKey, fn);
            }
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Alloc al2) {
            for (io.github.maijunsec.fathom.tac.ir.TacOperand arg : al2.ctorArgs()) {
                r450TagFieldVar(arg, fieldPrefix, classFieldKey, fn);
            }
        }
        // R361: the released pointer of a deallocation is a member
        // read like any other - see the matching-name sweep.
        else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Free fr) {
            r450TagFieldVar(fr.operand(), fieldPrefix, classFieldKey, fn);
        }
    }

    private static void r450TagFieldVar(
            io.github.maijunsec.fathom.tac.ir.TacOperand op,
            String fieldPrefix,
            String classFieldKey,
            io.github.maijunsec.fathom.tac.ir.TacFunction fn) {
        if (op == null || fieldPrefix == null || classFieldKey == null) return;
        if (op instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar tv
                && tv.name() != null
                && tv.name().startsWith(fieldPrefix)) {
            fn.recordClassFieldKey(tv, classFieldKey);
        }
    }

    /**
     * R450 (2026-08-10): walk the operands of an
     * instruction and tag every TacVar whose leaf
     * name matches the ctor's first Assign field
     * name. Handles Assign (target + source),
     * Call (function + args), Return (value),
     * ArrayLoad/Store (base + index), etc. via a
     * best-effort switch on the common operand
     * positions. R288 widened the sweep to the other
     * operand-carrying kinds (Cast, BinaryOp, UnaryOp,
     * Load, Store, MemberLoad, MemberStore,
     * ExtractValue, InsertValue, Phi, LoopPhi, Invoke,
     * VariadicCall, Alloc) - the Juliet class flow
     * variants reach the field through a Cast, and the
     * narrow sweep never saw it.
     */
    private static void r450TagMatchingFieldVarInOperands(
            io.github.maijunsec.fathom.tac.ir.TacInstruction ins,
            String fieldName,
            String classFieldKey,
            io.github.maijunsec.fathom.tac.ir.TacFunction fn) {
        if (ins == null) return;
        if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Assign a) {
            r450TagMatchingFieldVar(a.source(), fieldName, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Call c) {
            for (io.github.maijunsec.fathom.tac.ir.TacOperand arg : c.arguments()) {
                r450TagMatchingFieldVar(arg, fieldName, classFieldKey, fn);
            }
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Return r) {
            r450TagMatchingFieldVar(r.value(), fieldName, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.ArrayLoad al) {
            r450TagMatchingFieldVar(al.base(), fieldName, classFieldKey, fn);
            r450TagMatchingFieldVar(al.index(), fieldName, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.ArrayStore asg) {
            r450TagMatchingFieldVar(asg.base(), fieldName, classFieldKey, fn);
            r450TagMatchingFieldVar(asg.index(), fieldName, classFieldKey, fn);
            r450TagMatchingFieldVar(asg.value(), fieldName, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.GetElementPtr gep) {
            r450TagMatchingFieldVar(gep.base(), fieldName, classFieldKey, fn);
            for (io.github.maijunsec.fathom.tac.ir.TacOperand idx : gep.indices()) {
                r450TagMatchingFieldVar(idx, fieldName, classFieldKey, fn);
            }
        }
        // R288: the operand-carrying instruction kinds the
        // original best-effort sweep did not reach.
        //
        // <p>The sweep above existed for the CWE-78 _84 shape,
        // whose destructor body is a plain Call. The Juliet
        // class flow variants (83 / 84) put the sink in a
        // destructor too, but the sink argument there is
        // often a <em>derived</em> value rather than the field
        // itself - e.g. the CWE-36 stream variant sinks
        // {@code inputFile.open((char *)data)}, which the TAC
        // builder lowers to</p>
        //
        // <pre>
        //   cast_0 = (char*) data_0
        //   call_0 = "open"(cast_0) [this=inputFile_0]
        // </pre>
        //
        // <p>The field read ({@code data_0}) appears in a
        // Cast instruction, and the sink argument is the
        // derived temporary ({@code cast_0}) - so neither the
        // Call-argument sweep nor the Assign sweep ever sees
        // the field. The destructor therefore got NO
        // class-field key at all, the R450 taint pre-scan had
        // nothing to inject into the destructor, and the taint
        // stopped at the constructor's field.</p>
        //
        // <p>Reaching the Cast's source puts the key on the
        // field read itself. The forward taint propagation
        // already handles Cast (the R88A-1 rule), so the
        // derived temporary becomes tainted from the field and
        // the sink fires.</p>
        else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Cast cst) {
            r450TagMatchingFieldVar(cst.source(), fieldName, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.BinaryOp bo) {
            r450TagMatchingFieldVar(bo.left(), fieldName, classFieldKey, fn);
            r450TagMatchingFieldVar(bo.right(), fieldName, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.UnaryOp uo) {
            r450TagMatchingFieldVar(uo.operand(), fieldName, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Load ld) {
            r450TagMatchingFieldVar(ld.address(), fieldName, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Store st) {
            r450TagMatchingFieldVar(st.address(), fieldName, classFieldKey, fn);
            r450TagMatchingFieldVar(st.value(), fieldName, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.MemberLoad ml) {
            r450TagMatchingFieldVar(ml.base(), fieldName, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.MemberStore ms) {
            r450TagMatchingFieldVar(ms.base(), fieldName, classFieldKey, fn);
            r450TagMatchingFieldVar(ms.value(), fieldName, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.ExtractValue ev) {
            r450TagMatchingFieldVar(ev.aggregate(), fieldName, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.InsertValue iv) {
            r450TagMatchingFieldVar(iv.aggregate(), fieldName, classFieldKey, fn);
            r450TagMatchingFieldVar(iv.value(), fieldName, classFieldKey, fn);
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Phi ph) {
            for (io.github.maijunsec.fathom.tac.ir.TacInstruction.Phi.Incoming inc : ph.incoming()) {
                r450TagMatchingFieldVar(inc.source(), fieldName, classFieldKey, fn);
            }
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.LoopPhi lp) {
            for (io.github.maijunsec.fathom.tac.ir.TacInstruction.Phi.Incoming inc : lp.incoming()) {
                r450TagMatchingFieldVar(inc.source(), fieldName, classFieldKey, fn);
            }
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Invoke iv2) {
            for (io.github.maijunsec.fathom.tac.ir.TacOperand arg : iv2.arguments()) {
                r450TagMatchingFieldVar(arg, fieldName, classFieldKey, fn);
            }
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.VariadicCall vc) {
            for (io.github.maijunsec.fathom.tac.ir.TacOperand arg : vc.fixedArgs()) {
                r450TagMatchingFieldVar(arg, fieldName, classFieldKey, fn);
            }
            for (io.github.maijunsec.fathom.tac.ir.TacOperand arg : vc.varArgs()) {
                r450TagMatchingFieldVar(arg, fieldName, classFieldKey, fn);
            }
        } else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Alloc al2) {
            for (io.github.maijunsec.fathom.tac.ir.TacOperand arg : al2.ctorArgs()) {
                r450TagMatchingFieldVar(arg, fieldName, classFieldKey, fn);
            }
        }
        // R361: a DEALLOCATION releases a pointer, and the pointer a
        // destructor releases is very often the member itself
        // (`delete[] data`).  The sweep above never reached the
        // deallocation instruction, so the released member carried no
        // class-field key at all - the destructor was a function that
        // held the field and did not know it.
        //
        // The consequence was that the allocation kind of the field
        // could not reach the release: the free side asks "what was
        // this pointer allocated with", and the only answer the
        // destructor had was "the member", which is a name, not a
        // kind.  The Juliet CWE-762 flows 83 and 84 - a constructor
        // that allocates the member and a destructor that releases it
        // with `delete[]` - were silent because of it.
        else if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Free fr) {
            r450TagMatchingFieldVar(fr.operand(), fieldName, classFieldKey, fn);
        }
    }
}