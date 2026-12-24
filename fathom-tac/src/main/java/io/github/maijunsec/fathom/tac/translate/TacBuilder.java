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

import org.eclipse.cdt.core.dom.ast.IASTComment;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.tac.ir.TargetConfig;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TypeMapper;

/**
 * Facade that wires all the per-family translators together and exposes
 * the single public entry point: {@link #build(IASTTranslationUnit)}.
 *
 * <p>The class itself is stateless; every translation run gets its own
 * fresh {@link TacBuilderContext}. Internally it constructs:</p>
 * <ol>
 *   <li>a {@link TacBuilderContext} — shared mutable state;</li>
 *   <li>an {@link ExpressionTranslator};</li>
 *   <li>a {@link DeclarationTranslator};</li>
 *   <li>a {@link StatementTranslator};</li>
 *   <li>support translators for decl-specs, declarators and initializers.</li>
 * </ol>
 *
 * <p>Only top-level declarations are visited; preprocessor statements and
 * comments are recorded as diagnostics on the program.</p>
 *
 * <p>After every function is built, {@link Mem2Reg} runs to promote
 * trivial {@code alloca + load + store} patterns — see
 * {@code docs/IR-DESIGN.md §6}.</p>
 */
public final class TacBuilder {

    private TacBuilderConfig config = TacBuilderConfig.DEFAULT;
    /** R88A-1: thread-local flag so {@link MacroAugmentedParser}
     *  can mark the next {@code build(tu)} to use
     *  {@link TacBuilderConfig.Builder#preserveMemberCallName}.
     *  Cleared after every {@code build} call to avoid leaking
     *  across runs. */
    private static final ThreadLocal<Boolean> PRESERVE_MEMBER_CALL = new ThreadLocal<>();

    /** Default constructor (uses {@link TacBuilderConfig#DEFAULT}). */
    public TacBuilder() {}

    /** R88A-1: request that the next {@code build(tu)} lower
     *  C++ member calls with the method name as the IR callee.
     *  Subsequent {@code build(tu)} calls in the same thread
     *  without re-setting the flag revert to the default
     *  (R86 behaviour). */
    public static void setPreserveMemberCallNameForTU(
            org.eclipse.cdt.core.dom.ast.IASTTranslationUnit tu) {
        PRESERVE_MEMBER_CALL.set(Boolean.TRUE);
    }

    /** R88A-1: package-internal accessor used by
     *  {@link ExpressionTranslator#translateCall} to read the
     *  current thread's flag. Returns {@code true} when the
     *  caller has asked the next {@code build(tu)} to preserve
     *  C++ member-call method names. The flag is cleared by
     *  {@link #build(IASTTranslationUnit)} at the very end of
     *  the build (after every translator has walked the AST),
     *  so subsequent build() calls in the same thread see
     *  {@code false} (R86 default). The deferred clear is
     *  required because {@code ExpressionTranslator.translateCall}
     *  is invoked many times during the build and must see the
     *  flag set for every member-call visit — clearing too
     *  early would silently disable the R88A-1 path on the
     *  later calls of the same build. */
    public static boolean preserveMemberCallNameForTU() {
        return Boolean.TRUE.equals(PRESERVE_MEMBER_CALL.get());
    }

    /** Set the whole configuration. */
    public TacBuilder withConfig(TacBuilderConfig config) {
        this.config = config;
        return this;
    }

    /** Convenience: set just the target config. */
    public TacBuilder withTarget(TargetConfig target) {
        this.config = this.config.toBuilder().target(target).build();
        return this;
    }

    /** Read the current config. */
    public TacBuilderConfig config() { return config; }

    /** Build a {@link TacProgram} from a parsed CDT translation unit. */
    public TacProgram build(IASTTranslationUnit tu) {
        if (tu == null) {
            throw new IllegalArgumentException("translation unit is null");
        }
        // R88A-1: honour the preserveMemberCallName flag the
        // MacroAugmentedParser parked on this thread. Promote
        // the config if the flag is on. The ThreadLocal is NOT
        // cleared here — {@link ExpressionTranslator#translateCall}
        // consults {@link #preserveMemberCallNameForTU()} while
        // walking the AST (well after this point), and clearing
        // too early would silently revert to R86 behaviour and
        // the CWE-23 ifstream/ofstream findings would never
        // fire. The clear is deferred to the very end of this
        // method (right before the return) so a subsequent
        // build(tu) in the same thread sees the R86 default.
        Boolean preserve = PRESERVE_MEMBER_CALL.get();
        if (Boolean.TRUE.equals(preserve)) {
            config = config.toBuilder().preserveMemberCallName(true).build();
        }
        TypeMapper typeMapper = new TypeMapper(config.target());
        // R607: harvest every struct / class member layout from the AST
        // BEFORE any type mapping happens. CDT's IType.getFields() comes
        // back empty under this project's index-less parse, so without
        // this the TAC type for every struct was `struct S{}` — no field
        // names (so every field aliased field 0) and a fixed size of 8
        // bytes (so sizeof(struct S) was wrong for most structs).
        typeMapper.harvestStructLayouts(tu);

        TacBuilderContext ctx = new TacBuilderContext(typeMapper);
        // R89: reset the per-build namespace stack so a stale
        // value from a prior build (e.g. a test that calls
        // build(tu) twice on the same TacBuilder instance)
        // cannot leak into the new TU's qualified names.
        // TacBuilderContext is fresh per build(), but the
        // namespace stack is still carried over if a build()
        // were ever nested. Reset here for safety.
        ctx.resetNamespaceStack();
        // R151: also reset the C++ class stack, mirroring
        // the R89 resetNamespaceStack call. Same rationale —
        // a stale class on the stack from a prior build()
        // would silently corrupt every subsequent member
        // function's {@link TacFunction#enclosingClass()}.
        ctx.resetClassStack();
        // R450: also reset the per-build ctor-first-assign
        // field map so a stale entry from a prior build()
        // does not let a dtor in a new TU pick up the wrong
        // field name (e.g. when two TUs both define
        // classes with the same short name).
        ctx.resetClassFieldAssignments();

        ExpressionTranslator exprT  = new ExpressionTranslator(ctx);
        DeclaratorTranslator  dtorT  = new DeclaratorTranslator(ctx);
        DeclSpecTranslator    dsT    = new DeclSpecTranslator(ctx);
        InitializerTranslator initT  = new InitializerTranslator(ctx, exprT);
        DeclarationTranslator  declT  = new DeclarationTranslator(
                ctx, null, exprT, initT, dtorT, dsT);
        StatementTranslator   stmtT  = new StatementTranslator(ctx, exprT, declT);
        declT.attach(stmtT);

        // v3 R3: walk the AST once to collect IASTProblem nodes
        // embedded by CDT (e.g. missing declarations, syntax
        // errors). Each problem is recorded against the
        // enclosing function (when we can find it) so downstream
        // consumers can surface per-function diagnostics
        // without crashing the whole build.
        collectParseProblems(tu, ctx);

        if (config.keepOriginalSource()) {
            for (IASTPreprocessorStatement pp : tu.getAllPreprocessorStatements()) {
                ctx.addDiagnostic("#" + pp.getRawSignature().replace("\n", "\\n"));
            }
            for (IASTComment c : tu.getComments()) {
                ctx.addDiagnostic("/* " + (c.isBlockComment() ? "" : "// ")
                        + c.getRawSignature() + " */");
            }
        }

        for (IASTDeclaration d : tu.getDeclarations()) {
            // v3 R3: catch per-declaration exceptions so one
            // bad declaration does not kill the rest of the TU.
            // The per-function try/catch in
            // DeclarationTranslator.translateFunction() already
            // handles the common case (function bodies); this
            // outer catch covers non-function declarations
            // (globals, classes, namespaces).
            try {
                declT.translate(d);
            } catch (Throwable t) {
                ctx.addProgramProblem(new TacProgram.FunctionProblem(
                        "<global>",
                        "TRANSLATION_ERROR",
                        t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName(),
                        d == null ? "<null>" : d.getClass().getSimpleName(),
                        safeLine(d),
                        safeColumn(d)));
            }
        }

        int promotedTotal = 0;
        for (TacFunction fn : ctx.program().functions()) {
            int promoted = Mem2Reg.run(fn);
            promotedTotal += promoted;
        }
        if (promotedTotal > 0) {
            ctx.addDiagnostic("mem2reg: promoted " + promotedTotal + " alloca(s)");
        }

        // R269: a branch on a file-scope constant has one unreachable
        // arm. Folding the condition into a literal is what lets every
        // downstream consumer agree on which arm never runs - the merge
        // block's Phi then keeps only the live arm's value.
        int foldedBranches = ConstantBranchFolder.fold(ctx.program());
        if (foldedBranches > 0) {
            ctx.addDiagnostic("constant branch: folded " + foldedBranches
                    + " branch(es) on a file-scope constant");
        }

        ctx.addDiagnostic("target: " + config.target());
        ctx.addDiagnostic("build finished: "
                + ctx.program().functions().size() + " fns, "
                + ctx.program().globals().size() + " globals, "
                + ctx.program().allFunctionProblems().size() + " fn with problems, "
                + ctx.program().programProblems().size() + " program problems");

        // R88A-1: clear the per-thread flag NOW, after every
        // translator (including ExpressionTranslator, which reads
        // it on every member-call visit) has finished. Leaving it
        // set across subsequent build() calls in the same thread
        // would silently turn on the C++ member-call resolution
        // for unrelated parses, breaking the R86 baseline for
        // any C test that happens to run later in the same JVM.
        PRESERVE_MEMBER_CALL.remove();

        return ctx.program();
    }

    /**
     * Walk the translation unit and collect every
     * {@link org.eclipse.cdt.core.dom.ast.IASTProblem} embedded
     * in the AST. Each problem is attributed to the closest
     * enclosing function definition (when one is in scope) so
     * downstream consumers can surface per-function diagnostics
     * without crashing the build.
     */
    private static void collectParseProblems(IASTTranslationUnit tu,
                                            TacBuilderContext ctx) {
        final String[] currentFn = {"<global>"};
        org.eclipse.cdt.core.dom.ast.ASTVisitor v =
                new org.eclipse.cdt.core.dom.ast.ASTVisitor() {
            {
                shouldVisitDeclarations = true;
                shouldVisitExpressions = true;
                shouldVisitStatements = true;
                shouldVisitProblems = true;
            }
            @Override
            public int visit(org.eclipse.cdt.core.dom.ast.IASTProblem p) {
                ctx.addFunctionProblem(new TacProgram.FunctionProblem(
                        currentFn[0],
                        "PARSE_PROBLEM",
                        p.getMessage() == null ? "<no message>" : p.getMessage(),
                        p.getClass().getSimpleName(),
                        safeLine(p),
                        safeColumn(p)));
                return PROCESS_CONTINUE;
            }
            @Override
            public int visit(org.eclipse.cdt.core.dom.ast.IASTDeclaration d) {
                // Track the enclosing function so visit(IASTProblem)
                // can attribute problems to the right bucket.
                if (d instanceof org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition fd) {
                    String name = fd.getDeclarator() == null
                            || fd.getDeclarator().getName() == null
                            ? "anon_fn"
                            : fd.getDeclarator().getName().getRawSignature();
                    String prev = currentFn[0];
                    currentFn[0] = name;
                    int rc = super.visit(d);
                    currentFn[0] = prev;
                    return rc;
                }
                return super.visit(d);
            }
        };
        tu.accept(v);
    }

    private static int safeLine(org.eclipse.cdt.core.dom.ast.IASTNode node) {
        if (node == null) return -1;
        try {
            org.eclipse.cdt.core.dom.ast.IASTFileLocation loc = node.getFileLocation();
            return loc == null ? -1 : loc.getStartingLineNumber();
        } catch (Throwable t) { return -1; }
    }

    private static int safeColumn(org.eclipse.cdt.core.dom.ast.IASTNode node) {
        if (node == null) return -1;
        try {
            org.eclipse.cdt.core.dom.ast.IASTFileLocation loc = node.getFileLocation();
            return loc == null ? -1 : loc.getStartingLineNumber();
        } catch (Throwable t) { return -1; }
    }
}