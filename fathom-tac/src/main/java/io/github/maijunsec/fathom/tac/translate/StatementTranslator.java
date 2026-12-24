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

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTBreakStatement;
import org.eclipse.cdt.core.dom.ast.IASTCaseStatement;
import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTContinueStatement;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarationStatement;
import org.eclipse.cdt.core.dom.ast.IASTDefaultStatement;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTDoStatement;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpressionStatement;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
import org.eclipse.cdt.core.dom.ast.IASTGotoStatement;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTLabelStatement;
import org.eclipse.cdt.core.dom.ast.IASTNullStatement;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCatchHandler;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTRangeBasedForStatement;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTTryBlockStatement;

import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.LoopInfo;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * Translates every {@link IASTStatement} subclass into TAC, building basic
 * blocks and CFG edges through {@link TacBuilderContext}.
 */
public final class StatementTranslator {

    private final TacBuilderContext ctx;
    private final ExpressionTranslator expressions;
    private final DeclarationTranslator declarations;

    public StatementTranslator(TacBuilderContext ctx,
                               ExpressionTranslator expressions,
                               DeclarationTranslator declarations) {
        this.ctx = ctx;
        this.expressions = expressions;
        this.declarations = declarations;
    }

    // ====================================================================
    //  dispatch
    // ====================================================================

    public void translate(IASTStatement stmt) {
        if (stmt == null) return;
        // R178 — push the AST node so every
        // instruction emitted while translating
        // this statement (including synthesized
        // ones inside control-flow helpers like
        // translateIf) gets auto-tagged with
        // the statement's source location. The
        // dispatch's previous `stamp(stmt)`
        // post-pass was broken for control-flow
        // statements because by then
        // `sealCurrentBlock` had closed every
        // block; the new auto-record inside
        // `ctx.emit(ins)` runs while the block
        // is still open. We push / pop explicitly
        // (rather than rely on a try/finally)
        // because each typed translateXxx method
        // may push its own nested AST node, and
        // leaving the outer push on the stack
        // while the inner runs keeps the outer
        // statement as the fall-back location.
        ctx.pushAstNode(stmt);
        try {
            if (stmt instanceof IASTCompoundStatement cs)     { translateCompound(cs);      return; }
            if (stmt instanceof IASTDeclarationStatement ds)  { translateDeclStatement(ds); return; }
            if (stmt instanceof IASTExpressionStatement es)   { translateExprStatement(es); return; }
            if (stmt instanceof IASTNullStatement)            { ctx.emit(new TacInstruction.Nop(), io.github.maijunsec.fathom.tac.ir.SourceMap.fromAst(stmt)); return; }
            if (stmt instanceof IASTIfStatement ifs)          { translateIf(ifs);            return; }
            if (stmt instanceof IASTSwitchStatement sw)       { translateSwitch(sw);         return; }
            if (stmt instanceof IASTCaseStatement)            { /* handled by switch */ return; }
            if (stmt instanceof IASTDefaultStatement)         { /* handled by switch */ return; }
            if (stmt instanceof IASTForStatement fors)        { translateFor(fors);          return; }
            if (stmt instanceof IASTWhileStatement wh)        { translateWhile(wh);          return; }
            if (stmt instanceof IASTDoStatement ds2)          { translateDo(ds2);            return; }
            if (stmt instanceof IASTReturnStatement ret)      { translateReturn(ret);        return; }
            if (stmt instanceof IASTBreakStatement)           { translateBreak();            return; }
            if (stmt instanceof IASTContinueStatement)        { translateContinue();         return; }
            if (stmt instanceof IASTGotoStatement gt)         { translateGoto(gt);           return; }
            if (stmt instanceof IASTLabelStatement lb)        { translateLabel(lb);          return; }
            if (stmt instanceof ICPPASTRangeBasedForStatement rbf) { translateRangeFor(rbf);   return; }
            if (stmt instanceof ICPPASTTryBlockStatement tryB)     { translateTryBlock(tryB);   return; }
            if (stmt instanceof ICPPASTCatchHandler)               { /* handled by try */ return; }

            ctx.emitDegradation("unhandled statement: " + stmt.getClass().getSimpleName());
        } finally {
            ctx.popAstNode();
        }
    }

    // ====================================================================
    //  simple / sequential
    // ====================================================================

    private void translateCompound(IASTCompoundStatement cs) {
        ctx.enterScope();
        for (IASTStatement child : cs.getStatements()) {
            translate(child);
            if (!ctx.hasCurrentBlock()) {
                // earlier statement terminated control flow; remaining statements are dead
                break;
            }
        }
        ctx.exitScope();
    }

    private void translateDeclStatement(IASTDeclarationStatement ds) {
        declarations.translate(ds.getDeclaration());
    }

    private void translateExprStatement(IASTExpressionStatement es) {
        expressions.translate(es.getExpression());
        ctx.emit(new TacInstruction.Nop());
    }

    // ====================================================================
    //  conditional
    // ====================================================================

    private void translateIf(IASTIfStatement ifs) {
        TacOperand cond = expressions.translate(ifs.getConditionExpression());
        if (cond == null) {
            ctx.emitLimit("if: condition could not be translated; defaulting to true");
            cond = new TacOperand.TacConst(1L, null);
        }
        // R269: a branch on a file-scope `const` variable is a
        // branch on a constant. The variable cannot change after
        // its definition, so the value is known here - and with it
        // the fact that one of the two arms never runs. A branch
        // whose condition stays a variable hides that from every
        // downstream analysis, and the value behind the dead arm
        // then reaches the merge and destroys it.
        cond = ctx.constantGlobalCondition(cond);
        String thenLabel  = ctx.newLabel("if_then");
        String elseLabel  = ifs.getElseClause() != null ? ctx.newLabel("if_else") : null;
        String mergeLabel = ctx.newLabel("if_merge");

        if (elseLabel != null) {
            ctx.emit(new TacInstruction.Branch(cond, thenLabel, elseLabel));
        } else {
            ctx.emit(new TacInstruction.Branch(cond, thenLabel, mergeLabel));
        }
        ctx.sealCurrentBlock(thenLabel);
        translate(ifs.getThenClause());
        if (ctx.hasCurrentBlock()) ctx.emit(new TacInstruction.Goto(mergeLabel));
        if (elseLabel != null) {
            ctx.sealCurrentBlock(elseLabel);
            translate(ifs.getElseClause());
            if (ctx.hasCurrentBlock()) ctx.emit(new TacInstruction.Goto(mergeLabel));
        }
        ctx.sealCurrentBlock(mergeLabel);
    }

    // ====================================================================
    //  loops
    // ====================================================================

    private void translateWhile(IASTWhileStatement wh) {
        String testLabel = ctx.newLabel("while_test");
        String bodyLabel = ctx.newLabel("while_body");
        String exitLabel = ctx.newLabel("while_exit");
        ctx.pushLoop(exitLabel, testLabel);

        String preTestLabel = ctx.currentBlock() == null
                ? null : ctx.currentBlock().label();
        ctx.emit(new TacInstruction.Goto(testLabel));
        ctx.sealCurrentBlock(testLabel);

        // R140: emit a LoopPhi at the while-loop's test block
        // for the structural-info use case (R136 / R137
        // consumers). The induction var is detected from
        // the condition's leftmost ID expression (e.g.
        // `i < 10` → left = `i`), and the corresponding
        // SSA-versioned TacVar is looked up via
        // `ctx.currentDef`. For degenerate conditions (no
        // leftmost ID — e.g. `while (1)`, or condition is
        // a function call), no LoopPhi is emitted — the
        // R118-7 / R120 const-truthy path already covers
        // those. The look-up MUST happen before the
        // condition is translated, so we use the var's
        // pre-loop SSA version (which is the natural
        // "first iteration entry" version). Translating
        // the condition after the emit does not change
        // the version because the condition only reads
        // the var.
        if (preTestLabel != null && wh.getCondition() != null) {
            IASTIdExpression id = leftmostIdExpression(wh.getCondition());
            if (id != null && id.getName() != null) {
                String varName = id.getName().toString();
                TacOperand.TacVar indVar = ctx.currentDef(varName);
                if (indVar != null) {
                    emitLoopPhi(indVar, testLabel, preTestLabel, bodyLabel);
                }
            }
        }
        TacOperand cond = expressions.translate(wh.getCondition());
        ctx.emit(new TacInstruction.Branch(cond, bodyLabel, exitLabel));

        ctx.sealCurrentBlock(bodyLabel);
        translate(wh.getBody());
        if (ctx.hasCurrentBlock()) ctx.emit(new TacInstruction.Goto(testLabel));
        ctx.popLoop();
        ctx.sealCurrentBlock(exitLabel);

        // R132: record a non-canonical LoopInfo for the
        // while-loop. While-loops have no init / step
        // slots, so isCanonical=false and only the
        // structural labels are populated. The while
        // loop's continue target is the test itself, so
        // stepLabel == headerLabel == testLabel.
        ctx.recordLoop(new LoopInfo(testLabel, bodyLabel, testLabel, exitLabel,
                null, null, null, null, null, false));
    }

    private void translateDo(IASTDoStatement ds) {
        String bodyLabel = ctx.newLabel("do_body");
        String testLabel = ctx.newLabel("do_test");
        String exitLabel = ctx.newLabel("do_exit");
        ctx.pushLoop(exitLabel, testLabel);

        // R269: the do-while's body is entered by FALLING THROUGH
        // from the enclosing block - there is no branch to it. The CFG
        // must record that edge.
        //
        // Without it the loop body had no predecessor at all: every
        // block inside the loop looked unreachable, and the downstream
        // analyses that reason about reachability (the dead-arm
        // pruning of the constant propagation, the Z3 model of a merge
        // Phi, the checker's cross-block "is there a call between the
        // definition and the use?" walk) concluded that the code they
        // were supposed to reason about could never run. The visible
        // effect was a lost true positive: the Juliet CWE-191
        // `connect_socket` bad case merges a value that comes from a
        // call inside the loop, and with the loop marked unreachable
        // the merged variable was pinned to its entry-block value.
        //
        // translateWhile / translateFor emit an explicit Goto for the
        // same reason; the do-while did not, and that was the gap.
        if (ctx.hasCurrentBlock()) {
            ctx.emit(new TacInstruction.Goto(bodyLabel));
        }
        ctx.sealCurrentBlock(bodyLabel);
        translate(ds.getBody());
        if (ctx.hasCurrentBlock()) ctx.emit(new TacInstruction.Goto(testLabel));
        ctx.sealCurrentBlock(testLabel);

        // R140: emit a LoopPhi at the do-while's test block
        // (the loop's re-entry point, since the body is
        // reached only via the initial fall-through). The
        // induction var is detected from the condition's
        // leftmost ID expression. For a do-while, the
        // back-edge incoming is bodyLabel (body → test
        // back-edge), and the preLabel is also bodyLabel
        // because the test block has only ONE predecessor
        // in the CFG (the back-edge from the body) — the
        // pre-loop entry goes to the body, not the test.
        // The look-up happens AFTER the body is translated,
        // so the var's current SSA version is the
        // post-body version (i.e. the value of the var
        // for the FIRST condition check).
        IASTIdExpression id = leftmostIdExpression(ds.getCondition());
        if (id != null && id.getName() != null) {
            String varName = id.getName().toString();
            TacOperand.TacVar indVar = ctx.currentDef(varName);
            if (indVar != null) {
                emitLoopPhi(indVar, testLabel, bodyLabel, bodyLabel);
            }
        }
        TacOperand cond = expressions.translate(ds.getCondition());
        ctx.emit(new TacInstruction.Branch(cond, bodyLabel, exitLabel));
        ctx.popLoop();
        ctx.sealCurrentBlock(exitLabel);

        // R140: do-while loops previously had no LoopInfo
        // entry (R132 gap). Add it now so the R136 /
        // R137 structural checks cover do-while as well
        // as for / while. The do-while's stepLabel is
        // the test block (the `continue` target), same
        // shape as the while-loop's stepLabel ==
        // headerLabel.
        ctx.recordLoop(new LoopInfo(testLabel, bodyLabel, testLabel, exitLabel,
                null, null, null, null, null, false));
    }

    /**
     * R140: emit a {@link TacInstruction.LoopPhi} at the
     * current block. Shared by {@code translateFor} (canonical
     * + non-canonical), {@code translateWhile}, and
     * {@code translateDo}. The Phi is the no-op form
     * (both incoming edges carry the same value); see the
     * R135 / R138 docstring on {@code translateFor} for the
     * design rationale.
     *
     * @param indVar    the induction variable (the
     *                  LoopPhi's target)
     * @param testLabel the loop's test block label
     *                  (the LoopPhi's headerLabel)
     * @param preLabel  the label of the block immediately
     *                  before the test block (the entry path
     *                  of the Phi; for the canonical for /
     *                  while / do-while, this is the init /
     *                  previous-iteration / body block
     *                  respectively)
     * @param backLabel the label of the block that ends the
     *                  loop's back-edge (the back-edge of
     *                  the Phi; for the canonical for, this
     *                  is the for_step; for the while /
     *                  do-while, this is the body block
     *                  itself)
     */
    private void emitLoopPhi(TacOperand.TacVar indVar,
                             String testLabel,
                             String preLabel,
                             String backLabel) {
        List<TacInstruction.Phi.Incoming> inc =
                new java.util.ArrayList<>();
        inc.add(new TacInstruction.Phi.Incoming(
                preLabel, indVar));
        inc.add(new TacInstruction.Phi.Incoming(
                backLabel, indVar));
        ctx.emit(new TacInstruction.LoopPhi(
                indVar, testLabel, inc));
    }

    /**
     * R140: walk an {@link IASTExpression} AST to find the
     * leftmost {@link IASTIdExpression} — the candidate
     * induction variable. Used for the non-canonical
     * for-loop LoopPhi emit (the canonical path uses
     * {@code detectCanonicalFor}, which is more
     * precise). The walk is depth-first / left-to-right
     * (so for {@code i < 10} we return {@code i}; for
     * {@code a.b.c < 10} we return {@code a}; for
     * {@code 1 < i} we return {@code i} — the right-hand
     * side is the natural induction var for the strict
     * less-than). For nested cases like
     * {@code (i + 1) < 10} we return {@code i}.
     */
    private static org.eclipse.cdt.core.dom.ast.IASTIdExpression
            leftmostIdExpression(org.eclipse.cdt.core.dom.ast.IASTExpression expr) {
        if (expr == null) return null;
        if (expr instanceof org.eclipse.cdt.core.dom.ast.IASTIdExpression id) return id;
        if (expr instanceof org.eclipse.cdt.core.dom.ast.IASTBinaryExpression be) {
            org.eclipse.cdt.core.dom.ast.IASTIdExpression l =
                    leftmostIdExpression(be.getOperand1());
            if (l != null) return l;
            return leftmostIdExpression(be.getOperand2());
        }
        if (expr instanceof org.eclipse.cdt.core.dom.ast.IASTUnaryExpression ue) {
            return leftmostIdExpression(ue.getOperand());
        }
        if (expr instanceof org.eclipse.cdt.core.dom.ast.IASTConditionalExpression ce) {
            org.eclipse.cdt.core.dom.ast.IASTIdExpression l =
                    leftmostIdExpression(ce.getLogicalConditionExpression());
            if (l != null) return l;
            return leftmostIdExpression(ce.getPositiveResultExpression());
        }
        return null;
    }

    private void translateFor(IASTForStatement fors) {
        if (fors.getInitializerStatement() != null) translate(fors.getInitializerStatement());
        String testLabel = ctx.newLabel("for_test");
        String bodyLabel = ctx.newLabel("for_body");
        String stepLabel = ctx.newLabel("for_step");
        String exitLabel = ctx.newLabel("for_exit");
        ctx.pushLoop(exitLabel, stepLabel);

        String preTestLabel = ctx.currentBlock() == null
                ? null : ctx.currentBlock().label();
        if (ctx.hasCurrentBlock()) ctx.emit(new TacInstruction.Goto(testLabel));
        ctx.sealCurrentBlock(testLabel);
        // R135: emit a LoopPhi at the canonical for-loop's
        // test block, rebinding the induction variable to a
        // structural marker that downstream consumers
        // (R136 — UnusedValueChecker incdec-post heuristic
        // replacement, R137 — InfiniteLoopChecker back-edge
        // detection) can use to recognise the loop's
        // re-entry point. The v1 implementation emits a
        // *no-op* LoopPhi: both incoming edges carry the
        // induction var's current SSA version. This is
        // structurally meaningful (the target IS the
        // induction var, the headerLabel IS the test
        // block) but does not rewrite SSA — the condition
        // translation below still uses the pre-LoopPhi
        // version. The actual rebind (translating the
        // condition with the LoopPhi's target as the
        // new version) is R135 v2 / R137+, deferred
        // because it requires rebiasing the builder's
        // currentDefs map mid-loop, which is a larger
        // refactor.
        //
        // Why emit a no-op Phi at all? The R138 docstring
        // says: "future R rounds can drop the name
        // heuristic" — i.e. the LoopPhi is the
        // *structural* replacement for the `incdec_post`
        // / `incdec` TacVar name convention. The no-op
        // form gets the structural info into the IR
        // without risking SSA regressions, and lets
        // R136 swap the name heuristic for a structural
        // check. The R135 v2 (proper rebind) can be
        // done incrementally on top, with the R136
        // structural check already in place as a safety
        // net.
        if (preTestLabel != null) {
            TacOperand.TacVar indVar = null;
            String backLabel = null;
            LoopInduction induction = detectCanonicalFor(fors);
            if (induction != null && induction.var instanceof TacOperand.TacVar) {
                indVar = (TacOperand.TacVar) induction.var;
                backLabel = stepLabel;
            } else if (fors.getConditionExpression() != null) {
                // R140: non-canonical for-loops (e.g. no
                // step, or step that's not a simple +=)
                // don't have a detectable induction triple,
                // but we can still emit a structural LoopPhi
                // by extracting the induction var from the
                // condition's leftmost ID expression. The
                // back-edge incoming is the body block
                // (since there's no separate step block).
                org.eclipse.cdt.core.dom.ast.IASTIdExpression id =
                        leftmostIdExpression(fors.getConditionExpression());
                if (id != null && id.getName() != null) {
                    String varName = id.getName().toString();
                    // Look up the var in the current defs
                    // (the LoopPhi target is the var's
                    // current SSA version, not a new
                    // version — the no-op form is enough
                    // for the structural marker).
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
        if (fors.getConditionExpression() != null) {
            TacOperand cond = expressions.translate(fors.getConditionExpression());
            ctx.emit(new TacInstruction.Branch(cond, bodyLabel, exitLabel));
        } else {
            ctx.emit(new TacInstruction.Goto(bodyLabel));
        }

        ctx.sealCurrentBlock(bodyLabel);
        translate(fors.getBody());
        if (ctx.hasCurrentBlock()) ctx.emit(new TacInstruction.Goto(stepLabel));
        ctx.sealCurrentBlock(stepLabel);
        if (fors.getIterationExpression() != null) {
            expressions.translate(fors.getIterationExpression());
            ctx.emit(new TacInstruction.Nop());
        }
        if (ctx.hasCurrentBlock()) ctx.emit(new TacInstruction.Goto(testLabel));
        ctx.popLoop();
        ctx.sealCurrentBlock(exitLabel);

        // R132: record the loop's structural side-table entry
        // AFTER the exit block is sealed so the labels in
        // LoopInfo are stable. We try to detect the canonical
        // for (T i = init; i OP bound; i += step) shape and
        // capture the induction triple (induction var, init,
        // bound, comparison op, step) so downstream
        // loop-bound analysers (TaintedScalarChecker loop
        // refinement, future OOB-by-loop-bound pass) can ask
        // "what's the range of i at the top of the body?" in
        // O(1). For non-canonical for-loops (init / cond /
        // step that don't fit the shape) the entry is
        // recorded with isCanonical=false and only the four
        // labels are populated.
        LoopInduction induction = detectCanonicalFor(fors);
        if (induction != null) {
            ctx.recordLoop(new LoopInfo(testLabel, bodyLabel, stepLabel, exitLabel,
                    induction.var, induction.init, induction.bound, induction.step,
                    induction.op, true));
        } else {
            ctx.recordLoop(new LoopInfo(testLabel, bodyLabel, stepLabel, exitLabel,
                    null, null, null, null, null, false));
        }
        // Also emit a Comment at the header label so IR
        // dumps / tests can grep for the loop structure
        // without consulting the side-table. The Comment is
        // emitted by re-opening the header block and
        // prepending a comment instruction. We can't easily
        // re-open a sealed block, so we emit it in the
        // EXIT block instead (which is the current block at
        // this point) and tag it with the header label so
        // tooling can correlate.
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
     * R132: try to detect the canonical {@code for (T i = init;
     * i OP bound; i += step)} shape. Returns the induction
     * triple on success, or {@code null} when the for-loop
     * doesn't fit the shape (e.g. {@code for (int *p = a; *p;
     * p++}, {@code for (int i = 0; ; i++}, or {@code for (int i
     * = 0; i < 10;)} without a step). The detection is
     * intentionally conservative — false positives would lead
     * the loop-bound analyser to assert a wrong range, so
     * any shape we don't recognise falls through to a
     * non-canonical LoopInfo and the analyser treats the
     * loop as unanalysed.
     */
    private LoopInduction detectCanonicalFor(IASTForStatement fors) {
        // Condition must be a binary comparison of an
        // identifier against an expression.
        IASTExpression cond = fors.getConditionExpression();
        if (!(cond instanceof IASTBinaryExpression be)) return null;
        IASTExpression lhs = be.getOperand1();
        IASTExpression rhs = be.getOperand2();
        if (lhs == null || rhs == null) return null;
        if (!(lhs instanceof IASTIdExpression lid)) return null;
        if (lid.getName() == null) return null;
        String varName = lid.getName().toString();
        BinaryOperator op = BinaryOperator.fromKind(be.getOperator());
        // Only the sign-comparison ops make sense for a
        // canonical induction loop. NE/EQ would be unusual
        // (e.g. `for (i != 0; ...)`) and we don't model
        // them.
        if (op != BinaryOperator.LT && op != BinaryOperator.LE
                && op != BinaryOperator.GT && op != BinaryOperator.GE) {
            return null;
        }
        // Init must be a declaration or assignment of the
        // same var name.
        IASTStatement initStmt = fors.getInitializerStatement();
        if (initStmt == null) return null;
        TacOperand initExpr = null;
        if (initStmt instanceof IASTDeclarationStatement ds) {
            IASTDeclaration d = ds.getDeclaration();
            if (!(d instanceof IASTSimpleDeclaration sd)) return null;
            if (sd.getDeclarators().length != 1) return null;
            IASTDeclarator dtor = sd.getDeclarators()[0];
            if (dtor == null || dtor.getName() == null) return null;
            if (!dtor.getName().toString().equals(varName)) return null;
            IASTInitializer init = dtor.getInitializer();
            if (init == null) return null;
            IASTExpression initAst = null;
            if (init instanceof IASTEqualsInitializer ei
                    && ei.getInitializerClause() instanceof IASTExpression eiExp) {
                initAst = eiExp;
            }
            if (initAst == null) return null;
            initExpr = expressions.translate(initAst);
        } else if (initStmt instanceof IASTExpressionStatement es) {
            IASTExpression ie = es.getExpression();
            if (!(ie instanceof IASTBinaryExpression asn
                    && asn.getOperator() == IASTBinaryExpression.op_assign)) return null;
            if (!(asn.getOperand1() instanceof IASTIdExpression aid)) return null;
            if (aid.getName() == null) return null;
            if (!aid.getName().toString().equals(varName)) return null;
            initExpr = expressions.translate(asn.getOperand2());
        } else {
            return null;
        }
        if (initExpr == null) return null;
        // Bound is the rhs of the condition.
        TacOperand boundExpr = expressions.translate(rhs);
        if (boundExpr == null) return null;
        // Step must be a unary increment/decrement of the
        // same var, or a binary compound assignment of the
        // same var (i += 1 / i -= 1 / i = i + 1, etc.).
        IASTExpression stepExpr = fors.getIterationExpression();
        if (stepExpr == null) return null;
        if (stepExpr instanceof IASTUnaryExpression un
                && (un.getOperator() == IASTUnaryExpression.op_prefixIncr
                    || un.getOperator() == IASTUnaryExpression.op_postFixIncr
                    || un.getOperator() == IASTUnaryExpression.op_prefixDecr
                    || un.getOperator() == IASTUnaryExpression.op_postFixDecr)
                && un.getOperand() instanceof IASTIdExpression uid
                && uid.getName() != null
                && uid.getName().toString().equals(varName)) {
            int opk = un.getOperator();
            long delta = (opk == IASTUnaryExpression.op_prefixIncr
                    || opk == IASTUnaryExpression.op_postFixIncr) ? 1L : -1L;
            return new LoopInduction(
                    new TacOperand.TacVar(varName, 0, null),
                    initExpr, boundExpr,
                    op,
                    new TacOperand.TacConst(delta, null));
        }
        if (stepExpr instanceof IASTBinaryExpression stepBin
                && stepBin.getOperand1() instanceof IASTIdExpression sid
                && sid.getName() != null
                && sid.getName().toString().equals(varName)) {
            int opk = stepBin.getOperator();
            if (opk == IASTBinaryExpression.op_plusAssign
                    || opk == IASTBinaryExpression.op_minusAssign) {
                TacOperand stepVal = expressions.translate(stepBin.getOperand2());
                if (stepVal == null) return null;
                if (opk == IASTBinaryExpression.op_minusAssign) {
                    // Negate the constant if known.
                    if (stepVal instanceof TacOperand.TacConst sc
                            && sc.value() instanceof Long l) {
                        stepVal = new TacOperand.TacConst(-l, sc.type());
                    } else {
                        return null;
                    }
                }
                return new LoopInduction(
                        new TacOperand.TacVar(varName, 0, null),
                        initExpr, boundExpr, op, stepVal);
            }
        }
        return null;
    }

    /** R132: a small carrier for the canonical-for triple
     * returned by {@link #detectCanonicalFor}. Avoids a
     * 5-tuple return for a private helper. */
    private record LoopInduction(
            TacOperand.TacVar var,
            TacOperand init,
            TacOperand bound,
            BinaryOperator op,
            TacOperand step) { }

    private void translateRangeFor(ICPPASTRangeBasedForStatement rbf) {
        ctx.emitLimit("range-based for: lowered as a loop whose trip count is not modelled");
        String testLabel = ctx.newLabel("rfor_test");
        String bodyLabel = ctx.newLabel("rfor_body");
        String stepLabel = ctx.newLabel("rfor_step");
        String exitLabel = ctx.newLabel("rfor_exit");
        ctx.pushLoop(exitLabel, stepLabel);

        if (rbf.getDeclaration() != null) declarations.translate(rbf.getDeclaration());
        if (ctx.hasCurrentBlock()) ctx.emit(new TacInstruction.Goto(testLabel));
        ctx.sealCurrentBlock(testLabel);
        // R234: the loop ends when the range is exhausted, and that
        // cannot be decided without the iterator protocol.  The
        // condition used to be the constant 1, so the exit was
        // unreachable: the loop looked infinite, and everything after
        // it looked unreachable too.  An undefined value is the honest
        // answer — the loop may end, and it may not.
        TacOperand.TacVar unknown = ctx.freshVersion("rfor_cond", TacType.UNKNOWN);
        ctx.emit(new TacInstruction.Branch(unknown, bodyLabel, exitLabel));

        ctx.sealCurrentBlock(bodyLabel);
        translate(rbf.getBody());
        if (ctx.hasCurrentBlock()) ctx.emit(new TacInstruction.Goto(stepLabel));
        ctx.sealCurrentBlock(stepLabel);
        ctx.emitComment("range-based for: step would advance iterator here");
        if (ctx.hasCurrentBlock()) ctx.emit(new TacInstruction.Goto(testLabel));
        ctx.popLoop();
        ctx.sealCurrentBlock(exitLabel);
    }

    // ====================================================================
    //  jump / label
    // ====================================================================

    private void translateReturn(IASTReturnStatement ret) {
        TacOperand value = null;
        if (ret.getReturnValue() != null) value = expressions.translate(ret.getReturnValue());
        ctx.emit(new TacInstruction.Return(value));
        ctx.sealCurrentBlock(ctx.newLabel("after_return"));
    }

    private void translateBreak() {
        String label = ctx.currentBreakLabel();
        if (label == null) {
            ctx.emitComment("break outside of loop");
            return;
        }
        ctx.emit(new TacInstruction.Goto(label));
        ctx.sealCurrentBlock(ctx.newLabel("after_break"));
    }

    private void translateContinue() {
        String label = ctx.currentContinueLabel();
        if (label == null) {
            ctx.emitComment("continue outside of loop");
            return;
        }
        ctx.emit(new TacInstruction.Goto(label));
        ctx.sealCurrentBlock(ctx.newLabel("after_continue"));
    }

    private void translateGoto(IASTGotoStatement gt) {
        String name = gt.getName() == null ? "?" : gt.getName().getRawSignature();
        ctx.emit(new TacInstruction.Goto(name));
        ctx.sealCurrentBlock(ctx.newLabel("after_goto"));
    }

    private void translateLabel(IASTLabelStatement lb) {
        String name = lb.getName() == null ? "?" : lb.getName().getRawSignature();
        if (ctx.hasCurrentBlock() && !ctx.currentBlock().isTerminated()) {
            ctx.emit(new TacInstruction.Goto(name));
        }
        // Open the label as the new current block, then translate
        // whatever statement follows the label (CDT's
        // IASTLabelStatement nests the labelled statement behind
        // getNestedStatement()). Without this, `goto sink;
        // sink: { ... }` drops the entire `sink` body — the v2.1
        // Juliet CWE476 binary_if_18 / null_check_after_deref_18
        // false negatives.
        ctx.sealCurrentBlock(name);
        IASTStatement nested = lb.getNestedStatement();
        if (nested != null) {
            translate(nested);
        }
    }

    // ====================================================================
    //  switch
    // ====================================================================

    private void translateSwitch(IASTSwitchStatement sw) {
        TacOperand scrutinee = expressions.translate(sw.getControllerExpression());
        String exitLabel = ctx.newLabel("switch_exit");
        // R234: a switch is a break target, not a continue target.  A
        // `continue` inside it belongs to the enclosing loop.
        ctx.pushSwitch(exitLabel);

        IASTStatement body = sw.getBody();
        java.util.List<IASTStatement> children = new java.util.ArrayList<>();
        if (body instanceof IASTCompoundStatement cs) {
            for (IASTStatement s : cs.getStatements()) children.add(s);
        } else if (body != null) {
            children.add(body);
        }

        String defaultLabel = exitLabel;
        List<String> caseLabels = new ArrayList<>();
        List<Long> caseValues = new ArrayList<>();
        for (IASTStatement s : children) {
            if (s instanceof IASTCaseStatement cs) {
                String lbl = ctx.newLabel("case_body");
                caseLabels.add(lbl);
                caseValues.add(extractCaseValue(cs.getExpression()));
            } else if (s instanceof IASTDefaultStatement) {
                defaultLabel = ctx.newLabel("default_body");
            }
        }

        if (!caseLabels.isEmpty()) {
            List<TacInstruction.Case> cases = new ArrayList<>();
            for (int i = 0; i < caseLabels.size(); i++) {
                cases.add(new TacInstruction.Case(caseValues.get(i), caseLabels.get(i)));
            }
            String dispatchLabel = ctx.newLabel("switch_dispatch");
            if (ctx.hasCurrentBlock()) ctx.emit(new TacInstruction.Goto(dispatchLabel));
            ctx.sealCurrentBlock(dispatchLabel);
            ctx.emit(new TacInstruction.Switch(scrutinee, defaultLabel, cases));
        } else if (defaultLabel != exitLabel) {
            String dispatchLabel = ctx.newLabel("switch_dispatch");
            if (ctx.hasCurrentBlock()) ctx.emit(new TacInstruction.Goto(dispatchLabel));
            ctx.sealCurrentBlock(dispatchLabel);
            ctx.emit(new TacInstruction.Goto(defaultLabel));
        }

        int caseIdx = 0;
        for (IASTStatement s : children) {
            if (s instanceof IASTCaseStatement) {
                ctx.sealCurrentBlock(caseLabels.get(caseIdx));
                caseIdx++;
            } else if (s instanceof IASTDefaultStatement) {
                ctx.sealCurrentBlock(defaultLabel);
            } else {
                translate(s);
            }
        }
        if (ctx.hasCurrentBlock()) ctx.emit(new TacInstruction.Goto(exitLabel));
        ctx.popSwitch();
        ctx.sealCurrentBlock(exitLabel);
    }

    /**
     * R234: the value of a {@code case} label.
     *
     * <p>An integer constant is its own value.  A character constant is
     * the code point it denotes &mdash; {@code case 'a'} used to be
     * read as {@code case 0}, so every switch that dispatched on a
     * character took the wrong arm.</p>
     */
    private static long extractCaseValue(org.eclipse.cdt.core.dom.ast.IASTExpression e) {
        if (e instanceof org.eclipse.cdt.core.dom.ast.IASTLiteralExpression lit) {
            int kind = lit.getKind();
            if (kind
                    == org.eclipse.cdt.core.dom.ast.IASTLiteralExpression.lk_integer_constant) {
                try {
                    String s = new String(lit.getValue()).toLowerCase();
                    if (s.startsWith("0x") || s.startsWith("0X")) return Long.parseUnsignedLong(s.substring(2), 16);
                    if (s.startsWith("0b") || s.startsWith("0B")) return Long.parseUnsignedLong(s.substring(2), 2);
                    if (s.startsWith("0") && s.length() > 1)       return Long.parseUnsignedLong(s.substring(1), 8);
                    return Long.parseLong(s);
                } catch (NumberFormatException ignored) {
                    return 0L;
                }
            }
            if (kind
                    == org.eclipse.cdt.core.dom.ast.IASTLiteralExpression.lk_char_constant) {
                Long v = characterConstantValue(new String(lit.getValue()));
                if (v != null) return v;
            }
        }
        return 0L;
    }

    /**
     * R234: the value of a character constant.
     *
     * <p>CDT hands the literal over as it was written, quotes
     * included.  The common escapes are resolved; anything else is
     * reported as unknown rather than guessed at.</p>
     */
    private static Long characterConstantValue(String raw) {
        if (raw == null) return null;
        String s = raw.trim();
        if (s.length() < 3) return null;
        if (s.charAt(0) != '\'' || s.charAt(s.length() - 1) != '\'') return null;
        String body = s.substring(1, s.length() - 1);
        if (body.isEmpty()) return null;
        if (body.length() == 1) {
            return (long) body.charAt(0);
        }
        if (body.charAt(0) != '\\') {
            // A multi-character constant: its value is implementation
            // defined, so it is not guessed at.
            return null;
        }
        switch (body.charAt(1)) {
            case 'n':  return 10L;
            case 't':  return 9L;
            case 'r':  return 13L;
            case '0':  return 0L;
            case 'a':  return 7L;
            case 'b':  return 8L;
            case 'f':  return 12L;
            case 'v':  return 11L;
            case '\\': return 92L;
            case '\'': return 39L;
            case '"':  return 34L;
            case 'x': {
                try {
                    return Long.parseUnsignedLong(body.substring(2), 16);
                } catch (RuntimeException ignored) {
                    return null;
                }
            }
            default:
                return null;
        }
    }

    // ====================================================================
    //  try / catch
    // ====================================================================

    /**
     * R235: lower a C++ try statement.
     *
     * <p>The try body and every catch handler become TAC code, and the
     * catch dispatch is a landing pad: the exception object lands there,
     * and the pad's clauses name the handler each caught type goes to.  A
     * {@code throw} inside the try body is an unwind edge to that pad.
     * </p>
     *
     * <p>Before R235 the try body was lowered straight-line and the
     * exception edges were omitted, so a {@code throw} inside it became
     * the constant {@code 0} and the catch handlers had no way to be
     * reached.</p>
     */
    private void translateTryBlock(ICPPASTTryBlockStatement tryB) {
        String landingLabel = ctx.newLabel("catch_dispatch");
        String afterLabel = ctx.newLabel("after_try");

        // The try body.  Its normal exit skips the catch dispatch, and a
        // throw inside it is an unwind edge to the pad.
        ctx.pushUnwind(landingLabel);
        try {
            translate(tryB.getTryBody());
        } finally {
            ctx.popUnwind();
        }
        if (ctx.hasCurrentBlock()) ctx.emit(new TacInstruction.Goto(afterLabel));

        // The catch dispatch.
        ICPPASTCatchHandler[] handlers = tryB.getCatchHandlers();
        List<String> handlerLabels = new ArrayList<>();
        List<TacInstruction.CatchClause> clauses = new ArrayList<>();
        for (ICPPASTCatchHandler handler : handlers) {
            String handlerLabel = ctx.newLabel("catch_handler");
            handlerLabels.add(handlerLabel);
            clauses.add(new TacInstruction.CatchClause(
                    catchExceptionType(handler), handlerLabel));
        }
        ctx.sealCurrentBlock(landingLabel);
        TacOperand.TacVar exc = ctx.freshVersion("exc", TacType.UNKNOWN);
        ctx.emit(new TacInstruction.LandingPad(exc, landingLabel, clauses));

        // The handlers.  A handler binds the exception object to the name
        // its clause declares (`catch (int e)` binds `e`).
        for (int i = 0; i < handlers.length; i++) {
            ICPPASTCatchHandler handler = handlers[i];
            ctx.sealCurrentBlock(handlerLabels.get(i));
            org.eclipse.cdt.core.dom.ast.IASTDeclaration hd = handler.getDeclaration();
            boolean translated = false;
            String bound = "";
            if (hd instanceof org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration sd) {
                org.eclipse.cdt.core.dom.ast.IASTDeclarator[] dts = sd.getDeclarators();
                if (dts.length > 0 && dts[0].getName() != null
                        && !dts[0].getName().getRawSignature().isEmpty()) {
                    declarations.translate(sd);
                    translated = true;
                    bound = dts[0].getName().getRawSignature();
                }
            }
            if (!translated) {
                ctx.emitDegradation("catch parameter without binding: " +
                        (hd == null ? "(none)" : hd.getRawSignature()));
            } else {
                TacType boundType = catchExceptionType(handler);
                ctx.emit(new TacInstruction.Assign(
                        ctx.currentVersion(bound, boundType), exc));
            }
            translate(handler.getCatchBody());
            if (ctx.hasCurrentBlock()) ctx.emit(new TacInstruction.Goto(afterLabel));
        }
        ctx.sealCurrentBlock(afterLabel);
    }

    /**
     * R235: the exception type a catch handler catches.
     *
     * @return the type, or {@link TacType#UNKNOWN} when the handler
     *         catches everything (`catch (...)`) or the declaration does
     *         not name one
     */
    private TacType catchExceptionType(ICPPASTCatchHandler handler) {
        try {
            org.eclipse.cdt.core.dom.ast.IASTDeclaration hd = handler.getDeclaration();
            if (hd instanceof org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration sd) {
                org.eclipse.cdt.core.dom.ast.IASTDeclarator[] dts = sd.getDeclarators();
                if (dts.length > 0 && dts[0].getName() != null) {
                    org.eclipse.cdt.core.dom.ast.IBinding binding =
                            dts[0].getName().getBinding();
                    if (binding instanceof org.eclipse.cdt.core.dom.ast.IVariable v) {
                        return ctx.typeMapper().fromCDTType(v.getType());
                    }
                }
            }
        } catch (Throwable ignored) { }
        return TacType.UNKNOWN;
    }
}