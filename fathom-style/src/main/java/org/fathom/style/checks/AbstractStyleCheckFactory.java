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
package org.fathom.style.checks;

import java.util.ArrayList;
import java.util.List;

import org.fathom.style.StyleChecker;

/**
 * Registry of every {@link StyleChecker} that lives in
 * {@code org.fathom.style.checks}. The list is the
 * canonical "style check suite" — the
 * {@code MisraCpp2023StyleRuleSet} reads it and wraps
 * each entry with the appropriate MISRA rule id from the
 * external mapping config.
 *
 * <p>Each entry is a content-derived checker (e.g.
 * {@code OctalConstantChecker}) with no knowledge of any
 * particular standard. The class is the single place
 * where the suite is enumerated; add a new checker here
 * when you create a new {@code *Checker} class.</p>
 */
public final class AbstractStyleCheckFactory {

    private AbstractStyleCheckFactory() {}

    /**
     * The full list of style checkers, in declaration
     * order. The order is the order the
     * {@code MisraCpp2023StyleRuleSet} dispatches them
     * and is also the order they appear in reports.
     */
    public static List<StyleChecker> all() {
        List<StyleChecker> out = new ArrayList<>();
        // ── Section 4.0  Language-independent issues ──
        out.add(new UnreachableStatementChecker());
        out.add(new UnreachableCodeAfterExitChecker());
        // 0.1.1 — purely AST (no DFA needed)
        out.add(new UnnecessaryLocalWriteChecker());
        out.add(new UnnecessaryParameterWriteChecker());
        out.add(new DeadCodeAfterReturnChecker());
        out.add(new DeadCodeAfterBreakChecker());
        out.add(new DeadCodeAfterContinueChecker());
        out.add(new DeadCodeAfterGotoChecker());
        out.add(new UnusedVariableChecker());
        // ── Section 4.1  General principles ──
        out.add(new ImplementationDefinedBehaviourChecker());
        out.add(new UnspecifiedBehaviourChecker());
        // ── Section 4.5  Lexical conventions ──
        out.add(new NumericLiteralChecker());
        out.add(new PlainCharArithmeticChecker());
        out.add(new SignedUnsignedComparisonChecker());
        out.add(new BitwiseOnSignedChecker());
        out.add(new ImplicitConversionToBoolChecker());
        out.add(new IntegerLiteralSuffixChecker());
        out.add(new LongLiteralSuffixChecker());
        out.add(new OctalConstantChecker());
        out.add(new MultiCharLiteralChecker());
        out.add(new FloatingSuffixMixingChecker());
        out.add(new BareZeroLiteralChecker());
        out.add(new HexFloatLiteralChecker());
        // ── Section 4.6  Basic concepts ──
        out.add(new CStyleCommentChecker());
        out.add(new GlobalVariableChecker());
        out.add(new GlobalFunctionChecker());
        out.add(new ExternCInImplementationChecker());
        out.add(new NestedClassChecker());
        out.add(new AnonymousClassChecker());
        out.add(new TypedefRedefinitionChecker());
        out.add(new UsingDirectiveChecker());
        out.add(new AnonymousNamespaceChecker());
        out.add(new StaticAtNamespaceScopeChecker());
        out.add(new UsingDeclarationInHeaderChecker());
        out.add(new UnionChecker());
        out.add(new BitFieldChecker());
        out.add(new FunctionStyleCastOnClassChecker());
        out.add(new ReinterpretCastToPointerChecker());
        out.add(new ReturnLocalReferenceChecker());
        out.add(new ReturnLocalPointerChecker());
        out.add(new InitializerLocalReferenceChecker());
        out.add(new RegisterStorageChecker());
        out.add(new FriendDeclarationChecker());
        // 4.6.1 — purely AST
        out.add(new DataRaceChecker());
        // ── Section 4.7  Standard conversions ──
        out.add(new ImplicitNarrowingConversionChecker());
        out.add(new ImplicitIntegralConversionChecker());
        out.add(new ImplicitFloatingConversionChecker());
        out.add(new ImplicitBoolConversionChecker());
        out.add(new ImplicitPointerConversionChecker());
        out.add(new ImplicitArrayToPointerDecayChecker());
        out.add(new StaticCastOnPolymorphicChecker());
        out.add(new ReinterpretCastChecker());
        out.add(new ConstCastChecker());
        // ── Section 4.8  Expressions ──
        out.add(new CommaOperatorChecker());
        out.add(new AssignmentInConditionChecker());
        out.add(new IncrementInConditionChecker());
        out.add(new CStyleCastChecker());
        out.add(new ReinterpretCastOnPointerChecker());
        out.add(new ConstCastRemovalChecker());
        out.add(new NarrowingInInitializerChecker());
        out.add(new ImplicitConversionInConditionChecker());
        out.add(new ImplicitConversionInReturnChecker());
        out.add(new ImplicitConversionInArgumentChecker());
        out.add(new ImplicitConversionInOverloadChecker());
        out.add(new ImplicitConversionInTemplateChecker());
        out.add(new ParameterShadowingChecker());
        out.add(new RedundantLogicalAndChecker());
        out.add(new RedundantParenthesesChecker());
        out.add(new PointerOperatorOverloadChecker());
        out.add(new LogicalOperatorOverloadChecker());
        out.add(new VirtualCallInConstructorChecker());
        out.add(new ExceptionSpecChecker());
        out.add(new NewOverloadChecker());
        out.add(new DeleteOverloadChecker());
        out.add(new GotoStatementChecker());
        out.add(new MultipleInheritanceChecker());
        // 8.2.10 — purely AST (no DFA needed)
        out.add(new NoRecursionChecker());
        // ── Section 4.9  Statements ──
        out.add(new SwitchFallthroughChecker());
        out.add(new EmptySwitchChecker());
        out.add(new ForInitDeclarationChecker());
        out.add(new RangeBasedForChecker());
        out.add(new ElseAfterReturnChecker());
        out.add(new InfiniteWhileChecker());
        out.add(new ContinueStatementChecker());
        out.add(new BreakOutsideLoopChecker());
        out.add(new ReturnInVoidFunctionChecker());
        out.add(new BreakWithValueChecker());
        // 9.6.5 — purely AST
        out.add(new MissingReturnChecker());
        // ── Section 4.10  Declarations ──
        out.add(new MultipleDeclarationChecker());
        out.add(new DeclarationAfterStatementChecker());
        out.add(new LocalVarHidingChecker());
        out.add(new EnumAtNonNamespaceScopeChecker());
        out.add(new UnscopedEnumChecker());
        out.add(new EnumForwardDeclarationChecker());
        out.add(new SingleMethodClassChecker());
        out.add(new VirtualInFinalClassChecker());
        // ── Section 4.11  Declarators ──
        out.add(new FunctionPointerCastChecker());
        out.add(new ArrayToPointerCastChecker());
        out.add(new ArrayDecayInArgChecker());
        out.add(new NonConstRefToTemporaryChecker());
        // ── Section 4.12  Classes ──
        out.add(new PublicDataMemberChecker());
        out.add(new FriendClassDeclarationChecker());
        out.add(new MutableDataMemberChecker());
        out.add(new ProtectedDataMemberChecker());
        // ── Section 4.13  Derived classes ──
        out.add(new VirtualBaseClassChecker());
        out.add(new VirtualDtorInFinalClassChecker());
        out.add(new VirtualFunctionHidingChecker());
        out.add(new OverrideWithoutKeywordChecker());
        out.add(new FinalMethodInNonFinalClassChecker());
        out.add(new PmfComparisonNonNullptrChecker());
        // ── Section 4.14  Member access control ──
        out.add(new ProtectedAccessChecker());
        // ── Section 4.15  Special member functions ──
        out.add(new CopyCtorWithoutCopyAssignChecker());
        out.add(new CopyAssignWithoutCopyCtorChecker());
        out.add(new DtorNonPolymorphicChecker());
        out.add(new DtorUnionLikeChecker());
        out.add(new ThrowingMoveChecker());
        out.add(new ThrowingDtorChecker());
        out.add(new DefaultCtorInDtorChecker());
        out.add(new SpecialMemfnSideEffectChecker());
        // ── Section 4.16  Overloading ──
        out.add(new OverloadBuiltinTypesChecker());
        out.add(new ConversionToBoolChecker());
        out.add(new OverloadLogicalChecker());
        // ── Section 4.17  Templates ──
        out.add(new TemplateSpecializationChecker());
        // ── Section 4.18  Exception handling ──
        out.add(new NewNoExceptionSafetyChecker());
        out.add(new RawNewInCtorChecker());
        out.add(new ThrowFromCtorChecker());
        out.add(new ThrowFromDtorChecker());
        out.add(new ThrowFromSwapChecker());
        out.add(new DynamicExceptionSpecChecker());
        out.add(new CatchAllNoRethrowChecker());
        out.add(new CatchByValueChecker());
        // ── Section 4.19  Preprocessing directives ──
        out.add(new IfdefInImplementationChecker());
        out.add(new NestedIfdefChecker());
        out.add(new IfndefDirectiveChecker());
        out.add(new ElseWithoutEndifChecker());
        out.add(new IncludeCFileChecker());
        out.add(new RelativeIncludeChecker());
        out.add(new IncludeInSourceChecker());
        out.add(new MacroWithSideEffectsChecker());
        out.add(new MacroFunctionSideEffectChecker());
        out.add(new TokenPastingMacroChecker());
        out.add(new UndefDirectiveChecker());
        out.add(new NestedMacroExpansionChecker());
        out.add(new ObjectMacroConstantChecker());
        out.add(new MacroHidingControlFlowChecker());
        out.add(new MacroForTypeChecker());
        out.add(new PragmaDirectiveChecker());
        // ── Section 4.21  Language support library ──
        out.add(new NewDeleteMismatchChecker());
        out.add(new NewWithoutDeleteChecker());
        out.add(new NewInLoopChecker());
        out.add(new GlobalNewDeleteChecker());
        out.add(new CLibraryMixedChecker());
        out.add(new ExitCallChecker());
        out.add(new AbortCallChecker());
        out.add(new GetenvCallChecker());
        out.add(new SystemCallChecker());
        out.add(new AtofCallChecker());
        out.add(new AtoiFamilyCallChecker());
        out.add(new StrtokCallChecker());
        // ── Section 4.22  Diagnostics library ──
        out.add(new ErrnoDirectAccessChecker());
        out.add(new AssertSideEffectsChecker());
        // ── Section 4.23  General utilities library ──
        out.add(new AutoPtrChecker());
        // ── Section 4.24  Strings library ──
        out.add(new CStringInStdStringChecker());
        out.add(new StringCStrModifyChecker());
        // ── Section 4.25  Localization library ──
        out.add(new SetlocaleMultithreadedChecker());
        out.add(new LocaleconvCallChecker());
        // 25.5.3 — purely AST
        out.add(new CtimePointerReuseChecker());
        // ── Section 4.26  Containers library ──
        out.add(new VectorBoolChecker());
        // ── Section 4.28  Algorithms library ──
        out.add(new MutatingOverlappingRangeChecker());
        out.add(new PredicatedFindChecker());
        out.add(new PredicatedCountChecker());
        // 28.6.3 — purely AST
        out.add(new MovedFromStateChecker());
        out.add(new PredicatedForeachChecker());
        // ── Section 4.30  I/O library ──
        out.add(new CStdioMixedChecker());
        // 30.0.2 — purely AST
        out.add(new FstreamPositioningChecker());

        return List.copyOf(out);
    }
}
